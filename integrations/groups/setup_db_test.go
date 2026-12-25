package groups

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/automations"
	"github.com/MemQL/Engine/component/automations/steps"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/memql"
	memqldsl "github.com/MemQL/Engine/dsl"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"
)

type setupDBEngine struct{ *memql.MemQLEngine }

func (e setupDBEngine) Execute(ctx context.Context, q string) (any, error) {
	return e.MemQLEngine.Execute(ctx, q)
}

// connectionLocalEngine is a real engine over an empty graph of its own: one
// connection, on which "MemoryNodes" is a temporary table, so nothing a test
// writes reaches the shared database or another test.
func connectionLocalEngine(t *testing.T, purpose string) (*memql.MemQLEngine, *bun.DB) {
	t.Helper()
	ctx := context.Background()
	reachable, err := dbtest.EnsureSchema(ctx)
	require.NoError(t, err)
	if !reachable {
		dbtest.Unreachable(t, purpose, dbtest.DSN(), sql.ErrConnDone)
	}
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()))), pgdialect.New())
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.ExecContext(ctx, `CREATE TEMP TABLE "MemoryNodes" (LIKE public."MemoryNodes" INCLUDING ALL)`)
	require.NoError(t, err)
	_, err = memql.LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	eng, err := memql.New(db)
	require.NoError(t, err)
	eng.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	require.NoError(t, eng.Init(memorynodes.DefaultRegistry()))
	return eng, db
}

// Run the authored boot seed and the real ownership completion in an empty
// connection-local graph. No installation account or principal is modified.
func TestSeedSelfAccountThenConfigureWithRealEngine(t *testing.T) {
	t.Setenv("MEMQL_DOMAIN", "memql.localhost")
	ctx := context.Background()
	eng, db := connectionLocalEngine(t, "self account seed")
	reg := steps.NewRegistry()
	eng.SetLogicRunner(automations.NewLogicRunner(eng, reg, eng.Logger))
	loaded, err := automations.NewLoader(automations.LoaderOptions{Logger: eng.Logger}).LoadFromTree(memqldsl.Tree())
	require.NoError(t, err)
	var seed *automations.Automation
	for _, a := range loaded {
		if a.Name == "seedSelfAccount" {
			seed = a
		}
	}
	require.NotNil(t, seed)
	bus := events.NewBus()
	t.Cleanup(bus.Close)
	executor := automations.NewExecutor(automations.ExecutorOptions{Logger: eng.Logger, Engine: eng, EventBus: bus, StepRegistry: reg})
	event := &events.Event{Topic: "system.startup", Payload: map[string]any{"domain": "memql.localhost", "node": map[string]any{"type": "bff"}}}
	run, err := executor.ExecuteWithEvent(ctx, seed, "system.startup", event)
	require.NoError(t, err)
	require.Equal(t, "completed", run.Status)
	readSelf := func() map[string]any {
		t.Helper()
		var row memorynodes.MemoryNode
		require.NoError(t, db.NewSelect().Model(&row).Where("concept = ?", "v1:accounts:account").Where("id = ?", "v1:accounts:account:self").OrderExpr(`"createdAt" DESC`).Limit(1).Scan(ctx))
		var payload map[string]any
		require.NoError(t, json.Unmarshal(row.Payload, &payload))
		return payload
	}
	initial := readSelf()
	require.Empty(t, initial["ownerUserId"])
	require.Equal(t, "unverified", initial["domainStatus"])
	for _, key := range []string{"domain", "memqlDomain", "domainVerifiedAt", "memqlReservedAt", "configuredAt"} {
		require.Empty(t, initial[key], key)
	}
	internal := SystemActorContext(ctx)
	_, err = eng.Execute(internal, `insert("v1:identity:user", id="seed-claim-owner", payload={"displayName":"Claim owner", "primaryEmail":"seed-owner@example.test", "role":"owner", "active":true})`)
	require.NoError(t, err)
	integration := New(setupDBEngine{eng}, nil)
	require.NoError(t, integration.ConfigureSelfAccount(internal, "Claimed company", "seed-claim-owner"))
	claimed := readSelf()
	require.Equal(t, "Claimed company", claimed["name"])
	require.Equal(t, "seed-claim-owner", memql.BareShortId(asString(claimed["ownerUserId"])))
	require.NotEmpty(t, claimed["configuredAt"])
	members, err := integration.store.MembersOfGroup(internal, AccountGroupID("self"))
	require.NoError(t, err)
	require.Len(t, members, 1)
	require.Equal(t, "seed-claim-owner", members[0].UserID)
	require.Equal(t, StatusActive, members[0].Status)
	// Another boot cannot restore the placeholder or replace the person.
	run, err = executor.ExecuteWithEvent(ctx, seed, "system.startup", event)
	require.NoError(t, err)
	require.Equal(t, "completed", run.Status)
	require.Equal(t, claimed, readSelf())
	_, err = eng.Execute(internal, `insert("v1:identity:user", id="seed-other-owner", payload={"displayName":"Other owner", "primaryEmail":"seed-other@example.test", "role":"owner", "active":true})`)
	require.ErrorContains(t, err, "account_single_owner")
	_, err = eng.Execute(internal, `insert("v1:identity:user", id="seed-other-owner", payload={"displayName":"Other person", "primaryEmail":"seed-other@example.test", "role":"viewer", "active":true})`)
	require.NoError(t, err)
	require.ErrorContains(t, integration.ConfigureSelfAccount(internal, "Forbidden", "seed-other-owner"), "verified claim owner")
	require.Equal(t, claimed, readSelf())
}

// A user-created event and an invitation both place the same operator. Pause
// the event just before its mutation, after it decided membership was missing.
// Both placements run against the real engine, without a timing dependency.
type delayedOperatorWrite struct {
	Engine
	before func()
	writes int
}

func (d *delayedOperatorWrite) Execute(ctx context.Context, q string) (any, error) {
	if strings.HasPrefix(q, "mutation writeGroupMembership(") {
		d.writes++
		if d.writes == 1 {
			d.before()
		}
	}
	return d.Engine.Execute(ctx, q)
}

func TestOperatorPlacementKeepsConcurrentInvitationAndRemoval(t *testing.T) {
	for _, tc := range []struct {
		name          string
		remove, newer bool
	}{
		{name: "invitation"},
		{name: "invitation ahead of local clock", newer: true},
		{name: "removal", remove: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, db := connectionLocalEngine(t, "operator membership placement")
			ctx := SystemActorContext(context.Background())
			_, err := eng.Execute(ctx, `insert("v1:identity:user", id="owner", payload={"displayName":"Owner", "primaryEmail":"owner@example.test", "role":"owner", "active":true})`)
			require.NoError(t, err)
			other := New(setupDBEngine{eng}, nil)
			require.NoError(t, other.ConfigureSelfAccount(ctx, "Example", "owner"))
			_, err = eng.Execute(ctx, `insert("v1:identity:user", id="dev", payload={"displayName":"Developer", "primaryEmail":"dev@example.test", "role":"developer", "active":true})`)
			require.NoError(t, err)

			group := AccountGroupID("self")
			id := MembershipID(group, "dev")
			const concept = "v1:identity:groupMembership"
			delayed := &delayedOperatorWrite{Engine: setupDBEngine{eng}, before: func() {
				require.NoError(t, other.PlaceInvitedMember(ctx, group, "dev", "owner"))
				if tc.newer {
					_, err := db.ExecContext(ctx, `UPDATE "MemoryNodes" SET "createdAt" = "createdAt" + interval '1 minute' WHERE id = ?`, concept+":"+id)
					require.NoError(t, err)
				}
				if tc.remove {
					require.NoError(t, other.store.WriteMembership(ctx, Membership{
						ID: id, GroupID: group, UserID: "dev", Origin: OriginInvitation, Status: StatusRemoved,
					}, "owner", "owner"))
				}
			}}
			_, err = New(delayed, nil).handleGroupEnsureOperatorMembership(ctx, map[string]any{"userId": "dev"}, 0)
			if tc.remove {
				require.Error(t, err, "a removal must not be reported as a successful placement")
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, 1, delayed.writes, "a stale event must not retry a grant")
			var versions []memorynodes.MemoryNode
			require.NoError(t, db.NewSelect().Model(&versions).Where("id = ?", concept+":"+id).OrderExpr(`"createdAt" DESC`).Scan(ctx))
			wantStatus, wantVersions := StatusActive, 1
			if tc.remove {
				wantStatus, wantVersions = StatusRemoved, 2
			}
			require.Len(t, versions, wantVersions)
			var latest map[string]any
			require.NoError(t, json.Unmarshal(versions[0].Payload, &latest))
			require.Equal(t, wantStatus, latest["status"])
			require.Equal(t, OriginInvitation, latest["origin"])
		})
	}
}

// AN INVITATION PLACES ITS PERSON ONCE. Accepting is done again when it broke off before
// they had a passkey, and somebody may have taken them out of the group since: they stay out.
func TestAnInvitationPlacesItsPersonInAGroupOnce(t *testing.T) {
	eng, db := connectionLocalEngine(t, "invited membership")
	ctx := SystemActorContext(context.Background())
	for id, role := range map[string]string{"owner": "owner", "kit": "viewer"} {
		_, err := eng.Execute(ctx, fmt.Sprintf(`insert("v1:identity:user", id="%s", payload={"displayName":"%s", "primaryEmail":"%s@example.test", "role":"%s", "active":true})`, id, id, id, role))
		require.NoError(t, err)
	}
	groups := New(setupDBEngine{eng}, nil)
	require.NoError(t, groups.ConfigureSelfAccount(ctx, "Example", "owner"))
	for _, id := range []string{"team", "other-team"} {
		require.NoError(t, groups.store.WriteGroup(ctx, Group{ID: id, Name: id, Kind: KindCustom, AccountID: "self", Status: StatusActive}))
	}
	is := func() (status string, versions int) {
		t.Helper()
		require.NoError(t, db.NewRaw(`SELECT (array_agg(payload->>'status' ORDER BY "createdAt" DESC))[1], count(*) FROM "MemoryNodes" WHERE id = ?`,
			"v1:identity:groupMembership:"+MembershipID("team", "kit")).Scan(ctx, &status, &versions))
		return status, versions
	}
	for range 2 {
		require.NoError(t, groups.PlaceInvitedMember(ctx, "team", "kit", "owner"))
		status, versions := is()
		require.Equal(t, StatusActive, status)
		require.Equal(t, 1, versions)
	}
	require.NoError(t, groups.store.WriteMembership(ctx, Membership{ID: MembershipID("team", "kit"), GroupID: "team", UserID: "kit", Origin: OriginInvitation, Status: StatusRemoved}, "owner", "owner"))
	require.NoError(t, groups.PlaceInvitedMember(ctx, "team", "kit", "owner"))
	status, _ := is()
	require.Equal(t, StatusRemoved, status, "the invitation brought back somebody who was taken out")
	require.NoError(t, groups.PlaceInvitedMember(ctx, "other-team", "kit", "owner"))
	placed, err := groups.store.MembersOfGroup(ctx, "other-team")
	require.NoError(t, err)
	require.Len(t, placed, 1, "a place in one group is none in another")
}
