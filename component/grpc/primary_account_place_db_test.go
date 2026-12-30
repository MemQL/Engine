package memql

// THE WAYS TO CHANGE SOMEBODY'S ROLE. While the two owner roles are one, a
// person's place in the primary account is their role on the instance, so an
// account or a group that changes the place does what SetUserRole does on the
// people page. They are asked against one engine: by somebody of every role,
// about somebody of every role, active and suspended, for everything an account
// and its groups can do with a place. Whatever they carry out, the people page
// carries out as well, and the log says the same of a role that was changed.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// placedPeople is an instance with somebody of every role in its primary
// account: the roles the program ships, one of its own between each two of
// them, one that is retired, and one this node has not read.
type placedPeople struct {
	engine *memqlengine.MemQLEngine
	db     *bun.DB
	page   *adminops.Service
	roles  []string
	read   int64 // how many entries of the log changedRoles has given
}

func newPlacedPeople(t *testing.T) *placedPeople {
	t.Helper()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	db := brandNewDatabase(t)
	_, err := memqlengine.LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	engine, err := memqlengine.New(db)
	require.NoError(t, err)
	engine.Logger = quiet
	require.NoError(t, engine.Init(concept.DefaultRegistry()))
	registerPlugin(t, engine, "groups", quiet)
	page, err := adminops.New(&adminops.Service{Engine: engine, Audit: &identity.SlogAuditLogger{DB: &identity.EngineAuditSink{Engine: engine}}})
	require.NoError(t, err)

	p := &placedPeople{engine: engine, db: db, page: page, roles: []string{"owner", "developer", "admin", "user", "viewer"}}
	seeds := memqlengine.NewSeedMaterializer(engine, engine.Seeds())
	require.NoError(t, seeds.Start(context.Background()))
	require.NoError(t, seeds.Stop(context.Background()))
	theProgram := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
	for _, own := range []struct {
		slug   string
		rank   int
		active bool
	}{{"partner", 350, true}, {"head", 250, true}, {"lead", 150, true}, {"guide", 75, true}, {"was-head", 260, false}} {
		require.NoError(t, p.ask(t, theProgram, "mutation createRole", map[string]any{
			"slug": own.slug, "name": own.slug, "rank": own.rank, "aliases": []string{}, "active": own.active,
		}))
		// Every right on people a shipped role has, so that rank decides.
		for _, verb := range []string{"read", "create", "update", "delete"} {
			require.NoError(t, p.ask(t, theProgram, "mutation createCapability", map[string]any{
				"capabilityId": own.slug + "-" + verb, "roleSlug": own.slug, "verb": verb, "resourceType": "principal",
			}))
		}
		p.roles = append(p.roles, own.slug)
	}
	p.roles = append(p.roles, "not-read-yet")

	// The catalog is the whole process's: what stood before is put back.
	before := auth.InstalledCapabilityCatalog()
	t.Cleanup(func() { auth.SetCapabilityCatalog(before) })
	require.NoError(t, engine.ReloadCapabilityCatalog(context.Background()))

	for _, role := range p.roles {
		p.place(t, "a-"+role, role, true)
		p.place(t, "another-"+role, role, true)
	}
	p.write(t, "v1:accounts:account", "self", map[string]any{
		"name": "Primary", "ownerUserId": "v1:identity:user:a-owner", "status": "active", "domainStatus": "unverified",
	})
	for id, kind := range map[string]string{"acct-self": "account", "team": "custom"} {
		p.write(t, "v1:identity:group", id, map[string]any{
			"name": id, "kind": kind, "accountId": "v1:accounts:account:self", "status": "active", "ownerUserId": "",
		})
	}
	return p
}

// called is a statement with its arguments as literals.
func called(t *testing.T, statement string, args map[string]any) string {
	t.Helper()
	var list []string
	for name, value := range args {
		literal, err := json.Marshal(value)
		require.NoError(t, err)
		list = append(list, name+": "+string(literal))
	}
	return statement + "(" + strings.Join(list, ", ") + ")"
}

// ask executes a statement.
func (p *placedPeople) ask(t *testing.T, ctx context.Context, statement string, args map[string]any) error {
	t.Helper()
	_, err := p.engine.Execute(ctx, called(t, statement, args))
	return err
}

// write stores a version of a row as it is given.
func (p *placedPeople) write(t *testing.T, kind, id string, payload map[string]any) {
	t.Helper()
	encoded, err := json.Marshal(payload)
	require.NoError(t, err)
	_, err = p.db.NewInsert().Model(&concept.MemoryNode{
		ID: kind + ":" + id, Concept: kind, Type: concept.NodeTypeObject, CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
		CreatedBy: "test-fixture", Schema: json.RawMessage(`{}`), Payload: encoded,
	}).Exec(context.Background())
	require.NoError(t, err)
	p.engine.InvalidateCacheForConcept(kind)
}

// stored is one field of a row as it stands.
func (p *placedPeople) stored(t *testing.T, id, field string) string {
	t.Helper()
	var row concept.MemoryNode
	require.NoError(t, p.db.NewSelect().Model(&row).Where("id = ?", id).OrderExpr(`"createdAt" DESC`).Limit(1).Scan(context.Background()))
	payload := map[string]any{}
	require.NoError(t, json.Unmarshal(row.Payload, &payload))
	value, _ := payload[field].(string)
	return value
}

// changedRoles is the log's entries of changed roles since it was last asked, without
// the time and the correlationId, which are each entry's own.
func (p *placedPeople) changedRoles(t *testing.T) []map[string]any {
	t.Helper()
	var rows []concept.MemoryNode
	require.NoError(t, p.db.NewSelect().Model(&rows).Where("concept = ?", "v1:identity:auditEvent").
		Where("payload->>'action' = ?", "user_role_changed").OrderExpr(`"createdAt" ASC`).Offset(p.read).Scan(context.Background()))
	p.read += int64(len(rows))
	entries := make([]map[string]any, len(rows))
	for i, row := range rows {
		require.NoError(t, json.Unmarshal(row.Payload, &entries[i]))
		for _, own := range []string{"occurredAt", "correlationId"} {
			require.NotEmpty(t, entries[i][own], "the %s of %v", own, entries[i])
			delete(entries[i], own)
		}
	}
	return entries
}

// place is somebody of the role in the primary account, by a membership that names
// the highest role there is to give in it.
func (p *placedPeople) place(t *testing.T, id, role string, active bool) {
	t.Helper()
	row := map[string]any{"displayName": id, "primaryEmail": id + "@example.test", "role": role, "active": active}
	if auth.PlacesDecide() && placeOf(role) == auth.RoleManager {
		row["place"] = "manager"
	}
	p.write(t, "v1:identity:user", id, row)
	p.write(t, "v1:identity:groupMembership", "acct-self-"+id, map[string]any{
		"groupId": "v1:identity:group:acct-self", "userId": "v1:identity:user:" + id, "accountId": "v1:accounts:account:self",
		"origin": "added", "status": "active", "organizationRole": "developer",
	})
}

// oneManager leaves the instance a-admin alone as its Manager, as one that is handed on has it.
// The others are members, and there is a role for whoever becomes one.
func (p *placedPeople) oneManager(t *testing.T) {
	t.Helper()
	if !auth.PlacesDecide() {
		return
	}
	p.write(t, "v1:rbac:permissionSet", "stays", map[string]any{"name": "Stays", "permissions": []string{}, "active": true})
	for _, role := range p.roles {
		for _, id := range []string{"a-" + role, "another-" + role} {
			if placeOf(role) == auth.RoleManager && id != "a-admin" {
				p.write(t, "v1:identity:user", id, map[string]any{"displayName": id, "primaryEmail": id + "@example.test", "role": role, "active": true, "place": "member"})
			}
		}
	}
}

func TestWhatAnAccountDoesWithAPlaceThePeoplePageDoes(t *testing.T) {
	authtest.RolesDecide(t)
	p := newPlacedPeople(t)
	carriedOut := map[string]int{}
	for _, role := range p.roles {
		p.compare(t, role, carriedOut)
	}
	for _, role := range []string{"owner", "developer", "admin"} {
		for _, statement := range []string{inTheAccount, putIn, takenOut} {
			require.NotZero(t, carriedOut[role+", "+statement], "%s carries nothing out for somebody whose role is %s", statement, role)
		}
	}

	// Rank is not all of it. What a role gives stays within the rights on people it
	// has itself.
	p.write(t, "v1:rbac:capability", "cap-developer-delete-principal", map[string]any{
		"roleSlug": "developer", "verb": "delete", "resourceType": "principal", "effect": "allow", "predefined": true, "active": false,
	})
	require.NoError(t, p.engine.ReloadCapabilityCatalog(context.Background()))
	require.True(t, auth.GrantsPrincipalAuthorityBeyond("developer", "admin"))
	p.compare(t, "developer", carriedOut)

	// And a node that has not read its roles gives none that it does not know.
	auth.SetCapabilityCatalog(nil)
	for _, role := range []string{"owner", "developer", "admin"} {
		p.compare(t, role, carriedOut)
	}
}

const inTheAccount, putIn, takenOut = "builtin accountAccessUpdate", "builtin groupMemberAdd", "builtin groupMemberRemove"

// compare has somebody of the role do everything an account and its groups can do
// with a place, about somebody of every role: in the account, suspended, and not in it.
// For whatever is carried out it asks the people page for the role that is on the
// person's row then. Where that is another one than before, both leave the same entry.
// Where it is not, and where something is refused, the account leaves none. Whoever is
// put into the account and no role is named keeps theirs.
func (p *placedPeople) compare(t *testing.T, role string, carriedOut map[string]int) {
	t.Helper()
	type act struct {
		statement string
		args      map[string]any
	}
	takes := []act{
		{inTheAccount, map[string]any{"operation": "members", "remove": true}},
		{inTheAccount, map[string]any{"operation": "groupMembers", "groupId": "team", "remove": true}},
		{takenOut, map[string]any{"groupId": "acct-self"}},
		{takenOut, map[string]any{"groupId": "team"}},
	}
	gives := []act{
		{inTheAccount, map[string]any{"operation": "members", "role": "owner"}},
		{inTheAccount, map[string]any{"operation": "members", "role": "developer"}},
		{inTheAccount, map[string]any{"operation": "members", "role": "admin"}},
		{inTheAccount, map[string]any{"operation": "members", "role": "member"}},
		{inTheAccount, map[string]any{"operation": "members", "role": "viewer"}},
		{inTheAccount, map[string]any{"operation": "members"}},
		{inTheAccount, map[string]any{"operation": "groupMembers", "groupId": "team"}},
		{putIn, map[string]any{"groupId": "acct-self"}},
		{putIn, map[string]any{"groupId": "team"}},
	}

	by := auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "v1:identity:user:a-" + role, PrimaryEmail: "a-" + role + "@example.test", Role: auth.Role(role),
	}), &auth.TokenInfo{Subject: "v1:identity:user:a-" + role})
	for _, of := range p.roles {
		person := "another-" + of
		// Somebody suspended is given no place, and taken out like anybody.
		for stands, acts := range map[string][]act{"in it": slices.Concat(gives, takes), "suspended": takes, "not in it": gives} {
			place := func() {
				p.place(t, person, of, stands != "suspended")
				if stands == "not in it" {
					p.write(t, "v1:identity:groupMembership", "acct-self-"+person, map[string]any{
						"groupId": "v1:identity:group:acct-self", "userId": "v1:identity:user:" + person, "accountId": "v1:accounts:account:self",
						"origin": "added", "status": "removed", "organizationRole": "developer",
					})
				}
			}
			place()
			for _, act := range acts {
				does := fmt.Sprintf("somebody whose role is %s, about somebody whose role is %s, %s: %s %v", role, of, stands, act.statement, act.args)
				args := maps.Clone(act.args)
				if act.statement == inTheAccount {
					args["accountId"], args["revision"] = "self", p.stored(t, "v1:accounts:account:self", "accessRevision")
					args["userIds"] = []string{person}
				} else {
					args["userId"] = person
				}
				err := p.ask(t, by, act.statement, args)
				recorded := p.changedRoles(t)
				if err != nil {
					require.Regexp(t, "account_(access|member)_refused|account_role_invalid", err.Error(), does)
					assert.Empty(t, recorded, "%s; it is refused and recorded", does)
					continue
				}
				carriedOut[role+", "+act.statement]++
				// An act that names no role and leaves theirs alone is an act on
				// that person still: the least there is to give asks for no more
				// than that. A suspended person has no role changed on the people
				// page, so it is asked about them active.
				now := p.stored(t, "v1:identity:user:"+person, "role")
				changed := now != of
				if _, named := act.args["role"]; !named && now == of {
					now = "reader"
				} else if !named && stands == "not in it" {
					assert.Fail(t, "their role is another", "%s; it names no role", does)
				}
				p.place(t, person, of, true)
				did := p.page.SetUserRole(by, person, now)
				assert.True(t, did.OK, "%s; the people page does not give them the role %s: %s", does, now, did.ErrorMessage)
				if onThePage := p.changedRoles(t); changed {
					assert.Equal(t, onThePage, recorded, "%s; the log says something else of it than of the same change on the people page", does)
				} else {
					assert.Empty(t, recorded, "%s; their role stays, and a change of it is recorded", does)
				}
				place()
			}
		}
	}
}
