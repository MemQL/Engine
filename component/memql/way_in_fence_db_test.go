package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// storesWayIn has somebody make a way to sign in as a person, and says whether it is stored.
func storesWayIn(t *testing.T, e, other *MemQLEngine, ctx context.Context, what, madeBy, person string) (bool, error) {
	t.Helper()
	statement, concept := `mutation createEnrolmentToken(enrolmentId: "made", userId: %q, tokenHash: "h", issuedBy: %q, expiresAt: "`+
		time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)+`", sourceIP: "")`, conceptIdentityEnrolmentToken
	if what == "a badge" {
		statement, concept = `mutation createBadgeIdentity(identityId: "made", userId: %q, label: "a badge", keyHash: "h", registeredBy: %q)`, conceptIdentityIdentity
	}
	_, err := e.Execute(ContextWithWayInFence(ctx, madeBy, person), fmt.Sprintf(statement, userRef(person), userRef(madeBy)))
	stored := storedVersionOf(t, other, concept, "made") != nil
	_, cleared := other.database().NewDelete().Model((*memorynodes.MemoryNode)(nil)).Where("id = ?", concept+":made").Exec(context.Background())
	require.NoError(t, cleared)
	return stored, err
}

// asItStands stores another version of a row, whatever today's rules say to it.
func asItStands(t *testing.T, e *MemQLEngine, concept, id, payload string) {
	t.Helper()
	_, err := e.database().NewInsert().Model(&memorynodes.MemoryNode{ID: concept + ":" + id, Concept: concept, Type: memorynodes.NodeTypeObject,
		CreatedAt: time.Now().UTC().Truncate(time.Microsecond), CreatedBy: "test-fixture", Schema: json.RawMessage(`{}`), Payload: json.RawMessage(payload)}).Exec(context.Background())
	require.NoError(t, err)
}

// A WAY IN AS AN OWNER IS STORED FOR THE INSTANCE OWNER ALONE, whichever of the two roles it
// is. The rows say who is one when it is stored.
func TestWhoseWayInIsStored(t *testing.T) {
	const (
		stored = iota
		refused
		unread
	)
	person := func(role string, active bool) string {
		return fmt.Sprintf(`{"primaryEmail": "one@example.test", "role": %q, "active": %t}`, role, active)
	}
	for name, is := range map[string]struct {
		madeBy, person string
		rows           map[string]string // the newest version of a person, or of the primary account
		want           int
	}{
		"a Developer, for the Organization Owner":                          {"staff", "recipient", nil, refused},
		"the Instance Owner, for the Organization Owner":                   {"operator", "recipient", nil, stored},
		"a Developer, for the Instance Owner":                              {"staff", "operator", nil, refused},
		"the Organization Owner, for the Instance Owner":                   {"recipient", "operator", nil, refused},
		"a Developer, for somebody else":                                   {"staff", "another", nil, stored},
		"a Developer, for an Instance Owner in another spelling":           {"staff", "another", map[string]string{"another": person(" Owner ", true)}, refused},
		"a Developer, for an Instance Owner who is suspended":              {"staff", "another", map[string]string{"another": person("owner", false)}, refused},
		"a Developer, for an Organization Owner who is suspended":          {"staff", "recipient", map[string]string{"recipient": person("viewer", false)}, refused},
		"an Instance Owner who is suspended, for the Organization Owner":   {"operator", "recipient", map[string]string{"operator": person("owner", false)}, refused},
		"somebody who was the Instance Owner, for the Organization Owner":  {"operator", "recipient", map[string]string{"operator": person("viewer", true)}, refused},
		"an Instance Owner whose row cannot be read":                       {"operator", "recipient", map[string]string{"operator": `[]`}, unread},
		"somebody without a row, for the Organization Owner":               {"nobody", "recipient", nil, refused},
		"somebody without a row, for somebody else":                        {"nobody", "another", nil, stored},
		"for somebody without a row":                                       {"staff", "nobody", nil, unread},
		"for somebody whose row cannot be read":                            {"staff", "another", map[string]string{"another": `[]`}, unread},
		"the primary account's row cannot be read":                         {"staff", "another", map[string]string{"self": `[]`}, unread},
		"the Instance Owner, and the primary account's row cannot be read": {"operator", "recipient", map[string]string{"self": `[]`}, stored},
	} {
		t.Run(name, func(t *testing.T) {
			e, other := ownerFixture(t, "")
			seedPrincipal(t, e, "another", "user")
			_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "claim"})
			require.NoError(t, err)
			handOn(t, e, "organization", "operator", "recipient")
			for id, payload := range is.rows {
				concept := conceptIdentityUser
				if id == "self" {
					concept = conceptAccount
				}
				asItStands(t, e, concept, id, payload)
			}
			for _, what := range []string{"a link", "a badge"} {
				there, err := storesWayIn(t, e, other, systemKeyWriter(), what, is.madeBy, is.person)
				require.Equal(t, is.want == stored, there, "%s: %v", what, err)
				switch is.want {
				case stored:
					require.NoError(t, err, what)
				case refused:
					require.ErrorIs(t, err, ErrBecameOwner, what)
				case unread:
					var refusal *BuiltinRefusal
					require.ErrorAs(t, err, &refusal, what)
					require.Equal(t, []any{int32(14), CodeOwnerUnread}, []any{refusal.Status, refusal.Code}, what)
				}
			}
		})
	}
}

// Each read behind that answer can fail, and so can taking the lock. Nothing is stored then, and
// whoever asks is told to try again. The lock of all authority comes before all that is read,
// and before the versions of the row that is stored.
func TestAWayInIsNotStoredWhenAReadFails(t *testing.T) {
	e, other := ownerFixture(t, "")
	seedPrincipal(t, e, "another", "user")
	var schema string
	require.NoError(t, e.database().QueryRow(`SELECT current_schema()`).Scan(&schema))

	broke := errors.New("the connection broke")
	fails, since := -1, []string(nil) // which statement fails, and those since the lock
	before := e.database()
	pool := bun.NewDB(sql.OpenDB(&dbtest.WatchedCommits{
		Connector: pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()), pgdriver.WithConnParams(map[string]any{"search_path": schema})),
		Before: func(statement string) error {
			if statement == accountAuthorityLock || since != nil {
				since = append(since, statement)
			}
			if fails >= 0 && len(since) == fails+1 {
				return broke
			}
			return nil
		},
		Commit: func(_ string, commit func() error) error { return commit() },
	}), pgdialect.New())
	pool.SetMaxOpenConns(1) // whatever is read with the lock is read by whoever has it
	t.Cleanup(func() {
		e.SetDatabaseGetter(func() *bun.DB { return before })
		_ = pool.Close()
	})
	e.SetDatabaseGetter(func() *bun.DB { return pool })

	there, err := storesWayIn(t, e, other, systemKeyWriter(), "a badge", "staff", "another")
	require.NoError(t, err)
	require.True(t, there)
	reads := 0
	for _, statement := range since[1:] {
		if strings.Contains(statement, "pg_advisory_xact_lock(1296387415") {
			break
		}
		reads++
	}
	require.Equal(t, 3, reads, "the maker, the person and the organization, and then the row's versions: %q", since)

	for fails = 0; fails <= reads; fails++ {
		since = nil
		there, err := storesWayIn(t, e, other, systemKeyWriter(), "a badge", "staff", "another")
		require.False(t, there, "statement %d", fails)
		var refusal *BuiltinRefusal
		require.ErrorAs(t, err, &refusal, "statement %d", fails)
		require.Equal(t, []any{int32(14), CodeOwnerUnread}, []any{refusal.Status, refusal.Code}, "statement %d", fails)
	}
}

// Whoever hangs up while a handover is under way has made nothing, and nobody refused them.
func TestAWayInIsNotStoredForWhoeverHangsUp(t *testing.T) {
	e, other := ownerFixture(t, "")
	seedPrincipal(t, e, "another", "user")
	held, err := other.database().BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = held.Rollback() }()
	_, err = held.Exec(accountAuthorityLock)
	require.NoError(t, err)
	ctx, hangUp := context.WithCancel(systemKeyWriter())
	defer hangUp()
	go func() {
		for waits := false; !waits; time.Sleep(5 * time.Millisecond) {
			if err := other.database().QueryRow(`SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND classid = 1297173610 AND NOT granted
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`).Scan(&waits); err != nil {
				break
			}
		}
		hangUp()
		_ = held.Rollback()
	}()
	there, err := storesWayIn(t, e, other, ctx, "a link", "staff", "another")
	require.False(t, there)
	require.Error(t, err)
	var refusal *BuiltinRefusal
	require.False(t, errors.As(err, &refusal), "%v", err)
}
