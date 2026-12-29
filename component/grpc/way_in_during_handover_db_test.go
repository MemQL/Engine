package memql

// A WAY IN THAT IS MADE AT THE MOMENT OF A HANDOVER. Whether somebody may make one for a
// person is asked before it is stored, and a handover ends those that are stored. Here the two
// meet. The handover comes between the question and the storing, or one of the two is held open
// in the database while the other begins. Nobody ever has one that somebody else made and that
// signs them in as an owner.

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// storedAs is the statement that stores each way in, and the kind of its row.
var storedAs = map[string]struct{ statement, concept string }{
	aLink:  {"mutation createEnrolmentToken(", "v1:identity:enrolmentToken"},
	aBadge: {"mutation createBadgeIdentity(", "v1:identity:identity"},
	aKey:   {"mutation createRecoveryKeyIdentity(", "v1:identity:identity"},
}

// meanwhile is the engine of the people page. Something else happens once, right before it
// executes a statement.
type meanwhile struct {
	*memqlengine.MemQLEngine
	statement string
	happens   func()
}

func (e *meanwhile) Execute(ctx context.Context, statement string) (*memqlengine.ExecuteResult, error) {
	if e.happens != nil && strings.HasPrefix(statement, e.statement) {
		e.happens()
		e.happens = nil
	}
	return e.MemQLEngine.Execute(ctx, statement)
}

// asksWhile is asks, and something happens once they were found to be somebody who may, right
// before a statement: the one that stores the way in, or one after it.
func (h *handedOver) asksWhile(t *testing.T, ctx context.Context, what, user, statement string, happens func()) (string, adminops.Result) {
	t.Helper()
	between := &meanwhile{MemQLEngine: h.engine, statement: statement, happens: happens}
	h.placedPeople.page.Engine = between
	defer func() { h.placedPeople.page.Engine = h.engine }()
	with, res := h.asks(ctx, what, user)
	require.Nil(t, between.happens, "%s for %s did not come to %s: %s", what, user, statement, res.ErrorMessage)
	return with, res
}

// othersWaysIn is what works of what somebody else made for a person, going by the rows.
func (h *handedOver) othersWaysIn(t *testing.T, user string) (work []string) {
	t.Helper()
	var rows []concept.MemoryNode
	require.NoError(t, h.db.NewSelect().Model(&rows).DistinctOn("id").
		Where("concept IN ('v1:identity:enrolmentToken', 'v1:identity:identity')").Where("payload->>'userId' = ?", "v1:identity:user:"+user).
		OrderExpr(`id ASC, "createdAt" DESC`).Scan(context.Background()))
	for _, row := range rows {
		var way struct {
			IssuedBy, RevokedAt string
			Active              bool
			Credentials         struct{ RegisteredBy, MintedBy string }
		}
		require.NoError(t, json.Unmarshal(row.Payload, &way))
		if by := way.IssuedBy + way.Credentials.RegisteredBy + way.Credentials.MintedBy; by != "v1:identity:user:"+user && (way.Active || way.IssuedBy != "" && way.RevokedAt == "") {
			work = append(work, row.ID+" by "+by)
		}
	}
	return work
}

// theOperator is whoever has the operator's key, as the stream knows them.
func theOperator() context.Context {
	claims := map[string]any{"sub": auth.OperatorSubject, "role": "owner", auth.OperatorClaimKey: map[string]any{"source": "operator_key"}}
	return auth.ContextWithToken(auth.ContextWithClaims(auth.ContextWithAccess(context.Background(), auth.FallbackFromClaims(claims)), claims), auth.BuildTokenInfo(claims))
}

// becameOwner requires that a way in was refused because its person is an owner by now, and
// that nothing of it is there.
func (h *handedOver) becameOwner(t *testing.T, what, user, with string, res adminops.Result) {
	t.Helper()
	assert.False(t, res.OK, "%s for %s was made", what, user)
	assert.EqualValues(t, adminops.CodePermissionDenied, res.Code, res.ErrorMessage)
	assert.Equal(t, "became_owner", res.Reason, res.ErrorMessage)
	assert.Empty(t, res.EnrolmentURL+res.RecoveryKey, "something to sign in with came back")
	assert.Empty(t, h.othersWaysIn(t, user))
	if with != "" {
		assert.NotEmpty(t, h.refused(t, what, with), "%s signs somebody in as %s, who is an owner", what, user)
	}
}

func TestAHandoverComesBetweenTheQuestionAndTheStoringOfAWayIn(t *testing.T) {
	authtest.BothWays(t, aHandoverComesBetweenTheQuestionAndTheStoringOfAWayIn)
}

func aHandoverComesBetweenTheQuestionAndTheStoringOfAWayIn(t *testing.T) {
	for _, role := range ownerRoles() {
		t.Run(role, func(t *testing.T) {
			h, owner := newHandedOver(t), "a-owner"
			for what, person := range map[string]string{aLink: "a-viewer", aBadge: "another-viewer", aKey: "a-user"} {
				h.invite(t, role, owner, person)
				with, res := h.asksWhile(t, as("a-admin", "admin"), what, person, storedAs[what].statement, func() { require.NoError(t, h.accept(person)) })
				h.becameOwner(t, what, person, with, res)
				entries := h.entries(t, map[string]string{aLink: "enrolment_link_issued", aBadge: "badge_registered", aKey: "recovery_key_rotated"}[what])
				if assert.Len(t, entries, 1, what) {
					assert.Equal(t, []any{"blocked", "became_owner"}, []any{entries[0]["outcome"], entries[0]["failureReason"]}, what)
				}
				owner = person
			}
		})
	}
}

// A recovery key is claimed once it is stored, and the one from before it is ended. A handover
// that comes in between ends the new one, and leaves the person the one that they made.
func TestAHandoverLeavesAnOwnRecoveryKeyThatIsBeingReplaced(t *testing.T) {
	authtest.BothWays(t, aHandoverLeavesAnOwnRecoveryKeyThatIsBeingReplaced)
}

func aHandoverLeavesAnOwnRecoveryKeyThatIsBeingReplaced(t *testing.T) {
	for _, role := range ownerRoles() {
		t.Run(role, func(t *testing.T) {
			h, owner := newHandedOver(t), "a-owner"
			for person, statement := range map[string]string{"a-admin": "mutation claimRecoveryKey(", "another-admin": "mutation deactivateRecoveryKey("} {
				own := h.makes(t, aKey, person, "admin", person)
				h.invite(t, role, owner, person)
				by := as("a-developer", "developer")
				if auth.PlacesDecide() {
					by = as(owner, "owner") // a Manager makes none for another
				}
				with, res := h.asksWhile(t, by, aKey, person, statement, func() { require.NoError(t, h.accept(person)) })
				h.becameOwner(t, aKey, person, with, res)
				assert.Empty(t, h.refused(t, aKey, own), "%s: their own key", person)
				owner = person
			}
		})
	}
}

// Whoever may make one for an owner makes it at that moment too, and so does anybody for
// somebody who takes nothing over. An Instance Owner who hands the instance on is none by then.
func TestAHandoverKeepsNobodyFromAWayInWhoMayMakeIt(t *testing.T) {
	authtest.BothWays(t, aHandoverKeepsNobodyFromAWayInWhoMayMakeIt)
}

func aHandoverKeepsNobodyFromAWayInWhoMayMakeIt(t *testing.T) {
	for _, role := range ownerRoles() {
		t.Run(role, func(t *testing.T) {
			h, owner := newHandedOver(t), "a-owner"
			asked := func(what, by string, ctx context.Context, person, takesOver string, mayMake bool) {
				t.Helper()
				h.invite(t, role, owner, takesOver)
				with, res := h.asksWhile(t, ctx, what, person, storedAs[what].statement, func() { require.NoError(t, h.accept(takesOver)) })
				owner = takesOver
				if !mayMake {
					h.becameOwner(t, what, person, with, res)
				} else if assert.True(t, res.OK, "%s for %s by %s: %s", what, person, by, res.ErrorMessage) {
					assert.Empty(t, h.refused(t, what, with), "%s for %s by %s", what, person, by)
				}
			}
			for what, themselves := range map[string]string{aLink: "another-developer", aBadge: "a-lead", aKey: "another-admin"} {
				asked(what, "themselves", as(themselves, h.stored(t, "v1:identity:user:"+themselves, "role")), themselves, themselves, true)
				asked(what, "the operator's key", theOperator(), "a-viewer", "a-viewer", true)
				asked(what, "an Admin", as("a-admin", "admin"), "another-viewer", "a-user", true)
				instanceOwner := "a-owner"
				if role == "instance" {
					instanceOwner = owner
				}
				asked(what, "the Instance Owner", as(instanceOwner, "owner"), "a-viewer", "a-viewer", role == "organization")
			}
		})
	}
}

// The locks of these tests in the database: a handover waits for the first when it commits, and
// a way in for the second when it is stored.
const (
	theHandover = 1
	theStoring  = 2
)

// opened has both wait for a lock of the test, whenever it has it.
func (h *handedOver) opened(t *testing.T) {
	t.Helper()
	_, err := h.db.ExecContext(context.Background(), `
		CREATE FUNCTION held() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(7, TG_ARGV[0]::int); RETURN NEW; END $$;
		CREATE CONSTRAINT TRIGGER held AFTER UPDATE ON identity_ownership DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION held(1);
		CREATE TRIGGER held BEFORE INSERT ON "MemoryNodes" FOR EACH ROW WHEN (NEW.concept IN ('v1:identity:enrolmentToken', 'v1:identity:identity')) EXECUTE FUNCTION held(2)`)
	require.NoError(t, err)
}

// holds has the test take one of the two, until it lets go.
func (h *handedOver) holds(t *testing.T, which int) (letGo func()) {
	t.Helper()
	tx, err := h.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	_, err = tx.ExecContext(context.Background(), `SELECT pg_advisory_xact_lock(7, ?)`, which)
	require.NoError(t, err)
	return func() { require.NoError(t, tx.Rollback()) }
}

// waits reports whether somebody waits for a lock of two numbers in this database.
func (h *handedOver) waits(t *testing.T, one, two int) (waits bool) {
	t.Helper()
	require.NoError(t, h.db.QueryRowContext(context.Background(),
		`SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND classid = ? AND objid = ? AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`, one, two).Scan(&waits))
	return waits
}

const theLockOfAllAuthority = 1297173610 // component/memql, accountAuthorityLock

func TestAWayInAndAHandoverAtTheSameMoment(t *testing.T) {
	authtest.BothWays(t, aWayInAndAHandoverAtTheSameMoment)
}

func aWayInAndAHandoverAtTheSameMoment(t *testing.T) {
	soon := func(t *testing.T, is func() bool, what string) {
		t.Helper()
		require.Eventually(t, is, 10*time.Second, 5*time.Millisecond, what)
	}
	type answer struct {
		with string
		res  adminops.Result
	}
	for _, role := range ownerRoles() {
		t.Run(role, func(t *testing.T) {
			h, owner := newHandedOver(t), "a-owner"
			h.opened(t)
			people := []string{"a-viewer", "another-viewer", "a-user", "a-lead", "a-guide", "another-guide"}
			for _, first := range []int{theHandover, theStoring} {
				for _, what := range []string{aLink, aBadge, aKey} {
					person := people[0]
					people = people[1:]
					h.invite(t, role, owner, person)
					made, accepted := make(chan answer, 1), make(chan error, 1)
					makes := func() {
						with, res := h.asks(as("a-admin", "admin"), what, person)
						made <- answer{with, res}
					}
					accepts := func() { accepted <- h.accept(person) }

					// The first is as good as stored when the second begins, which waits for it or
					// goes by what was there before it.
					letGo := h.holds(t, first)
					if first == theHandover {
						go accepts()
						soon(t, func() bool { return h.waits(t, 7, theHandover) }, "the handover does not commit")
						go makes()
						soon(t, func() bool { return len(made) > 0 || h.waits(t, theLockOfAllAuthority, 0) }, what)
					} else {
						go makes()
						soon(t, func() bool { return h.waits(t, 7, theStoring) }, what+" is not stored")
						go accepts()
						soon(t, func() bool { return len(accepted) > 0 || h.waits(t, theLockOfAllAuthority, 0) }, "the handover")
					}
					letGo()
					require.NoError(t, <-accepted)
					got := <-made
					owner = person

					if first == theHandover {
						h.becameOwner(t, what, person, got.with, got.res)
						continue
					}
					// A key is claimed after it is stored, and the handover may come before that.
					assert.True(t, got.res.OK || what == aKey, "%s for %s, stored first: %s", what, person, got.res.ErrorMessage)
					assert.Empty(t, h.othersWaysIn(t, person), "%s for %s, stored first", what, person)
					if got.with != "" {
						assert.Equal(t, howRefused[what], h.refused(t, what, got.with), "%s for %s, stored first", what, person)
					}
				}
			}
		})
	}
}

// Who the owners are could not be read when a way in was about to be stored. That says nothing
// about anybody, so none is stored, and whoever asked tries again.
func TestAWayInIsNotStoredWhenNobodyCanSayWhoTheOwnersAre(t *testing.T) {
	authtest.BothWays(t, aWayInIsNotStoredWhenNobodyCanSayWhoTheOwnersAre)
}

func aWayInIsNotStoredWhenNobodyCanSayWhoTheOwnersAre(t *testing.T) {
	h := newHandedOver(t)
	h.handOn(t, ownerRoles()[0], "a-owner", "a-lead")
	for what := range storedAs {
		number := "4711"
		asks := func() (string, adminops.Result) {
			if what != aBadge {
				return h.asks(as("a-admin", "admin"), what, "a-viewer")
			}
			_, res := h.placedPeople.page.RegisterBadge(as("a-admin", "admin"), adminops.BadgeRegistration{BadgeId: number, Label: "floor", OwnerUserId: "v1:identity:user:a-viewer"})
			return number, res
		}
		at := time.Now().UTC().Truncate(time.Microsecond)
		h.placedPeople.page.Engine = &meanwhile{MemQLEngine: h.engine, statement: storedAs[what].statement, happens: func() {
			_, err := h.db.NewInsert().Model(&concept.MemoryNode{ID: "v1:accounts:account:self", Concept: "v1:accounts:account", Type: concept.NodeTypeObject,
				CreatedAt: at, CreatedBy: "test-fixture", Schema: json.RawMessage(`{}`), Payload: json.RawMessage(`[]`)}).Exec(context.Background())
			require.NoError(t, err)
		}}
		_, res := asks()
		h.placedPeople.page.Engine = h.engine
		assert.False(t, res.OK, what)
		assert.Equal(t, []any{int32(adminops.CodeUnavailable), "owner_unreadable"}, []any{res.Code, res.Reason}, "%s: %s", what, res.ErrorMessage)
		assert.Empty(t, res.EnrolmentURL+res.RecoveryKey, what)
		assert.Empty(t, h.othersWaysIn(t, "a-viewer"), what)

		_, err := h.db.NewDelete().Model((*concept.MemoryNode)(nil)).Where(`id = 'v1:accounts:account:self' AND "createdAt" = ?`, at).Exec(context.Background())
		require.NoError(t, err)
		with, res := asks()
		require.True(t, res.OK, "%s, once more: %s", what, res.ErrorMessage)
		require.Empty(t, h.refused(t, what, with), what)
		_, err = h.db.NewDelete().Model((*concept.MemoryNode)(nil)).Where("concept = ?", storedAs[what].concept).Where("payload->>'userId' = 'v1:identity:user:a-viewer'").Exec(context.Background())
		require.NoError(t, err)
	}
}

// Many of each at the same moment, and uses of what is there. They take locks of each other, and
// nobody waits for good.
func TestManyWaysInAndHandoversAtTheSameMomentAllEnd(t *testing.T) {
	authtest.BothWays(t, manyWaysInAndHandoversAtTheSameMomentAllEnd)
}

func manyWaysInAndHandoversAtTheSameMomentAllEnd(t *testing.T) {
	h := newHandedOver(t)
	owns := map[string]string{"organization": "a-owner", "instance": "a-owner"}
	for round := range 12 {
		role := ownerRoles()[round%len(ownerRoles())]
		owner, person := owns[role], []string{"a-viewer", "a-guide", "a-user", "a-lead"}[round%4]
		inUse := h.makes(t, aBadge, "a-admin", "admin", person)
		h.invite(t, role, owner, person)
		var all sync.WaitGroup
		for what := range storedAs {
			for _, user := range []string{person, person, "another-viewer"} {
				all.Go(func() {
					_, res := h.asks(as("a-admin", "admin"), what, user)
					switch {
					case res.OK, user == person && res.Code == adminops.CodePermissionDenied: // before the handover, and after it
					case what == aKey && strings.Contains(res.ErrorMessage, memqlengine.ErrRowVersionChanged.Error()): // the handover or another key came first
					default:
						assert.Fail(t, res.ErrorMessage, "round %d: %s for %s: %d %s", round, what, user, res.Code, res.Reason)
					}
				})
			}
		}
		all.Go(func() { h.refused(t, aBadge, inUse) })
		all.Go(func() { assert.NoError(t, h.accept(person), "round %d", round) })
		all.Wait()
		require.Empty(t, h.othersWaysIn(t, person), "round %d: %s has the role %s", round, person, role)
		owns[role] = person
	}
}
