package memql

// unread_rights_db_test.go -- the rights that the engine and an app ask for once a call has
// passed the stream's gate, on a database: whatever is refused stores nothing.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"google.golang.org/grpc/codes"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/automations"
	"github.com/MemQL/Engine/component/automations/steps"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// cloakroom is an instance with an app that has one call of each kind. Each asks for a right
// over people, which a writer has by a grant of their own and not by their role. The app has
// one more builtin, which asks for nothing and says what it is told to, and a query of what is
// public.
type cloakroom struct {
	*placedPeople
	says func(context.Context) error
}

var cloakroomTree = fstest.MapFS{
	dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: parser.LanguageVersion, Edition: parser.Edition}.Render())},
	"concepts.memql": {Data: []byte(`
/// A coat that somebody left.
@rowAuthz(owner="ownerUserId")
concept coat {
  ownerUserId  string
}

/// What hangs on the wall.
@serverWritten
@rowAuthz(public, reason="Whoever comes in reads what hangs on the wall.")
concept sign {
  text  string!
}
`)},
	"shapes.memql": {Data: []byte(`use cloakroom.concepts.{ coat, sign }

@row
shape coat coatFull {
  row.id
}

@row
shape sign signFull {
  row.id
  text
}
`)},
	"queries.memql": {Data: []byte(`use cloakroom.concepts.{ coat, sign }
use cloakroom.shapes.{ coatFull, signFull }

/// Every coat.
@requiresCapability("update", "principal")
query coat coatsAll {
  shape  coatFull
}

/// Every sign.
query sign signsAll {
  shape  signFull
}
`)},
	"mutations.memql": {Data: []byte(`use cloakroom.concepts.{ coat }

/// Hangs up a coat.
@actor
@requiresCapability("update", "principal")
mutation coat hangCoat {
  args {
    coatId  string!
  }
  insert {
    id: args.coatId
    ownerUserId: actor.userId
  }
}
`)},
	"logic.memql": {Data: []byte(`use cloakroom.mutations.{ hangCoat }

/// Hangs up a coat and says which.
@requiresCapability("update", "principal")
logic hangAndTell {
  args {
    coatId  string!
  }
  hung := mutation hangCoat(coatId: args.coatId)
  return args.coatId
}
`)},
	"builtins.memql": {Data: []byte(`
/// Hangs up a coat.
@requiresCapability("update", "principal")
@executor("integration.cloakroom.hang")
builtin hangForThem {
  coatId  string!
}

/// Says what it is told to.
@executor("integration.cloakroom.say")
builtin say {
}
`)},
}

func newCloakroom(t *testing.T) *cloakroom {
	t.Helper()
	kinds := concept.All()
	memqldsl.RegisterTree("cloakroom", cloakroomTree)
	t.Cleanup(func() {
		memqldsl.UnregisterTree("cloakroom")
		concept.ReplaceAll(kinds)
	})
	c := &cloakroom{placedPeople: newPlacedPeople(t)}
	require.NoError(t, c.engine.RegisterIntegration(c))
	c.engine.SetLogicRunner(automations.NewLogicRunner(c.engine, steps.NewRegistry(), testLogger()))
	return c
}

func (*cloakroom) IntegrationName() string { return "cloakroom" }

func (c *cloakroom) Capabilities() []memqlengine.IntegrationCapability {
	return []memqlengine.IntegrationCapability{
		{Name: "hang", Handler: func(ctx context.Context, args map[string]any, _ int) ([]concept.MemoryNode, error) {
			return nil, c.hang(auth.ContextWithInternalOrigin(ctx), fmt.Sprint(args["coatId"]))
		}},
		{Name: "say", Handler: func(ctx context.Context, _ map[string]any, _ int) ([]concept.MemoryNode, error) {
			return nil, c.says(ctx)
		}},
	}
}

func (c *cloakroom) hang(ctx context.Context, coat string) error {
	_, err := c.engine.Execute(ctx, fmt.Sprintf("mutation hangCoat(coatId: %q)", coat))
	return err
}

// hangs is how many coats of that name are stored.
func (c *cloakroom) hangs(t *testing.T, coat string) int64 {
	t.Helper()
	count, err := c.db.NewSelect().Model((*concept.MemoryNode)(nil)).Where("id = ?", "v1:cloakroom:coat:"+coat).Count(context.Background())
	require.NoError(t, err)
	return count
}

// WHAT A CALL ASKS FOR ITSELF. Whoever really has no such right is told that they may not.
// While nobody can read whether they were granted it, they are told to try again, and
// nothing is stored either way. Then the same call goes through. Their credential stands all
// along, and none is counted as turned away.
//
// For each call the gate reads the grants twice, and then the engine once, for the right that
// the call names. So the sixth read is the engine's in the second call, and that one fails.
func TestARightThatACallAsksForIsNotMissingWhileItCannotBeRead(t *testing.T) {
	authtest.RolesDecide(t)
	c := newCloakroom(t)
	turnedAway := func() float64 {
		return metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonRevocationCheckError, metrics.CodeUnavailable)
	}
	before := turnedAway()
	theirs := []auth.Grant{{Verb: auth.VerbUpdate, Resource: auth.ResourcePrincipal, Effect: auth.GrantAllow}}
	for _, kind := range []struct {
		name, call string
		stores     int64
	}{
		{"query", "query coatsAll()", 0},
		{"mutation", "mutation hangCoat(coatId: %q)", 1},
		{"logic", "logic hangAndTell(coatId: %q)", 1},
		{"builtin", "builtin hangForThem(coatId: %q)", 1},
	} {
		for _, role := range []string{"user", "WRITER"} {
			t.Run(kind.name+" by a "+role, func(t *testing.T) {
				coat, call := kind.name+"-"+role, kind.call
				if kind.stores > 0 {
					call = fmt.Sprintf(call, coat)
				}
				grants := &unreadOnce{nth: 6}
				grantsAre(t, grants)
				s, cs, log := gateSignedIn(t, c.engine, map[string]any{"sub": "v1:identity:user:a-user", "sid": "a-session", "role": role})
				const refused = "requires the update on principal capability"

				driveGateQuery(t, s, "missing", call)
				ref := publicQueryError(t, awaitQueryError(t, cs, "missing"), codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld)
				loggedOnce(t, log, ref, "INFO", refused)

				grants.grants = theirs
				driveGateQuery(t, s, "unread", call)
				toldToTryAgain(t, cs, log, "unread", refused)
				assert.Zero(t, c.hangs(t, coat), "it is stored")

				driveGateQuery(t, s, "read", call)
				waitForQueryResult(t, cs, "read", 8*time.Second)
				assert.Equal(t, kind.stores, c.hangs(t, coat), "what is stored of it")
			})
		}
	}
	assert.Equal(t, before, turnedAway(), "credentials counted as turned away")
}

// unreadable fails every statement that has its text in it, while it has one.
type unreadable struct{ atomic.Pointer[string] }

func (u *unreadable) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if text := u.Load(); text != nil && strings.Contains(q.Query, *text) {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		return gone
	}
	return ctx
}

func (*unreadable) AfterQuery(context.Context, *bun.QueryEvent) {}

// WHILE NOBODY CAN SAY WHETHER A RIGHT WAS TAKEN FROM SOMEBODY, NOBODY IS SERVED BY IT. The role
// of each of these people gives them the right that the call names, or their place in an account
// gives them the right that an app asks for there. From some of them a grant takes it, one of
// their own or one of a group's. Their own grants, those of their groups, who is in which group
// and the groups themselves fail to be read in turn. Then they are all told to try again, and
// nothing is stored. Before and after it, on the same stream, each is answered by their right.
func TestNobodyIsServedByARightWhileItCannotBeReadWhetherTheyHaveIt(t *testing.T) {
	authtest.RolesDecide(t)
	c := newCloakroom(t)
	grants, memberships := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	c.engine.InstallGrantResolution()
	t.Cleanup(func() { auth.SetGrantSource(grants); auth.SetMembershipSource(memberships) })
	unread := &unreadable{}
	c.db.AddQueryHook(unread)

	// The account of a client, with two of its people in it.
	c.write(t, "v1:accounts:account", "acme", map[string]any{
		"name": "Acme", "ownerUserId": "v1:identity:user:acme-owner", "status": "active", "domainStatus": "unverified",
	})
	group := func(id, kind, account string, members ...string) {
		c.write(t, "v1:identity:group", id, map[string]any{"name": id, "kind": kind, "accountId": account, "status": "active", "ownerUserId": ""})
		for _, member := range members {
			c.write(t, "v1:identity:groupMembership", id+"-"+member, map[string]any{
				"groupId": "v1:identity:group:" + id, "userId": "v1:identity:user:" + member, "accountId": account,
				"origin": "added", "status": "active", "organizationRole": "developer",
			})
		}
	}
	for _, who := range []string{"acme-owner", "theirs", "theirs-too"} {
		c.write(t, "v1:identity:user", who, map[string]any{"displayName": who, "primaryEmail": who + "@example.test", "role": "user", "active": true})
	}
	group("acct-acme", "account", "v1:accounts:account:acme", "acme-owner", "theirs", "theirs-too")
	group("acme-quiet", "custom", "v1:accounts:account:acme", "theirs-too")
	group("restricted", "custom", "", "another-admin")
	for _, g := range []struct{ kind, subject, verb, resource string }{
		{auth.SubjectKindUser, "a-admin", auth.VerbUpdate, auth.ResourcePrincipal},
		{auth.SubjectKindGroup, "restricted", auth.VerbUpdate, auth.ResourcePrincipal},
		{auth.SubjectKindGroup, "acme-quiet", auth.VerbUpdate, auth.ResourceData},
	} {
		c.write(t, "v1:rbac:grant", auth.GrantRowID(g.kind, g.subject, g.verb, g.resource), map[string]any{
			"subjectKind": g.kind, "subjectId": g.subject, "verb": g.verb, "resourceType": g.resource, "effect": auth.GrantDeny, "active": true,
		})
	}

	coats := 0
	var coat string // the one that the next call is about
	c.says = func(ctx context.Context) error {
		if !c.engine.OrganizationCapable(ctx, "acme", auth.VerbUpdate, auth.ResourceData) {
			return fmt.Errorf("they change nothing there: %w", memqlengine.ErrCapabilityNotHeld)
		}
		return c.hang(auth.ContextWithInternalOrigin(ctx), coat)
	}
	inTheInstance, inTheAccount := func() string { return fmt.Sprintf("mutation hangCoat(coatId: %q)", coat) }, func() string { return "builtin say()" }
	for name, tc := range map[string]struct {
		who, role string
		call      func() string
		may       bool
	}{
		"a right of their role":                                  {"a-developer", "developer", inTheInstance, true},
		"one that a grant of their own takes":                    {"a-admin", "admin", inTheInstance, false},
		"one that a group's takes":                               {"another-admin", "admin", inTheInstance, false},
		"a right of their place in an account":                   {"theirs", "user", inTheAccount, true},
		"one that the account takes by a group that they are in": {"theirs-too", "user", inTheAccount, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, cs, log := gateSignedIn(t, c.engine, map[string]any{"sub": "v1:identity:user:" + tc.who, "sid": "a-session", "role": tc.role})
			asks := func() string {
				coats++
				coat = fmt.Sprintf("tried-%d", coats)
				driveGateQuery(t, s, coat, tc.call())
				return coat
			}
			goesByTheRight := func(when string) {
				t.Helper()
				request := asks()
				if tc.may {
					waitForQueryResult(t, cs, request, 8*time.Second)
					assert.EqualValues(t, 1, c.hangs(t, request), "%s: how often it is stored", when)
					return
				}
				publicQueryError(t, awaitQueryError(t, cs, request), codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld)
				assert.Zero(t, c.hangs(t, request), "%s: it is stored", when)
			}

			goesByTheRight("at first")
			for what, statement := range map[string]string{
				"their own grants":      "'subjectKind' = 'user'",
				"their groups' grants":  "'subjectKind' = 'group'",
				"who is in which group": "'v1:identity:groupMembership'",
				"the groups that exist": "'v1:identity:group'",
			} {
				t.Run(what, func(t *testing.T) {
					func() {
						unread.Store(&statement)
						defer unread.Store(nil)
						request := asks()
						ref := publicQueryError(t, awaitQueryError(t, cs, request), codes.Unavailable, "session_check_unavailable")
						loggedOnce(t, log, ref, "ERROR", "the session could not be checked just now; try again")
						assert.Zero(t, c.hangs(t, request), "it is stored")
					}()
					goesByTheRight("once it can be read")
				})
			}
		})
	}
}

// A VISITOR READS WHAT IS PUBLIC WHILE NOBODY CAN READ WHO MAY DO WHAT. No grant is theirs and
// they are in no group, so nothing that is unread could take a right from them. While no grant
// can be read, what is not for them is refused as ever: they are not told to try again.
func TestAVisitorIsServedWhileNoGrantCanBeRead(t *testing.T) {
	c := newCloakroom(t)
	grants, memberships := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	c.engine.InstallGrantResolution()
	t.Cleanup(func() { auth.SetGrantSource(grants); auth.SetMembershipSource(memberships) })
	unread := &unreadable{}
	c.db.AddQueryHook(unread)
	c.write(t, "v1:cloakroom:sign", "door", map[string]any{"text": "Mind the step"})

	s, cs := gateTestSessionLogging(t, c.engine, "", testLogger())
	cs.ctx, s.access = auth.ContextWithAnonymousActor(context.Background()), auth.AnonymousActor()
	statements := []string{"no statement", "'v1:identity:groupMembership'", "'v1:identity:group'", "'v1:rbac:grant'"}
	for _, statement := range statements {
		unread.Store(&statement)
		driveGateQuery(t, s, statement, "query signsAll()")
		signs := waitForQueryResult(t, cs, statement, 8*time.Second).GetResult().GetData()
		if assert.Len(t, signs, 1, "unread: %s", statement) {
			assert.Equal(t, "Mind the step", signs[0].AsInterface().(map[string]any)["text"])
		}
	}
	driveGateQuery(t, s, "refused", "query coatsAll()")
	publicQueryError(t, awaitQueryError(t, cs, "refused"), codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld)
}

// unreadOnce is a source of which one read fails, the nth that asks for a person's own grants.
type unreadOnce struct {
	sameGrants
	nth int64
}

func (g *unreadOnce) ActiveGrantsForUser(ctx context.Context, user string) ([]auth.Grant, error) {
	grants, err := g.sameGrants.ActiveGrantsForUser(ctx, user)
	if g.asked.Load() == g.nth {
		return nil, notRead
	}
	return grants, err
}

// THE GATE AND THE ENGINE EACH READ THE GRANTS FOR THEMSELVES. The gate asks whether the caller
// of a mutation may read data here, and whether they may create it, and reads the grants for
// each question. The engine asks whether they have the right that the call names. A right that
// could not be read is not held (auth.CapableFor), so the call ends at the question whose read
// failed, whatever the others would have found. Nothing is stored and nothing more is read, and
// whoever has the right is told to try again like whoever has it not. The read that failed says
// nothing of the next call on the same stream, which goes by the grants.
func TestACallEndsAtTheQuestionWhoseReadFailed(t *testing.T) {
	authtest.RolesDecide(t)
	c := newCloakroom(t)
	right := func(effect string) []auth.Grant {
		return []auth.Grant{{Verb: auth.VerbUpdate, Resource: auth.ResourcePrincipal, Effect: effect}}
	}
	const hasNoRight = "requires the update on principal capability"
	for name, tc := range map[string]struct {
		role   string
		grants []auth.Grant
		may    bool
	}{
		"their role has it":           {"admin", nil, true},
		"it was taken from them":      {"admin", right(auth.GrantDeny), false},
		"it was granted to them":      {"user", right(auth.GrantAllow), true},
		"nobody ever gave it to them": {"user", nil, false},
	} {
		for i, refused := range []string{`holds no read capability`, `holds no create capability`, hasNoRight} {
			nth := int64(i + 1)
			t.Run(fmt.Sprintf("%s, read %d", name, nth), func(t *testing.T) {
				grants := &unreadOnce{nth: nth}
				grants.grants = tc.grants
				grantsAre(t, grants)
				s, cs, log := gateSignedIn(t, c.engine, map[string]any{"sub": "v1:identity:user:in-no-group", "sid": "a-session", "role": tc.role})
				call := func(request string) (coat string) {
					coat = strings.ReplaceAll(fmt.Sprintf("%s-%d-%s", name, nth, request), " ", "-")
					driveGateQuery(t, s, request, fmt.Sprintf("mutation hangCoat(coatId: %q)", coat))
					return coat
				}

				coat := call("unread")
				toldToTryAgain(t, cs, log, "unread", refused)
				assert.Zero(t, c.hangs(t, coat), "it is stored")
				assert.Equal(t, nth, grants.asked.Load(), "how often the grants were read")

				coat = call("read")
				if tc.may {
					waitForQueryResult(t, cs, "read", 8*time.Second)
					assert.EqualValues(t, 1, c.hangs(t, coat), "how often it is stored")
					return
				}
				ref := publicQueryError(t, awaitQueryError(t, cs, "read"), codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld)
				loggedOnce(t, log, ref, "INFO", hasNoRight)
				assert.Zero(t, c.hangs(t, coat), "it is stored")
			})
		}
	}
}

// WHAT A BUILTIN REFUSES FOR. Its handler refuses for a right in the code for that, or in one
// of its own, and goes by what was read of the caller's rights. Where some of it could not be
// read, such a refusal waits. One that no right would lift does not: an argument, the order
// that things are done in, a person's own session. One that already says to try again keeps
// its code, and a failure stays one.
//
// An assistant is told the same of what the call itself was refused for. What its handler ran
// into on the way is no refusal of the call, as ever.
//
// Whoever calls may read and write here by grants of their own, which are read all along. What
// cannot be read is which groups they are in. So the gate lets each call through to its handler.
func TestWhatABuiltinRefusesForARightWaitsUntilItCanBeRead(t *testing.T) {
	authtest.RolesDecide(t)
	c := newCloakroom(t)
	grantsAre(t, &sameGrants{grants: []auth.Grant{
		{Verb: auth.VerbRead, Resource: auth.ResourceData, Effect: auth.GrantAllow},
		{Verb: auth.VerbCreate, Resource: auth.ResourceData, Effect: auth.GrantAllow},
	}})
	unread, memberships := &unreadable{}, "'v1:identity:groupMembership'"
	c.db.AddQueryHook(unread)
	type told struct {
		code   codes.Code
		reason string
	}
	again := told{codes.Unavailable, "session_check_unavailable"}
	says := func(err error) func(context.Context) error { return func(context.Context) error { return err } }
	refuses := func(code codes.Code, reason string) func(context.Context) error {
		return says(&memqlengine.BuiltinRefusal{Status: int32(code), Code: reason, Sentence: "it says so"})
	}
	for name, tc := range map[string]struct {
		says                    func(context.Context) error
		person, assistant       told // while everything can be read
		personThen, andThenOver told // once it cannot
	}{
		"a right they have not": {says(fmt.Errorf("it is: %w", memqlengine.ErrCapabilityNotHeld)),
			told{codes.PermissionDenied, "capability_not_held"}, told{codes.PermissionDenied, "capability_not_held"}, again, again},
		"a right, in its own words": {refuses(codes.PermissionDenied, "capability_not_held"),
			told{codes.PermissionDenied, "capability_not_held"}, told{codes.PermissionDenied, "capability_not_held"}, again, again},
		"their role beside another's": {refuses(codes.PermissionDenied, "target_outranks_caller"),
			told{codes.PermissionDenied, "target_outranks_caller"}, told{codes.PermissionDenied, "target_outranks_caller"}, again, again},
		"a right, on its way": {func(ctx context.Context) error { return c.hang(ctx, "on-its-way") },
			told{codes.PermissionDenied, "capability_not_held"}, told{codes.Internal, ""}, again, told{codes.Internal, ""}},
		"a person's own session": {func(context.Context) error { _, err := auth.RequirePersonSession(context.Background()); return err },
			told{codes.PermissionDenied, "person_session_required"}, told{codes.PermissionDenied, "person_session_required"},
			told{codes.PermissionDenied, "person_session_required"}, told{codes.PermissionDenied, "person_session_required"}},
		"what has to come first": {refuses(codes.FailedPrecondition, "last_owner"),
			told{codes.FailedPrecondition, "last_owner"}, told{codes.FailedPrecondition, "last_owner"},
			told{codes.FailedPrecondition, "last_owner"}, told{codes.FailedPrecondition, "last_owner"}},
		"an argument": {says(fmt.Errorf("it is: %w", memqlengine.ErrInvalidArgument)),
			told{codes.InvalidArgument, ""}, told{codes.InvalidArgument, "INVALID_ARGUMENT"},
			told{codes.InvalidArgument, ""}, told{codes.InvalidArgument, "INVALID_ARGUMENT"}},
		"to try again": {refuses(codes.Unavailable, "group_check_unavailable"),
			told{codes.Unavailable, "group_check_unavailable"}, told{codes.Internal, ""},
			told{codes.Unavailable, "group_check_unavailable"}, told{codes.Internal, ""}},
		"nothing, and fails": {says(errors.New("the hook broke")), told{codes.Internal, ""}, told{codes.Internal, ""}, told{codes.Internal, ""}, told{codes.Internal, ""}},
	} {
		c.says = tc.says
		for who, want := range map[string]struct{ read, unread told }{
			"a person":     {tc.person, tc.personThen},
			"an assistant": {tc.assistant, tc.andThenOver},
		} {
			t.Run(name+", to "+who, func(t *testing.T) {
				log := &logLines{}
				s, cs := gateTestSessionLogging(t, c.engine, auth.RoleWriter, log.logger())
				if who == "an assistant" {
					s.access.UserId = accountStreamUser
					s.service.sessionAccountSource = &people{in: []string{"a2"}}
					cs.ctx = auth.ContextWithAssistantSession(cs.ctx, auth.AssistantCaller{UserID: accountStreamUser, SessionID: "sess-1", Label: "helper", Account: "a2"})
				}
				defer unread.Store(nil)
				for _, now := range []struct {
					request string
					unread  *string
					want    told
				}{{"read", nil, want.read}, {"unread", &memberships, want.unread}, {"read again", nil, want.read}} {
					unread.Store(now.unread)
					driveGateQuery(t, s, now.request, "builtin say()")
					publicQueryError(t, awaitQueryError(t, cs, now.request), now.want.code, now.want.reason)
				}
				assert.Zero(t, c.hangs(t, "on-its-way"), "it is stored")
			})
		}
	}
}

// THE ACCOUNT THAT A SESSION WORKS IN is read as well, and an app refuses whoever works in
// none. While nobody can read which it is, that says nothing about them. That the session is
// another person's is an answer, and reading it again gives no other.
func TestTheAccountOfASessionIsNotMissingWhileItCannotBeRead(t *testing.T) {
	authtest.RolesDecide(t)
	c := newCloakroom(t)
	const refused = "they work in no account"
	c.says = func(ctx context.Context) error {
		if account, bound := auth.SessionAccountFromContext(ctx); !bound || account.Account == "" {
			return fmt.Errorf("%w: %s", memqlengine.ErrCapabilityNotHeld, refused)
		}
		return nil
	}
	grantsAre(t, &sameGrants{})
	client := auth.SessionAccount{Account: "client", SetBy: auth.SessionAccountChosen}
	for name, tc := range map[string]struct {
		account auth.SessionAccount
		err     error
		may     bool // once it can be read
	}{
		"they work in one":                {client, notRead, true},
		"they work in none":               {auth.SessionAccount{}, notRead, false},
		"the session is another person's": {client, fmt.Errorf("it is: %w", memqlengine.ErrSessionAccountMismatch), false},
	} {
		t.Run(name, func(t *testing.T) {
			src, log := &fakeSessionAccounts{answers: map[string]auth.SessionAccount{"sess-1": tc.account}, err: tc.err}, &logLines{}
			s := accountStream(t, src, ownClaims("sess-1"), nil)
			s.service.engine, s.logger = c.engine, log.logger()
			cs := s.stream.(*captureStream)
			mayNot := func(request string) {
				t.Helper()
				ref := publicQueryError(t, awaitQueryError(t, cs, request), codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld)
				loggedOnce(t, log, ref, "INFO", refused)
			}
			for _, request := range []string{"the first", "at once"} {
				driveGateQuery(t, s, request, "builtin say()")
				if tc.err != notRead {
					mayNot(request)
					continue
				}
				toldToTryAgain(t, cs, log, request, refused)
			}
			assert.Len(t, src.calls(), 1, "how often it was read within the moment")
			if tc.err != notRead {
				return
			}

			src.fail(nil)
			s.accessMu.Lock()
			s.sessionAcct.retryAt = time.Now()
			s.accessMu.Unlock()
			driveGateQuery(t, s, "read", "builtin say()")
			if !tc.may {
				mayNot("read")
				return
			}
			waitForQueryResult(t, cs, "read", 8*time.Second)

			// A request goes on as whoever the stream acted for when it began. Where that has
			// changed it is in no account, and no read failed.
			ctx, failures := auth.ContextWithReadFailures(context.Background())
			s.bindSessionAccountOf(ctx, &auth.AccessContext{UserId: accountStreamUser})
			assert.NoError(t, failures.Err())
		})
	}
}
