package memql

// unread_rights_db_test.go -- the rights that the engine and an app ask for once a call has
// passed the stream's gate, on a database: whatever is refused stores nothing.

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/MemQL/Engine/component/auth"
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
// one more builtin, which asks for nothing and says what it is told to.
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
`)},
	"shapes.memql": {Data: []byte(`use cloakroom.concepts.{ coat }

@row
shape coat coatFull {
  row.id
}
`)},
	"queries.memql": {Data: []byte(`use cloakroom.concepts.{ coat }
use cloakroom.shapes.{ coatFull }

/// Every coat.
@requiresCapability("update", "principal")
query coat coatsAll {
  shape  coatFull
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
func TestARightThatACallAsksForIsNotMissingWhileItCannotBeRead(t *testing.T) {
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
				grants := &sameGrants{}
				grantsAre(t, grants)
				s, cs, log := gateSignedIn(t, c.engine, map[string]any{"sub": "v1:identity:user:a-user", "sid": "a-session", "role": role})
				const refused = "requires the update on principal capability"

				driveGateQuery(t, s, "missing", call)
				ref := publicQueryError(t, awaitQueryError(t, cs, "missing"), codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld)
				loggedOnce(t, log, ref, "INFO", refused)

				grants.grants, grants.err = theirs, notRead
				driveGateQuery(t, s, "unread", call)
				toldToTryAgain(t, cs, log, "unread", refused)
				assert.Zero(t, c.hangs(t, coat), "it is stored")

				grants.err = nil
				driveGateQuery(t, s, "read", call)
				waitForQueryResult(t, cs, "read", 8*time.Second)
				assert.Equal(t, kind.stores, c.hangs(t, coat), "what is stored of it")
			})
		}
	}
	assert.Equal(t, before, turnedAway(), "credentials counted as turned away")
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
// each question. The engine asks whether they have the right that the call names. It remembers
// the grants of one subject for the call (auth.ContextWithGrantMemo), and also that it could not
// read them. Where a read fails, the role answers (auth.CapableFor): at the gate the one question
// that the read was made for, and in the engine whatever the call asks about that subject. So the
// engine goes by the grants though the gate could not read them. Whoever has the right is served.
// For whoever has not, nothing is stored, and they are told to try again, like everybody who is
// refused while some of their rights could not be read.
func TestAReadThatFailsAnswersNoOtherQuestion(t *testing.T) {
	c := newCloakroom(t)
	granted := auth.Grant{Verb: auth.VerbUpdate, Resource: auth.ResourcePrincipal, Effect: auth.GrantAllow}
	taken := auth.Grant{Verb: auth.VerbUpdate, Resource: auth.ResourcePrincipal, Effect: auth.GrantDeny}
	createsNothing := auth.Grant{Verb: auth.VerbCreate, Resource: auth.ResourceData, Effect: auth.GrantDeny}
	const hasNoRight, mayNotCreate = "requires the update on principal capability", `role \"user\" holds no create capability`
	for i, tc := range []struct {
		name    string
		role    string
		grants  []auth.Grant
		unread  int64  // which read fails
		refused string // nothing where the call is carried out
	}{
		{"it was taken from them, and the gate's first read fails", "admin", []auth.Grant{taken}, 1, hasNoRight},
		{"it was granted to them, and the gate's first read fails", "user", []auth.Grant{granted}, 1, ""},
		{"it was granted to them, and the engine's read fails", "user", []auth.Grant{granted}, 3, hasNoRight},
		{"they may create nothing, and the gate's first read fails", "user", []auth.Grant{createsNothing, granted}, 1, mayNotCreate},
		{"they may create nothing, and the gate cannot read that", "user", []auth.Grant{createsNothing, granted}, 2, ""},
		{"nor was it granted to them, and the gate cannot read that", "user", []auth.Grant{createsNothing}, 2, hasNoRight},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grants, reads := &unreadOnce{nth: tc.unread}, 3
			grants.grants = tc.grants
			grantsAre(t, grants)
			s, cs, log := gateSignedIn(t, c.engine, map[string]any{"sub": "v1:identity:user:in-no-group", "sid": "a-session", "role": tc.role})
			coat := fmt.Sprintf("unread-once-%d", i)
			driveGateQuery(t, s, "q1", fmt.Sprintf("mutation hangCoat(coatId: %q)", coat))
			if tc.refused == "" {
				waitForQueryResult(t, cs, "q1", 8*time.Second)
				assert.EqualValues(t, 1, c.hangs(t, coat), "how often it is stored")
			} else {
				toldToTryAgain(t, cs, log, "q1", tc.refused)
				assert.Zero(t, c.hangs(t, coat), "it is stored")
			}
			if tc.refused == mayNotCreate {
				reads = 2 // the gate's, and the engine is not asked
			}
			assert.EqualValues(t, reads, grants.asked.Load(), "how often the grants were read")
		})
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
func TestWhatABuiltinRefusesForARightWaitsUntilItCanBeRead(t *testing.T) {
	c := newCloakroom(t)
	grants := &sameGrants{}
	grantsAre(t, grants)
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
				for _, now := range []struct {
					request string
					err     error
					want    told
				}{{"read", nil, want.read}, {"unread", notRead, want.unread}, {"read again", nil, want.read}} {
					grants.err = now.err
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
