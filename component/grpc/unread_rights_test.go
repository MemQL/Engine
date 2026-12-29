package memql

// unread_rights_test.go -- what a call is told that was refused while a right of its
// caller's could not be read.
//
// What somebody may do is their role, what was granted to them or to a group of theirs, and
// the accounts they are in. Each of these is a row. While it cannot be read, nobody knows
// whether they have the right. So nothing is carried out, and they are told to try again,
// where whoever really has no such right is told that they may not.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// notRead is why nothing can be read here.
var notRead = errors.New("statement timeout")

// toldToTryAgain checks the answer to a call whose caller nobody could check: the code that
// a client over HTTP gets, and nothing of the cause. The node's log says what was refused and
// what could not be read.
func toldToTryAgain(t *testing.T, cs *captureStream, log *logLines, request, refused string) {
	t.Helper()
	ref := publicQueryError(t, awaitQueryError(t, cs, request), codes.Unavailable, "session_check_unavailable")
	loggedOnce(t, log, ref, "ERROR", "the session could not be checked just now; try again", refused, notRead.Error())
}

// clerkRole is a catalog with one role in it, which may do nothing by itself.
type clerkRole struct{}

func (clerkRole) Rank(slug string) (int, bool)      { return 75, slug == "clerk" }
func (clerkRole) Name(string) string                { return "Clerk" }
func (clerkRole) Holds(string, string, string) bool { return false }
func (clerkRole) Grants(string) []auth.VerbResource { return nil }
func (clerkRole) Scope(string) string               { return "" }
func (clerkRole) Active(slug string) bool           { return slug == "clerk" }

// SOMEBODY MAY DO MORE WITH DATA THAN THEIR ROLE SAYS, by a grant of their own. While nobody
// can read the grants, nobody can say that they may not. The first question that the gate asks
// then ends the call, which is whether they may read here at all. The same call on the same
// stream goes by the grants as soon as they are read again, whatever they say then.
func TestExecuteQueryGate_ARightThatCouldNotBeReadIsNotOneThatIsMissing(t *testing.T) {
	authtest.RolesDecide(t)
	eng := gateTestEngine(t)
	before := auth.InstalledCapabilityCatalog()
	t.Cleanup(func() { auth.SetCapabilityCatalog(before) })
	for _, half := range []struct {
		name    string
		catalog auth.CapabilityCatalog // the roles that ship, where there is none
		roles   []string
		verb    string
		call    string
		refused string
	}{
		{"reading", clerkRole{}, []string{"clerk", " Clerk"}, auth.VerbRead, "query " + gateReadQuery, `role "clerk" holds no read capability`},
		{"writing", nil, []string{"reader", "READER", "viewer"}, auth.VerbCreate, "mutation " + gateMutationQuery, `role "reader" holds no create capability`},
	} {
		auth.SetCapabilityCatalog(half.catalog)
		for _, role := range half.roles {
			for _, id := range []string{"v1:identity:user:gate-reader", "gate-reader"} {
				t.Run(fmt.Sprintf("%s, %q as %s", half.name, role, id), func(t *testing.T) {
					theirs := []auth.Grant{{Verb: half.verb, Resource: auth.ResourceData, Effect: auth.GrantAllow, SubjectId: id}}
					grants := &sameGrants{}
					grantsAre(t, grants)
					s, cs, log := gateSignedIn(t, eng, map[string]any{"sub": id, "sid": "a-session", "role": role})
					for step, now := range []struct {
						grants []auth.Grant
						err    error
					}{{}, {theirs, notRead}, {theirs, nil}, {nil, notRead}, {}} {
						grants.grants, grants.err = now.grants, now.err
						if now.err != nil {
							request := fmt.Sprintf("unread-%d", step)
							driveGateQuery(t, s, request, half.call)
							asked := strings.Replace(half.refused, "no create capability", "no read capability", 1)
							toldToTryAgain(t, cs, log, request, strings.ReplaceAll(asked, `"`, `\"`))
							continue
						}
						said := gateSays(t, s, cs, log, half.call)
						if may := now.grants != nil; may != (said == "") || !may && !strings.Contains(said, half.refused) {
							t.Errorf("step %d, with %v: answered %q", step, now.grants, said)
						}
					}
				})
			}
		}
	}
}

// WHAT NO RIGHT WOULD CHANGE IS SAID ALL THE SAME. An assistant changes something only
// through a builtin, and is let into one account, for as long as its person is in it. Neither
// goes by their role, so both are said while nobody can read it. And whoever has hung up is
// no failure of the node's: that is what ended the read.
func TestExecuteQueryGate_ARefusalThatNoRightWouldLiftStaysAsItIs(t *testing.T) {
	eng := gateTestEngine(t)
	grantsAre(t, &sameGrants{err: notRead})

	for name, tc := range map[string]struct {
		in      []string // the accounts that its person is in
		refused string
	}{
		"an assistant's call that writes by itself":       {[]string{"a2"}, "only through a builtin"},
		"an assistant whose person is out of the account": {nil, "the person is not in the account"},
	} {
		t.Run(name, func(t *testing.T) {
			log := &logLines{}
			s, cs := gateTestSessionLogging(t, eng, auth.RoleReader, log.logger())
			s.access.UserId = accountStreamUser
			s.accessUnread, s.accessRetryAt = notRead, time.Now().Add(time.Hour)
			s.service.sessionAccountSource = &people{in: tc.in}
			cs.ctx = auth.ContextWithAssistantSession(cs.ctx, auth.AssistantCaller{UserID: accountStreamUser, SessionID: "sess-1", Label: "helper", Account: "a2"})
			driveGateQuery(t, s, "q1", "mutation "+gateMutationQuery)
			ref := publicQueryError(t, awaitQueryError(t, cs, "q1"), codes.PermissionDenied, memqlengine.CodeCapabilityNotHeld)
			loggedOnce(t, log, ref, "INFO", tc.refused)
		})
	}

	t.Run("whoever has hung up", func(t *testing.T) {
		s, cs, log := gateSignedIn(t, eng, map[string]any{"sub": "gate-reader", "sid": "a-session", "role": "reader"})
		ctx, leave := context.WithCancel(cs.ctx)
		leave()
		cs.ctx = ctx
		driveGateQuery(t, s, "q1", "mutation "+gateMutationQuery)
		loggedOnce(t, log, publicQueryError(t, awaitQueryError(t, cs, "q1"), codes.Canceled, ""), "INFO")
	})
}

// readableRow is one person's row, which can be read or not, and how often it was asked for.
type readableRow struct {
	role  string // what it says of their role, once it can be read
	asked []string
}

func (r *readableRow) resolver() *auth.IdentityResolver {
	return auth.NewIdentityResolver(auth.QueryRunnerFunc(func(_ context.Context, query string) (any, error) {
		r.asked = append(r.asked, query)
		if r.role == "" {
			return nil, notRead
		}
		return map[string]any{"role": r.role, "active": true}, nil
	}), nil)
}

// windowPasses lets a stream read again what it could not read a moment ago.
func (s *streamSession) windowPasses() {
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	s.accessRetryAt = time.Now()
}

// A ROLE IS A RIGHT THAT IS READ, TOO. The token of an app's run names a person and no role.
// Until their row is read the run may do no more than read, and is not told that it may not
// write. A later call on the same stream reads the row again, though not every one of them
// does at once, and goes by the role on it from then on.
func TestARoleThatCouldNotBeReadIsReadAgain(t *testing.T) {
	authtest.RolesDecide(t)
	eng, f := gateTestEngine(t), newStreamStandingFixture(t)
	const refused = `role "reader" holds no create capability`
	for role, says := range map[string]string{"writer": "", "WRITER": "", "reader": refused} {
		t.Run(role, func(t *testing.T) {
			row, log := &readableRow{}, &logLines{}
			s, cs := f.onAppRun(t, f.appRunToken(t), row.resolver())
			s.service.engine, s.logger = eng, log.logger()
			write := func(request string) {
				t.Helper()
				driveGateQuery(t, s, request, "mutation "+gateMutationQuery)
				toldToTryAgain(t, cs, log, request, strings.ReplaceAll(refused, `"`, `\"`))
			}

			write("the first")
			assert.Empty(t, gateSays(t, s, cs, log, "query "+gateReadQuery), "whoever only reads is refused")
			row.role = role
			write("at once")
			assert.Len(t, row.asked, 1, "how often the row was read within the moment")

			s.windowPasses()
			for range 2 {
				said := gateSays(t, s, cs, log, "mutation "+gateMutationQuery)
				assert.True(t, says == "" && said == "" || says != "" && strings.Contains(said, says), "answered %q, want %q", said, says)
			}
			assert.Len(t, row.asked, 2, "how often the row was read")
		})
	}

	// A person is found by the whole id. Neither the bare one nor none at all names anybody, so
	// no row is asked for and none failed.
	for name, subject := range map[string]string{"the bare id": memqlengine.BareShortId(accountStreamUser), "nobody": ""} {
		t.Run("named by "+name, func(t *testing.T) {
			row, log := &readableRow{}, &logLines{}
			s := accountStream(t, &fakeSessionAccounts{}, map[string]any{"sub": subject, "role": "reader"}, nil)
			s.service.engine, s.service.identityResolver, s.logger = eng, row.resolver(), log.logger()
			said := gateSays(t, s, s.stream.(*captureStream), log, "mutation "+gateMutationQuery)
			assert.Contains(t, said, refused)
			assert.Empty(t, row.asked)
		})
	}
}

// WITH THE ROLE GOES WHAT THE STREAM WORKED OUT FOR IT: which account the session works in, and
// what an event is judged by. A person whose row is read late is in their own session from
// then on, as one whose row was read at once.
func TestAStreamWhoseRowIsReadLateIsThePersonsOwnFromThenOn(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	row := &readableRow{}
	s := accountStream(t, &fakeSessionAccounts{answers: map[string]auth.SessionAccount{"sess-1": {Account: "client", SetBy: auth.SessionAccountChosen}}}, ownClaims("sess-1"), nil)
	s.service.engine, s.service.identityResolver = gateTestEngine(t), row.resolver()
	judgedBy := func() (own bool, account string) {
		_, actor := s.callerContext()
		ctx := auth.ContextWithAccess(s.rankScopeContext(actor), actor)
		bound, _ := auth.SessionAccountFromContext(ctx)
		return auth.RoleIsOwnSession(ctx), bound.Account
	}

	own, account := judgedBy()
	assert.False(t, own, "a role that nobody read is taken for the person's own")
	assert.Empty(t, account)

	row.role = "writer"
	s.windowPasses()
	own, account = judgedBy()
	assert.True(t, own)
	assert.Equal(t, "client", account)
}

// A ROW IS READ AGAIN FOR WHOEVER THE STREAM ACTS AS. One that has gone on with another
// person's token does not go back to whoever opened it, whose row could not be read then.
func TestAStreamThatWentOnReadsNoRoleOfWhoeverOpenedIt(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceMember)
	const another, theirSession = "v1:identity:user:stream-another", "stream-session-2"
	f, row := newStreamStandingFixture(t), &readableRow{}
	f.rows.set(func(r *streamRows) { r.epochs[another], r.revoked[theirSession] = 0, false })
	s, cs := f.sessionOn(t, f.token(t, 0))
	s.service.identityResolver = row.resolver()
	require.Equal(t, streamStandingUser, s.ensureAccess(cs.Context()).UserId)

	row.role = "writer"
	token, _, err := f.iss.IssueAccessToken(identity.IssueInput{UserId: another, SessionId: theirSession, Role: "writer"}, time.Now().UTC())
	require.NoError(t, err)
	require.True(t, rotate(t, s, cs, token).GetOk())
	s.windowPasses()
	ctx, failures := auth.ContextWithReadFailures(cs.Context())
	assert.Equal(t, another, s.ensureAccess(ctx).UserId)
	assert.NoError(t, failures.Err(), "their own row was read")
	assert.Len(t, row.asked, 2, "how often a row was read")
}
