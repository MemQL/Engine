package memql

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// authorityVersions is how many versions are stored of all rows that say who may do what.
func authorityVersions(t *testing.T, e *MemQLEngine) (n int) {
	t.Helper()
	require.NoError(t, e.database().NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept IN (?)`,
		bun.In(slices.Collect(maps.Keys(authorityKinds)))).Scan(context.Background(), &n))
	return n
}

// notShownYet holds that somebody was refused because nobody has shown their address.
func notShownYet(t *testing.T, err error, what string) {
	t.Helper()
	var refusal *BuiltinRefusal
	require.True(t, errors.As(err, &refusal), "%s: %v", what, err)
	require.Equal(t, "address_not_shown", refusal.Code, what)
	require.EqualValues(t, 9, refusal.Status, what)
}

// managesOthers is every way in which somebody has the server write who else comes in, or what
// somebody else may do, each as its handler writes it for them. The rows that it changes are
// another person's, "member".
func managesOthers(t *testing.T, e *MemQLEngine, uid string) map[string]func(context.Context) error {
	t.Helper()
	soon, made := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano), uniqueSuffix("others-"+uid)
	row := func(concept, what string, payload map[string]any) string {
		id := made + "-" + what
		seedAuthorityFixture(t, e, concept, id, payload)
		return id
	}
	says := func(statement string, args ...any) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := e.Execute(auth.ContextWithInternalOrigin(ctx), fmt.Sprintf(statement, args...))
			return err
		}
	}
	credential := func(statement string, args ...any) func(context.Context) error {
		return func(ctx context.Context) error { return says(statement, args...)(asTheServer(ctx)) }
	}
	seedGroup(t, e, "acct-self", "Primary", "account", "self")
	return map[string]func(context.Context) error{
		"an invitation":                       says(`mutation createUserInvitation(invitationId: %q, email: "second@example.test", tokenHash: "h", expiresAt: %q, inviterId: %q, inviterName: "x", role: "viewer", groupIds: ["acct-self"], accountId: "self", accountRole: "member")`, made+"-new", soon, uid),
		"an invitation in another's name":     says(`mutation createUserInvitation(invitationId: %q, email: "other@example.test", tokenHash: "h0", expiresAt: %q, inviterId: "adm", inviterName: "x", role: "viewer", groupIds: ["acct-self"], accountId: "self", accountRole: "member")`, made+"-named", soon),
		"a link for somebody else's passkey":  credential(`mutation createEnrolmentToken(enrolmentId: %q, userId: "member", tokenHash: "h1", issuedBy: %q, expiresAt: %q)`, made+"-theirs", uid, soon),
		"a link for their own passkey":        credential(`mutation createEnrolmentToken(enrolmentId: %q, userId: %q, tokenHash: "h2", issuedBy: %q, expiresAt: %q)`, made+"-own", uid, uid, soon),
		"such a link in another's name":       credential(`mutation createEnrolmentToken(enrolmentId: %q, userId: %q, tokenHash: "h4", issuedBy: "adm", expiresAt: %q)`, made+"-own-named", uid, soon),
		"the end of such a link":              credential(`mutation revokeEnrolmentToken(enrolmentId: %q, revokedAt: %q)`, row(conceptIdentityEnrolmentToken, "link", map[string]any{"userId": "member", "tokenHash": "h3", "issuedBy": "adm", "expiresAt": soon}), soon),
		"somebody's role":                     says(`mutation updateUser(userId: "member", payload: {"role": "user"})`),
		"somebody's suspension":               says(`mutation updateUser(userId: "stranger", payload: {"active": false, "suspendedReason": "x"})`),
		"somebody's name":                     says(`mutation updateUser(userId: "member", payload: {"displayName": "Another"})`),
		"the deletion of somebody":            says(`mutation scheduleAccountDeletion(userId: "stranger")`),
		"the end of somebody's session":       credential(`mutation revokeAuthSession(sessionId: %q, revokedReason: "admin")`, row(conceptIdentityAuthSession, "session", map[string]any{"userId": "member", "subject": "member", "tokenHash": "h", "refreshTokenHash": "r", "source": "oidc_cookie", "expiresAt": soon})),
		"the end of somebody's badge":         credential(`mutation revokeBadgeIdentity(identityId: %q)`, row(conceptIdentityIdentity, "badge", map[string]any{"userId": "member", "identityType": "badge", "label": "a card", "active": true, "credentials": map[string]any{"keyHash": made, "registeredBy": "adm"}})),
		"an answer to an assistant of theirs": credential(`mutation approveApprovalRequest(requestId: %q, userId: %q, identityId: "i")`, row(conceptIdentityApproval, "asked", map[string]any{"requestHash": made, "says": "Something", "digest": "d", "subject": "a.task", "userId": "member", "sessionId": "s", "state": "waiting", "expiresAt": soon}), uid),
		"a group":                             says(`mutation writeGroup(groupId: %q, name: "Crew", kind: "custom", accountId: "self", status: "active")`, made+"-crew"),
		"a place in a group":                  says(`mutation writeGroupMembership(accountId: "self", membershipId: %q, groupId: "acct-self", userId: "stranger", origin: "added", status: "active")`, "acct-self-stranger"),
		"a grant":                             says(`mutation writeGrant(grantId: %q, subjectKind: "user", subjectId: "member", verb: "read", resourceType: "app:first", effect: "allow")`, made+"-grant"),
		"an account's domain":                 says(`mutation recordAccountDomainCheck(accountId: "self", domainStatus: "unverified")`),
		"the answer to a request for access":  says(`mutation rejectAccessRequest(requestId: %q, reviewedBy: %q)`, row("v1:identity:accessRequest", "request", map[string]any{"email": "third@example.test", "status": "pending"}), uid),
		"a program's origins":                 says(`mutation setOAuthClientCORSOrigins(clientId: %q, corsOriginsJSON: "[]")`, row("v1:identity:oauthClient", "program", map[string]any{"clientId": made, "redirectURIsJSON": "[]"})),
	}
}

// UNTIL THEIR ADDRESS IS SHOWN, A PERSON MANAGES NOBODY: they let nobody in, and change
// nothing about what anybody else may do, whatever their role is and in whosever name it is
// written.
func TestNobodyIsManagedBeforeAnAddressIsShown(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", map[string]any{"role": "admin"})
	for what, writes := range managesOthers(t, e, "invited") {
		before := authorityVersions(t, e)
		notShownYet(t, writes(ownSession(t, e, "invited", auth.RoleAdmin)), what)
		require.Equal(t, before, authorityVersions(t, e), "%s was written", what)
	}
}

// For everybody else nothing changes, and they are asked nothing new: neither the instance's
// owner, nor its administrator, nor whoever has shown their address. Only what lets them in
// themselves is asked about once more.
func TestWhoeverHasNoMarkManagesOthers(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "shown", map[string]any{"role": "admin", "addressShownAt": time.Now().UTC().Format(time.RFC3339Nano)})
	for uid, role := range map[string]auth.Role{"primary-owner": auth.RoleOwner, "adm": auth.RoleAdmin, "shown": auth.RoleAdmin} {
		for what, writes := range managesOthers(t, e, uid) {
			if what == "an answer to an assistant of theirs" {
				continue // whose it is to answer is not asked where the row is stored
			}
			asked, before := 0, authorityVersions(t, e)
			ctx := auth.ContextWithCredentialStanding(ownSession(t, e, uid, role), uid, func() error { asked++; return nil })
			require.NoError(t, writes(ctx), "%s: %s", uid, what)
			require.Equal(t, before+1, authorityVersions(t, e), "%s: %s", uid, what)
			want := 0
			if what == "a link for their own passkey" || what == "such a link in another's name" {
				want = 1 // it lets them in without this session (lasting_hold.go)
			}
			if uid != "shown" {
				require.Equal(t, want, asked, "%s: %s: the server's own write asks nobody else about their credential", uid, what)
			}
		}
	}
}

// THE ADDRESS IS SHOWN WHILE IT IS WRITTEN. Whoever asked for it is that person no longer.
func TestNobodyIsManagedWhileAnAddressIsBeingShown(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "shown", map[string]any{"role": "admin", "addressShownAt": time.Now().UTC().Format(time.RFC3339Nano)})
	ended := errors.New("this session has ended")
	for what, writes := range managesOthers(t, e, "shown") {
		before := authorityVersions(t, e)
		ctx := auth.ContextWithCredentialStanding(ownSession(t, e, "shown", auth.RoleAdmin), "shown", func() error { return ended })
		require.ErrorIs(t, writes(ctx), ended, what)
		require.Equal(t, before, authorityVersions(t, e), what)
	}
}

// What is written in the server's own name goes by whom it says that it comes from.
func TestNobodyIsLetInInTheServersNameForWhoeverCameByALink(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", map[string]any{"role": "admin"})
	writes := managesOthers(t, e, "invited")
	for _, what := range []string{"an invitation", "a link for somebody else's passkey"} {
		notShownYet(t, writes[what](systemActorContext(context.Background())), what)
	}
}

// WHAT IS THEIRS STAYS THEIRS. They sign in and out, add a passkey, connect an assistant,
// approve what it asks, end what they have and call themselves what they like.
func TestWhoeverCameByALinkKeepsWhatIsTheirs(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", nil)
	made := uniqueSuffix("theirs")
	n := 0
	for what, makes := range waysIn(t, e, "invited") {
		n++
		require.NoError(t, makes(fmt.Sprintf("%s-%d", made, n)), what)
	}
	own := ownSession(t, e, "invited", auth.RoleReader)
	server := asTheServer(own)
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	seedAuthorityFixture(t, e, conceptIdentityAuthSession, made, map[string]any{"userId": "invited", "subject": "invited", "tokenHash": "h", "refreshTokenHash": "r", "source": "oidc_cookie", "expiresAt": soon})
	seedAuthorityFixture(t, e, conceptIdentityEnrolmentToken, made, map[string]any{"userId": "invited", "tokenHash": "h", "issuedBy": "adm", "expiresAt": soon})
	seedAuthorityFixture(t, e, conceptIdentityIdentity, made, map[string]any{"userId": "invited", "identityType": "badge", "label": "a card", "active": true, "credentials": map[string]any{"keyHash": made, "registeredBy": "adm"}})
	seedAuthorityFixture(t, e, conceptIdentityApproval, made, map[string]any{"requestHash": made, "says": "Something", "digest": "d", "subject": "a.task", "userId": "invited", "sessionId": "s", "state": "waiting", "expiresAt": soon})
	for _, step := range []struct {
		what string
		ctx  context.Context
		says string
	}{
		{"their name", own, `mutation updateMyName(firstName: "Me", lastName: "Too", displayName: "Me")`},
		{"their way of signing in", server, `mutation setUserSignInPolicy(userId: "invited", policy: "any")`},
		{"the link that somebody made for them is used", server, fmt.Sprintf(`mutation consumeEnrolmentToken(enrolmentId: %q, consumedAt: %q, consumedFromIP: "")`, made, soon)},
		{"they say yes to their assistant", server, fmt.Sprintf(`mutation approveApprovalRequest(requestId: %q, userId: "invited", identityId: "i")`, made)},
		{"their badge ends", server, fmt.Sprintf(`mutation revokeBadgeIdentity(identityId: %q)`, made)},
		{"their session ends", server, fmt.Sprintf(`mutation revokeAuthSession(sessionId: %q, revokedReason: "user_action")`, made)},
		{"all their sessions end", server, `mutation bumpUserRevocationEpoch(userId: "invited", newEpoch: 7)`},
	} {
		_, err := e.Execute(step.ctx, step.says)
		require.NoError(t, err, step.what)
	}
}

// A MACHINE'S REQUEST IS NOT THEIRS TO APPROVE: what a machine gets for it has no end. The
// request stays open. What their assistant asks is theirs, as before.
func TestWhoeverCameByALinkApprovesNoMachine(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", nil)
	letInByLink(t, e, "shown", map[string]any{"addressShownAt": time.Now().UTC().Format(time.RFC3339Nano)})
	id := uniqueSuffix("machine")
	seedAuthorityFixture(t, e, conceptIdentityApproval, id, map[string]any{"requestHash": id, "says": "Something", "digest": "d", "subject": "a.task", "number": "042917", "state": "waiting", "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	approves := func(uid string) error {
		_, err := e.Execute(asTheServer(context.Background()), fmt.Sprintf(`mutation approveApprovalRequest(requestId: %q, userId: %q, identityId: "i")`, id, conceptIdentityUser+":"+uid))
		return err
	}
	notShownYet(t, approves("invited"), "a machine")
	require.Equal(t, "waiting", shownRow(t, e, conceptIdentityApproval, id)["state"])
	_, err := e.Execute(asTheServer(context.Background()), fmt.Sprintf(`mutation countApprovalNumber(requestId: %q, wrongNumbers: 1)`, id))
	require.NoError(t, err)
	require.NoError(t, approves("shown"))
}

// NO OPERATION OF THE LIST BEGINS for whoever came by a link, whatever its handler would have
// found, and it is asked once for everybody else. The two that only take something away do:
// they leave a group or an account, and call an invitation off.
func TestNoOperationChangesWhoMayDoWhatBeforeAnAddressIsShown(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", map[string]any{"role": "admin"})
	const callsOff = "integration.identity.personInvitationCallOff"
	for executor := range authorityOperations {
		if executor == callsOff {
			continue
		}
		_, err := e.startForPerson(ownSession(t, e, "invited", auth.RoleAdmin), executor, nil)
		notShownYet(t, err, executor)
		_, err = e.startForPerson(auth.ContextWithInternalOrigin(ownSession(t, e, "invited", auth.RoleAdmin)), executor, nil)
		notShownYet(t, err, executor+", for them by the server")
		for uid, role := range map[string]auth.Role{"primary-owner": auth.RoleOwner, "adm": auth.RoleAdmin, "client-owner": clientOwnerRole, "member": clientOwnerRole} {
			asked := 0
			_, err = e.startForPerson(auth.ContextWithCredentialStanding(ownSession(t, e, uid, role), uid, func() error { asked++; return nil }), executor, nil)
			require.NoError(t, err, "%s: %s", uid, executor)
			require.Zero(t, asked, "%s: %s", uid, executor)
		}
		_, err = e.startForPerson(auth.ContextWithInternalOrigin(systemActorContext(context.Background())), executor, nil)
		require.NoError(t, err, executor)
	}
	_, err := e.startForPerson(ownSession(t, e, "invited", auth.RoleAdmin), "accountAccess", nil)
	require.NoError(t, err, "they read as before")

	for _, may := range []struct {
		executor string
		args     map[string]any
	}{{callsOff, nil}, {"accountAccessUpdate", map[string]any{"operation": "leave"}}, {"accountAccessUpdate", map[string]any{"operation": "revokeInvitation"}}} {
		_, err := e.startForPerson(ownSession(t, e, "invited", auth.RoleAdmin), may.executor, may.args)
		require.NoError(t, err, "%v", may)
	}
	for _, operation := range []any{"members", "groupMembers", "apps", "groupApps", "transfer", "createGroup", "updateGroup", "archiveGroup", "Leave", []any{"leave"}, nil} {
		_, err := e.startForPerson(ownSession(t, e, "invited", auth.RoleAdmin), "accountAccessUpdate", map[string]any{"operation": operation, "groupId": "leave"})
		notShownYet(t, err, fmt.Sprint(operation))
	}
}

// AN APP'S OPERATION writes as the server or as the system, so nothing where the row is stored
// names who called. It goes by whoever called all the same.
func TestAnAppsOperationManagesNobodyBeforeAnAddressIsShown(t *testing.T) {
	a := newAppThatLends(t)
	letInByLink(t, a.MemQLEngine, "invited", map[string]any{"role": "owner"})
	letInByLink(t, a.MemQLEngine, "shown", map[string]any{"role": "owner", "addressShownAt": time.Now().UTC().Format(time.RFC3339Nano)})
	for way := range a.ways {
		stored, began, err := a.lend(t, ownSession(t, a.MemQLEngine, "invited", auth.RoleOwner), way)
		notShownYet(t, err, way)
		require.Zero(t, stored, "%s: it is stored", way)
		require.False(t, began, "%s: the operation of the list began", way)

		stored, _, err = a.lend(t, ownSession(t, a.MemQLEngine, "shown", auth.RoleOwner), way)
		require.NoError(t, err, way)
		require.EqualValues(t, 1, stored, way)
	}
}

// WHERE THE MARK CANNOT BE READ NOBODY IS LET THROUGH AND NOBODY IS REFUSED. An operation of the
// list does not begin, no row is stored, and whoever asks is told to try again, with the code of
// an account that could not be read. Whoever has gone away is told that they have.
func TestWhereTheMarkCannotBeReadWhoeverAsksIsToldToTryAgain(t *testing.T) {
	e := boundaryCast(t)
	e.database().AddQueryHook(&readThatFails{})
	ended := func() error { return errors.New("the credential has ended") }
	unread := func(ctx context.Context) context.Context {
		failing := &readThatFails{}
		failing.at.Store(1)
		return context.WithValue(ctx, readThatFailsKey{}, failing)
	}
	for uid, role := range map[string]auth.Role{"primary-owner": auth.RoleOwner, "member": clientOwnerRole} {
		own := auth.ContextWithCredentialStanding(ownSession(t, e, uid, role), uid, ended)
		for what, ask := range map[string]func(context.Context) error{
			"an operation": func(ctx context.Context) error {
				_, err := e.startForPerson(ctx, "accountAccessUpdate", map[string]any{"operation": "members"})
				return err
			},
			"a row": func(ctx context.Context) error {
				return e.refuseUntilAddressIsShown(ctx, conceptIdentityGroup, "crew", nil, map[string]any{"name": "Crew"}, writeMeta{})
			},
		} {
			require.NoError(t, ask(own), "%s, %s", what, uid)
			err := ask(unread(own))
			var unavailable *BuiltinRefusal
			require.True(t, errors.As(err, &unavailable), "%s, %s: %v", what, uid, err)
			require.EqualValues(t, 14, unavailable.Status, "%s, %s", what, uid)
			require.Equal(t, CodeAccountAccessUnavailable, unavailable.Code, "%s, %s", what, uid)
			require.Contains(t, err.Error(), "try again", "%s, %s", what, uid)
			require.ErrorIs(t, err, context.Canceled, "%s, %s: why it failed", what, uid)

			gone, leave := context.WithCancel(own)
			leave()
			err = ask(gone)
			require.False(t, errors.As(err, &unavailable), "%s, %s: %v", what, uid, err)
			require.ErrorIs(t, err, context.Canceled, "%s, %s", what, uid)
		}
	}
}

// appThatGives is an app with an operation that gives something, one that gives what goes on
// after its caller's session, and one that asks for that in the name of the instance's owner.
type appThatGives struct {
	*MemQLEngine
	t     *testing.T
	given int
}

func (a *appThatGives) IntegrationName() string { return "giving" }

func (a *appThatGives) Capabilities() []IntegrationCapability {
	gives := func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error) {
		a.given++
		return nil, nil
	}
	return []IntegrationCapability{
		{Name: "giveNow", Handler: gives},
		{Name: "giveForGood", Handler: gives, Outlasts: true},
		{Name: "haveGiven", Handler: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			_, err := a.Execute(ownSessionContext(a.t, ctx, "primary-owner", auth.RoleOwner), "builtin giveForGood()")
			return nil, err
		}},
	}
}

func newAppThatGives(t *testing.T) *appThatGives {
	t.Helper()
	sharedReadMergeEngine(t) // starts without the app, which other tests do not know
	memqldsl.RegisterTree("giving", withLanguageLine(fstest.MapFS{"builtins.memql": {Data: []byte(`
/// Gives something that ends with its caller's session.
@executor("integration.giving.giveNow")
builtin giveNow { }

/// Gives something that goes on after it.
@executor("integration.giving.giveForGood")
builtin giveForGood { }

/// Has that given, in the name of the instance's owner.
@executor("integration.giving.haveGiven")
builtin haveGiven { }
`)}}))
	t.Cleanup(func() { memqldsl.UnregisterTree("giving") })
	a := &appThatGives{MemQLEngine: boundaryCast(t), t: t}
	require.NoError(t, a.RegisterIntegration(a))
	return a
}

// has calls one of them, and answers whether it gave anything.
func (a *appThatGives) has(ctx context.Context, operation string) (gave bool, err error) {
	before := a.given
	_, err = a.Execute(ctx, "builtin "+operation+"()")
	return a.given > before, err
}

// WHAT GOES ON AFTER ITS CALLER'S SESSION IS THE APP'S TO SAY (IntegrationCapability.Outlasts),
// and the engine asks for it. Whoever came by a link gets none of it, however it is asked for,
// nor does the stream that they opened before their address was shown. A badge gets none either.
// Everybody else gets it. An operation that says nothing of the kind asks nobody.
func TestWhatOutlastsItsCallersSessionIsNotGivenBeforeAnAddressIsShown(t *testing.T) {
	a := newAppThatGives(t)
	letInByLink(t, a.MemQLEngine, "invited", map[string]any{"role": "admin"})
	ended := errors.New("the credential has ended")
	asked, stands := 0, error(nil)
	over := func(uid string, role auth.Role) context.Context {
		return auth.ContextWithCredentialStanding(ownSession(t, a.MemQLEngine, uid, role), uid, func() error { asked++; return stands })
	}
	gets := func(ctx context.Context, operation, who string) {
		t.Helper()
		gave, err := a.has(ctx, operation)
		require.NoError(t, err, who)
		require.True(t, gave, who)
	}
	getsNone := func(ctx context.Context, operation, who string) error {
		t.Helper()
		gave, err := a.has(ctx, operation)
		require.Error(t, err, who)
		require.False(t, gave, who)
		return err
	}

	invited := over("invited", auth.RoleAdmin)
	notShownYet(t, getsNone(invited, "giveForGood", "whoever came by a link"), "whoever came by a link")
	notShownYet(t, getsNone(auth.ContextWithInternalOrigin(invited), "giveForGood", "the server, for them"), "the server, for them")
	notShownYet(t, getsNone(invited, "haveGiven", "an operation of theirs, for another"), "an operation of theirs, for another")
	for uid, role := range map[string]auth.Role{"primary-owner": auth.RoleOwner, "adm": auth.RoleAdmin, "client-owner": clientOwnerRole, "member": clientOwnerRole} {
		gets(over(uid, role), "giveForGood", uid)
	}
	gets(auth.ContextWithInternalOrigin(systemActorContext(context.Background())), "giveForGood", "the instance itself")
	for who, caller := range callers(t) {
		gets(caller.ctx, "giveNow", who)
		if caller.may {
			gets(caller.ctx, "giveForGood", who)
		} else {
			require.True(t, auth.IsPersonSessionRequired(getsNone(caller.ctx, "giveForGood", who)), who)
		}
	}

	_, err := a.AddressShown(context.Background(), "invited", AddressShownBy{Address: "invited@example.test", How: "letter"})
	require.NoError(t, err)
	gets(over("invited", auth.RoleAdmin), "giveForGood", "their sign-in that showed the address")
	stands = ended
	require.ErrorIs(t, getsNone(invited, "giveForGood", "their stream from before"), ended)
	require.ErrorIs(t, getsNone(over("member", clientOwnerRole), "giveForGood", "anybody whose session has ended"), ended)

	asked = 0
	gets(invited, "giveNow", "an operation that says nothing of the kind")
	require.Zero(t, asked)
}

// managerByLink makes "member" an administrator of an account, and gives them the mark. While the
// roles of the instance count for its own account, that one goes by the instance's.
func managerByLink(t *testing.T, e *MemQLEngine, account string) (marks func(payload string)) {
	t.Helper()
	seedGroup(t, e, "acct-self", "Primary", "account", "self")
	seedAuthorityFixture(t, e, conceptIdentityGroupMembership, "acct-"+account+"-member", map[string]any{"groupId": conceptIdentityGroup + ":acct-" + account, "userId": conceptIdentityUser + ":member",
		"accountId": conceptAccount + ":" + account, "origin": "added", "status": "active", "organizationRole": "admin", "clientApprovedBy": "client-owner", "addedBy": "client-owner"})
	marks = func(payload string) {
		_, err := e.database().ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || ?::jsonb WHERE id = ?`, payload, conceptIdentityUser+":member")
		require.NoError(t, err)
		e.InvalidateCacheForConcept(conceptIdentityUser)
	}
	marks(`{"letInBy": "an-invitation"}`)
	if account == "self" {
		marks(`{"role": "admin"}`)
	}
	return marks
}

// AN ACCOUNT'S ADMINISTRATOR WHO CAME BY A LINK reads its people, their own mark among them, is
// offered no role to invite at, and changes none of it.
func TestAnAccountIsManagedOnceTheAddressIsShown(t *testing.T) {
	for _, account := range []string{"client", "self"} {
		t.Run(account, func(t *testing.T) {
			e := boundaryCast(t)
			e.SetInvitationPage(true)
			marks := managerByLink(t, e, account)
			reads := func() (state, own map[string]any) {
				state, err := hierarchyCall(t, e, "member", clientOwnerRole, account, nil)
				require.NoError(t, err)
				for _, person := range state["people"].([]any) {
					if row := person.(map[string]any); row["id"] == "member" {
						own = row
					}
				}
				require.NotNil(t, own, "whoever reads is not among the people")
				return state, own
			}
			state, own := reads()
			require.Equal(t, true, own["addressNotShown"])
			require.NotContains(t, state, "invites")
			group := map[string]any{"operation": "createGroup", "name": "Crew"}
			for _, change := range []map[string]any{
				group,
				{"operation": "members", "userIds": []string{"stranger"}, "role": "viewer"},
				{"operation": "members", "userIds": []string{"client-owner"}, "remove": true},
				{"operation": "apps", "apps": []string{}},
			} {
				before := authorityVersions(t, e)
				_, err := accessChange(t, e, "member", clientOwnerRole, account, maps.Clone(change))
				notShownYet(t, err, stringFromAny(change["operation"]))
				require.Equal(t, before, authorityVersions(t, e), "%v", change)
			}

			marks(fmt.Sprintf(`{"addressShownAt": %q}`, time.Now().UTC().Format(time.RFC3339Nano)))
			state, own = reads()
			require.NotContains(t, own, "addressNotShown")
			require.Equal(t, []any{"member", "viewer"}, state["invites"])
			_, err := accessChange(t, e, "member", clientOwnerRole, account, group)
			require.NoError(t, err)
		})
	}
}

// WHAT ONLY TAKES AWAY STAYS POSSIBLE. They leave a group and an account, each for themselves
// alone, and call an invitation off, whichever way it is done. Nothing else is written by it.
func TestWhoeverCameByALinkLeavesAndCallsOff(t *testing.T) {
	for _, account := range []string{"client", "self"} {
		t.Run(account, func(t *testing.T) {
			e := boundaryCast(t)
			managerByLink(t, e, account)
			crew := uniqueSuffix("crew-" + account)
			seedGroup(t, e, crew, "Crew", "custom", account)
			for _, who := range []string{"member", "developer-a"} {
				seedMembership(t, e, crew, who, "active")
			}
			others := []string{conceptIdentityGroupMembership, conceptIdentityUser, conceptIdentityGroup}
			versions := func() (n int) {
				require.NoError(t, e.database().NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept IN (?)`, bun.In(others)).Scan(context.Background(), &n))
				return n
			}
			open := func(id string) bool {
				row := shownRow(t, e, conceptIdentityInvitation, id)
				return boolFromAny(row["active"]) && row["status"] == "pending"
			}
			waits, another := uniqueSuffix("waits-"+account), uniqueSuffix("another-"+account)
			for _, id := range []string{waits, another} {
				seedAcceptedInvitation(t, e, id, account, auth.AccountViewer, "client-owner", id, pendingInvitation)
			}
			before := versions()
			_, err := accessChange(t, e, "member", clientOwnerRole, account, map[string]any{"operation": "revokeInvitation", "invitationId": waits})
			require.NoError(t, err)
			require.False(t, open(waits))
			_, err = e.Execute(auth.ContextWithInternalOrigin(ownSession(t, e, "member", clientOwnerRole)), fmt.Sprintf(`mutation revokeUserInvitation(invitationId: %q)`, another))
			require.NoError(t, err)
			require.False(t, open(another))
			require.Equal(t, before, versions(), "more than the invitation was changed")

			for left, group := range []string{crew, "acct-" + account} {
				_, err := accessChange(t, e, "member", clientOwnerRole, account, map[string]any{"operation": "leave", "groupId": group, "userIds": []string{"developer-a"}, "userId": "developer-a"})
				require.NoError(t, err, group)
				require.Equal(t, "removed", shownRow(t, e, conceptIdentityGroupMembership, group+"-member")["status"], group)
				require.Equal(t, before+left+1, versions(), "more than their own place was changed")
			}
			require.Equal(t, "active", shownRow(t, e, conceptIdentityGroupMembership, crew+"-developer-a")["status"])
		})
	}
}
