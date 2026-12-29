package app

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// customerKind is an ordinary record. Whoever keeps one owns it, and it says nothing of who
// may do what.
const customerKind = "v1:identity:account"

// aProgramsRefusal is why a program is refused that would change who may do what. The
// sentence stands on the node's own log. The program is sent the code
// (auth.PersonSessionRequired) and the reference of that line.
const aProgramsRefusal = "a program that runs for a person acts for them and does not decide who may do what"

// aProgramOf is a program that runs for somebody, connected with a token of its own.
func (n *ruleNode) aProgramOf(t *testing.T, whose *rulePerson) *rulePerson {
	t.Helper()
	token, _, err := n.cluster.issuer.IssueAppSessionAccessToken(identity.ServiceAccountIssueInput{
		Subject: whose.user, Label: "app-session:" + whose.sid, TTLOverride: 2 * time.Hour}, time.Now().UTC())
	require.NoError(t, err)
	program := &rulePerson{node: n, role: whose.role, as: "the program of the " + whose.role, signedIn: signedIn{user: whose.user, first: token}, until: t}
	program.opensAStream(t)
	return program
}

// forAnotherNode has this node carry out what somebody asks of another one, where they are
// connected with a credential of this class. All that this one has of them is what the
// other says: whom the call is for, their address and role, and the class. It has no token.
func (p *rulePerson) forAnotherNode(t *testing.T, class, statement string) ruleAnswer {
	t.Helper()
	now, caller := time.Now(), &auth.AccessContext{UserId: p.user, Role: auth.Role(p.role), PrimaryEmail: p.node.addressOf(t, p.user)}
	says, err := auth.ForwardedAuthorityForUser(caller, class, "", now.Add(time.Hour), now)
	require.NoError(t, err)
	actor, err := auth.VerifyForwardedAuthority(says, now)
	require.NoError(t, err)
	got := ruleAnswer{route: "for another node"}
	result, err := p.node.app.engine.Execute(auth.BindForwardedContext(context.Background(), says.Principal().Claims, actor, says), statement)
	if err != nil {
		got.text, got.refused = err.Error(), "refused: "+err.Error()
		return got
	}
	raw, err := json.Marshal(result)
	require.NoError(t, err)
	got.text = string(raw)
	return got
}

// everyWay are the ways in which a node gets a statement: over a stream, over HTTP, and
// from another node, which has it from somebody with a credential of this class.
func (p *rulePerson) everyWay(class string) []func(*testing.T, string) ruleAnswer {
	return []func(*testing.T, string) ruleAnswer{p.overTheStream, p.overHTTP,
		func(t *testing.T, statement string) ruleAnswer { return p.forAnotherNode(t, class, statement) }}
}

// A PROGRAM THAT RUNS FOR SOMEBODY CHANGES NOBODY'S RIGHTS.
//
// A role, a group, a grant, an invitation, a person and a token say who may do what, and
// outlast the program. It acts for the owner here, who may change all of them: right after
// it is refused a statement, the owner asks the same in their own session, and it is done.
func TestAProgramChangesNobodysRights(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	waitForStartupRow(t, context.Background(), n.db, groupKind, groups.AccountGroupID(primaryAccount))
	program, server := n.aProgramOf(t, n.owner), standingWriter()
	ours, soon := groups.AccountGroupID(primaryAccount), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	is := func(kind, id string) map[string]any { return n.stored(t, kind)[kind+":"+id] }
	person := func(id string) string {
		return rendered("mutation", "createUser", map[string]any{"userId": id, "displayName": id, "primaryEmail": id + "@example.test", "role": "viewer"})
	}
	token := func(id string) string {
		return rendered("mutation", "createPATIdentity", map[string]any{"identityId": id, "userId": n.owner.user, "label": id, "keyHash": aHash})
	}

	asked := 0
	for _, change := range []struct {
		what     string
		arranges func(t *testing.T, name string)
		asks     func(name string) string
		done     func(name string) bool
	}{
		{what: "a role", asks: func(name string) string {
			return rendered("builtin", "roleCreate", map[string]any{
				"slug": name, "name": name, "rank": 20 + asked, "grants": []any{map[string]any{"verb": "read", "resource": "data"}}})
		}, done: func(name string) bool { return is(roleKind, name) != nil }},
		{what: "a group", asks: func(name string) string {
			return rendered("builtin", "groupCreate", map[string]any{"name": name, "accountId": primaryAccount})
		}, done: func(name string) bool {
			for _, group := range n.stored(t, groupKind) {
				if group["name"] == name {
					return true
				}
			}
			return false
		}},
		{what: "a grant", arranges: func(t *testing.T, name string) {
			_, err := n.app.engine.Execute(server, person(name))
			require.NoError(t, err)
		}, asks: func(name string) string {
			return rendered("builtin", "grantSet", map[string]any{
				"subjectKind": "user", "subjectId": name, "verb": "read", "resourceType": "data", "effect": "deny"})
		}, done: func(name string) bool { return n.stored(t, grantKind)[grantOf(name, "read", "data")] != nil }},
		{what: "an invitation", arranges: func(t *testing.T, name string) {
			_, err := n.app.engine.Execute(server, rendered("mutation", "createUserInvitation", map[string]any{
				"invitationId": name, "email": name + "@example.test", "tokenHash": aHash, "expiresAt": soon,
				"inviterId": n.owner.user, "role": "viewer", "accountId": primaryAccount, "groupIds": []string{ours}}))
			require.NoError(t, err)
		}, asks: func(name string) string {
			return rendered("builtin", "accountAccessUpdate", map[string]any{
				"operation": "revokeInvitation", "invitationId": name, "accountId": primaryAccount, "revision": is(clientAccount, primaryAccount)["accessRevision"]})
		}, done: func(name string) bool { return is(invitationKind, name)["status"] == "dismissed" }},
		{what: "a person", asks: person, done: func(name string) bool { return is(personKind, name) != nil }},
		{what: "a token", asks: token, done: func(name string) bool { return is(signInKind, name) != nil }},
		{what: "the end of a token", arranges: func(t *testing.T, name string) {
			require.Empty(t, n.owner.overHTTP(t, token(name)).refused)
		}, asks: func(name string) string {
			return rendered("mutation", "revokePATIdentity", map[string]any{"identityId": name})
		}, done: func(name string) bool { return is(signInKind, name)["active"] == false }},
	} {
		t.Run(change.what, func(t *testing.T) {
			theirOwn := n.owner.everyWay(auth.ForwardedClassUser)
			for i, way := range program.everyWay(auth.ForwardedClassAppSession) {
				asked++
				name := fmt.Sprintf("asked-%d", asked)
				if change.arranges != nil {
					change.arranges(t, name)
				}
				statement := change.asks(name)
				got := way(t, statement)
				assert.Contains(t, got.refused, aProgramsRefusal, "%s: %s: why the node refuses it", got.route, statement)
				assert.Contains(t, got.text, auth.PersonSessionRequired, "%s: %s: what the program is told", got.route, statement)
				assert.False(t, change.done(name), "%s: it was done for the program: %s", got.route, statement)

				got = theirOwn[i](t, change.asks(name))
				assert.Empty(t, got.refused, "%s: %s", got.route, statement)
				assert.True(t, change.done(name), "%s: it was not done for the owner: %s: %s", got.route, statement, got.text)
			}
		})
	}
}

// AN APP'S RUN ENDS NO SIGN-IN OF ITS PERSON.
//
// A passkey, a badge and a recovery key are the server's to write. A person who names one of
// their own in a statement is refused. So is a program that runs for them, and for the same
// reason as with everything else that signs somebody in.
func TestAnAppsRunEndsNoSignInOfItsPerson(t *testing.T) {
	n := startRuleNode(t)
	for _, person := range []*rulePerson{n.writer, n.admin, n.owner} {
		program := n.aProgramOf(t, person)
		holds := func(id string) map[string]any {
			return map[string]any{"identityId": id, "userId": person.user, "label": "kept"}
		}
		for kind, put := range map[string]func(id string) string{
			"passkey": func(id string) string {
				return rendered("mutation", "createPasskeyIdentity", with(with(with(with(with(with(with(with(holds(id), "credentialId", id), "publicKey", id), "signCount", 1),
					"aaguid", ""), "transports", []string{"internal"}), "backupEligible", true), "backupState", true), "registeredBy", person.user))
			},
			"badge": func(id string) string {
				return rendered("mutation", "createBadgeIdentity", with(with(holds(id), "keyHash", id), "registeredBy", person.user))
			},
			"recovery-key": func(id string) string {
				return rendered("mutation", "createRecoveryKeyIdentity", with(with(with(with(holds(id), "keyHash", id), "boundOwnerUserId", person.user), "mintedBy", person.user), "rotatedFrom", ""))
			},
		} {
			id := memqlengine.BareShortId(person.user) + "-" + kind
			_, err := n.app.engine.Execute(standingWriter(), put(id))
			require.NoError(t, err)
			ends := rendered("mutation", "revokePATIdentity", map[string]any{"identityId": id})
			for _, who := range []struct {
				*rulePerson
				class, why string
			}{{person, auth.ForwardedClassUser, "refused: "}, {program, auth.ForwardedClassAppSession, aProgramsRefusal}} {
				for _, way := range who.everyWay(who.class) {
					got := way(t, ends)
					assert.Contains(t, got.refused, who.why, "%s, %s: a %s", who.who(), got.route, kind)
					assert.Equal(t, true, n.stored(t, signInKind)[signInKind+":"+id]["active"], "%s, %s: the %s", who.who(), got.route, kind)
				}
			}
		}
	}
}

// WHAT IT KEEPS FOR ITS PERSON IS THEIRS, and says that they wrote it, as what they keep in
// their own session does. It reads what they read.
func TestWhatAProgramKeepsIsItsPersons(t *testing.T) {
	n := startRuleNode(t)
	for _, person := range []*rulePerson{n.writer, n.owner} {
		program := n.aProgramOf(t, person)
		for who, asks := range map[*rulePerson]string{person: auth.ForwardedClassUser, program: auth.ForwardedClassAppSession} {
			for i, way := range who.everyWay(asks) {
				name := fmt.Sprintf("kept-by-%s-%s-%d", person.role, asks, i)
				got := way(t, rendered("mutation", "createAccount", map[string]any{"accountId": name, "name": name}))
				require.Empty(t, got.refused, "%s, %s", who.who(), got.route)
				assert.Equal(t, person.user, n.stored(t, customerKind)[customerKind+":"+name]["ownerUserId"], "%s, %s: whose it is", who.who(), got.route)
				assert.Equal(t, n.addressOf(t, person.user), n.makerOf(t, customerKind, "name", name), "%s, %s: who wrote it", who.who(), got.route)

				got = way(t, rendered("query", "accountById", map[string]any{"accountId": name}))
				require.Empty(t, got.refused, "%s, %s", who.who(), got.route)
				assert.Contains(t, got.text, name, "%s, %s: what it reads", who.who(), got.route)
			}
		}
	}
}

// IT IS SERVED AS LONG AS ITS TOKEN IS TAKEN. The stream of an app's run ends by itself
// then, and so does a service account's, on a node as it is started, which looks at an open
// stream every five minutes otherwise. The program goes on with a new token, on a new
// stream. A person's own stream goes on as it is.
func TestAProgramsStreamLastsAsLongAsItsToken(t *testing.T) {
	if ofItsOwn(t) {
		return
	}
	n := startRuleNode(t)
	// The tokens have ended, and are taken for eleven or twelve seconds more, in which these
	// streams open.
	const lasts = time.Hour
	issued := time.Now().UTC().Add(12*time.Second - verifier.TokenLeeway - lasts)
	comes := func(as string) func(string, time.Time, error) *rulePerson {
		return func(token string, _ time.Time, err error) *rulePerson {
			require.NoError(t, err)
			p := &rulePerson{node: n, as: as, signedIn: signedIn{user: n.writer.user, sid: n.writer.sid, first: token}, until: t}
			p.opensAStream(t)
			require.Empty(t, p.overTheStream(t, rendered("query", "accountById", map[string]any{"accountId": "none"})).refused, as)
			return p
		}
	}
	machine := comes("a service account")(n.cluster.issuer.IssueServiceAccountAccessToken(identity.ServiceAccountIssueInput{
		Subject: "system:deploy-gate", Label: "gate", TTLOverride: lasts}, issued))
	program := comes("the program of the writer")(n.cluster.issuer.IssueAppSessionAccessToken(identity.ServiceAccountIssueInput{
		Subject: n.writer.user, Label: "app-session:" + n.writer.sid, TTLOverride: lasts}, issued))
	person := comes("the writer")(n.cluster.issuer.IssueAccessToken(identity.IssueInput{
		UserId: n.writer.user, SessionId: n.writer.sid, Role: n.writer.role, TTLOverride: lasts}, issued))

	for _, p := range []*rulePerson{machine, program} {
		p.isCutOff(t, p.as)
		assert.True(t, refusedAs(p.conn.Dispatcher().RecvErr(), ""), "%s: it ended with %v", p.as, p.conn.Dispatcher().RecvErr())
		_, _, err := n.dial(t, p.first)
		assert.True(t, refusedAs(err, ""), "%s: a new stream: %v", p.as, err)
	}
	for who, p := range map[string]*rulePerson{"person": person, "program": n.aProgramOf(t, n.writer)} {
		got := p.overTheStream(t, rendered("mutation", "createAccount", map[string]any{"accountId": "kept-later-by-the-" + who, "name": who}))
		assert.Empty(t, got.refused, "%s: %s", who, got.text)
	}
}
