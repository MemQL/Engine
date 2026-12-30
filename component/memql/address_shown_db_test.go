package memql

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// letInByLink puts a person on the instance as the page of an invitation's link leaves
// them: with the mark, and with whatever else over says.
func letInByLink(t *testing.T, e *MemQLEngine, uid string, over map[string]any) {
	t.Helper()
	row := map[string]any{
		"displayName": uid, "primaryEmail": uid + "@example.test", "role": "viewer", "active": true,
		"signInPolicy": "any", "letInBy": "invite-" + uid,
	}
	for key, value := range over {
		row[key] = value
	}
	seedAuthorityFixture(t, e, conceptIdentityUser, uid, row)
}

func shownRow(t *testing.T, e *MemQLEngine, concept, id string) map[string]any {
	t.Helper()
	row, found, err := authorityRow(context.Background(), e.database(), concept, id)
	require.NoError(t, err)
	require.True(t, found, "%s %s is gone", concept, id)
	return accountRowPayload(row)
}

// seedAccessOf gives a person one row of each kind that somebody signs in with, or is
// signed in by, all of them good, and answers what says of each that it still is.
func seedAccessOf(t *testing.T, e *MemQLEngine, uid string) (stillGood func() []string) {
	t.Helper()
	person, soon := conceptIdentityUser+":"+uid, time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	good := map[string]func() bool{}
	add := func(concept, name string, works func(map[string]any) bool, payload map[string]any) {
		id := name + "-" + uid
		seedAuthorityFixture(t, e, concept, id, payload)
		good[name] = func() bool { return works(shownRow(t, e, concept, id)) }
	}
	active := func(p map[string]any) bool { return p["active"] == true }
	without := func(field string) func(map[string]any) bool {
		return func(p map[string]any) bool { return stringFromAny(p[field]) == "" }
	}
	signIn := func(name, kind string, owner string, credentials map[string]any) {
		add("v1:identity:identity", name, active, map[string]any{"active": true, "userId": owner, "identityType": kind, "label": name, "credentials": credentials})
	}
	signIn("passkey", "passkey", person, map[string]any{"credentialId": "cred-" + uid, "publicKey": "key", "registeredBy": person})
	signIn("bare-passkey", "passkey", uid, map[string]any{"credentialId": "cred2-" + uid, "publicKey": "key", "registeredBy": uid})
	signIn("token", "api_key", person, map[string]any{"keyHash": "pat-" + uid})
	signIn("badge", "badge", person, map[string]any{"keyHash": "badge-" + uid, "registeredBy": "primary-owner"})

	session := func(name, source string, over map[string]any) {
		p := map[string]any{"userId": person, "subject": uid, "tokenHash": "first-" + name + uid, "refreshTokenHash": "refresh-" + name + uid, "source": source, "expiresAt": soon}
		for key, value := range over {
			p[key] = value
		}
		add("v1:identity:authSession", name, without("revokedAt"), p)
	}
	session("session", "oidc_cookie", nil)
	session("subject-session", "bff_exchange", map[string]any{"userId": "", "subject": person})
	session("connection", "assistant", map[string]any{"assistant": "Helper", "account": "client", "resource": "https://door.example.test/"})

	add("v1:identity:enrolmentToken", "enrolment", without("revokedAt"), map[string]any{"userId": person, "tokenHash": "enrolment-" + uid, "issuedBy": person, "expiresAt": soon})
	add("v1:identity:authCode", "code", without("consumedAt"), map[string]any{"codeHash": "code-" + uid, "clientId": "c", "redirectURI": "https://app.example.test/", "userId": person, "identityId": "passkey-" + uid, "magicLinkRequestId": "none", "expiresAt": soon})
	add("v1:identity:connectTicket", "ticket", without("consumedAt"), map[string]any{"ticketHash": "ticket-" + uid, "purpose": "connect", "userId": person, "identityId": "passkey-" + uid, "expiresAt": soon})
	add("v1:identity:deviceCode", "device", func(p map[string]any) bool { return p["status"] == "approved" }, map[string]any{
		"clientId": "c", "deviceCodeHash": "device-" + uid, "userCodeHash": "typed-" + uid, "status": "approved", "approvedByUserId": person, "intervalSeconds": 5, "expiresAt": soon})
	add("v1:identity:approvalRequest", "approval", func(p map[string]any) bool { return p["state"] == "approved" }, map[string]any{
		"requestHash": "request-" + uid, "says": "Something", "digest": "digest", "subject": "a.task", "state": "approved", "approvedBy": person, "identityId": "passkey-" + uid, "expiresAt": soon})
	add("v1:identity:approvalRequest", "approval-given-out", without("usedAt"), map[string]any{
		"requestHash": "given-out-" + uid, "says": "Something", "digest": "digest", "subject": "a.task", "state": "taken", "approvedBy": person, "identityId": "passkey-" + uid, "expiresAt": soon})
	return func() (names []string) {
		for name, works := range good {
			if works() {
				names = append(names, name)
			}
		}
		return names
	}
}

func addressShownEntries(t *testing.T, e *MemQLEngine) (out []map[string]any) {
	t.Helper()
	rows, err := authorityRows(context.Background(), e.database(), conceptIdentityAuditEvent)
	require.NoError(t, err)
	for _, row := range rows {
		if p := accountRowPayload(row); p["action"] == "address_shown" {
			out = append(out, p)
		}
	}
	return out
}

var fromLetter = AddressShownBy{Address: "invited@example.test", How: "letter", SourceIP: "192.0.2.7", UserAgent: "a browser"}

// Whoever came in by a link is somebody whose address nobody has shown. The sign-in that
// shows it takes the mark away and ends all by which somebody was that person before it,
// in one write, and once.
func TestShowingAnAddressEndsWhatWasBeforeIt(t *testing.T) {
	e := boundaryCast(t)
	ctx := context.Background()
	letInByLink(t, e, "invited", map[string]any{"revocationEpoch": 3, "signInPolicy": "passkey_only"})
	invited, other := seedAccessOf(t, e, "invited"), seedAccessOf(t, e, "member")
	all := other()
	require.Len(t, invited(), len(all))
	seedAuthorityFixture(t, e, "v1:identity:identity", "letters-invited", map[string]any{"active": true, "userId": "invited", "identityType": "magic_link", "credentials": map[string]any{"verifiedAt": time.Now().UTC().Format(time.RFC3339Nano)}})
	seedAuthorityFixture(t, e, "v1:identity:authSession", "signed-out-invited", map[string]any{"userId": "invited", "subject": "invited", "tokenHash": "old", "source": "oidc_cookie",
		"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano), "revokedAt": "2026-01-02T03:04:05Z", "revokedReason": "user_action"})

	ended, err := e.AddressShown(ctx, conceptIdentityUser+":invited", fromLetter)
	require.NoError(t, err)
	require.True(t, ended)

	require.Empty(t, invited(), "what was good before the address was shown still is")
	require.ElementsMatch(t, all, other(), "somebody else's access ended with it")
	person := shownRow(t, e, conceptIdentityUser, "invited")
	require.NotEmpty(t, person["addressShownAt"])
	require.Equal(t, "invite-invited", person["letInBy"], "how they came is still told")
	require.EqualValues(t, 4, person["revocationEpoch"], "a token that was given out before is good no more")
	require.Equal(t, "any", person["signInPolicy"], "nobody is held to a passkey that has ended")
	require.Equal(t, "viewer", person["role"])
	require.Equal(t, true, shownRow(t, e, "v1:identity:identity", "letters-invited")["active"], "the address signs nobody in by itself")
	require.Equal(t, "user_action", shownRow(t, e, "v1:identity:authSession", "signed-out-invited")["revokedReason"], "a session ends once")
	require.Equal(t, "refresh-sessioninvited", shownRow(t, e, "v1:identity:authSession", "session-invited")["refreshTokenHash"], "the rest of a row stays as it was")

	entries := addressShownEntries(t, e)
	require.Len(t, entries, 1)
	require.Equal(t, "invited", BareShortId(stringFromAny(entries[0]["targetId"])))
	require.Equal(t, "invited@example.test", entries[0]["targetEmail"])
	require.Equal(t, "192.0.2.7", entries[0]["sourceIP"])
	require.Equal(t, map[string]any{"by": "letter", "invitationId": "invite-invited", "signInKeys": 4.0, "sessions": 2.0, "connections": 1.0}, entries[0]["detail"])

	again := seedAccessOf(t, e, "invited-later")
	letInByLink(t, e, "invited-later", map[string]any{"addressShownAt": time.Now().UTC().Format(time.RFC3339Nano)})
	for _, uid := range []string{"invited", "invited-later", "member"} {
		ended, err = e.AddressShown(ctx, uid, AddressShownBy{Address: uid + "@example.test", How: "letter"})
		require.NoError(t, err)
		require.False(t, ended, "%s has nothing to show", uid)
	}
	require.Len(t, again(), len(all), "a passkey added after the address was shown is kept")
	require.Len(t, other(), len(all))
	require.Len(t, addressShownEntries(t, e), 1)
}

// It is all of it or nothing: while one of the rows cannot be ended, the mark stands and
// the sign-in fails.
func TestAnAddressIsNotShownByHalf(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", nil)
	good := seedAccessOf(t, e, "invited")
	before := len(good())
	seedAuthorityFixture(t, e, "v1:identity:identity", "zz-unreadable", map[string]any{"active": true, "userId": "invited", "identityType": "passkey"})

	_, err := e.AddressShown(context.Background(), "invited", fromLetter)
	require.Error(t, err)
	require.Len(t, good(), before)
	require.Empty(t, shownRow(t, e, conceptIdentityUser, "invited")["addressShownAt"])
	require.Empty(t, addressShownEntries(t, e))
}

// Whoever shows another address than the one on the row has shown nothing of theirs.
func TestAnotherAddressShowsNothing(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", nil)
	good := seedAccessOf(t, e, "invited")
	before := len(good())
	for _, address := range []string{"", "somebody@example.test"} {
		_, err := e.AddressShown(context.Background(), "invited", AddressShownBy{Address: address, How: "letter"})
		require.Error(t, err)
	}
	_, err := e.AddressShown(context.Background(), "nobody", AddressShownBy{Address: "nobody@example.test", How: "letter"})
	require.Error(t, err)
	require.Len(t, good(), before)
}

// What began before the address was shown and is written after it is refused: a write that
// was held to the row of the person as it was finds it changed.
func TestAWriteFromBeforeTheAddressWasShownIsRefused(t *testing.T) {
	e := boundaryCast(t)
	ctx := context.Background()
	letInByLink(t, e, "invited", nil)
	read, _, err := authorityRow(ctx, e.database(), conceptIdentityUser, "invited")
	require.NoError(t, err)
	_, err = e.AddressShown(ctx, "invited", fromLetter)
	require.NoError(t, err)

	_, err = e.Execute(ContextWithRowVersionFence(groupSeedCtx(), conceptIdentityUser, "invited", read.CreatedAt),
		`mutation createAuthSession(sessionId: "late", subject: "invited", userId: "invited", tokenHash: "h", refreshTokenHash: "r", source: "oidc_cookie", identityId: "", clientLabel: "", expiresAt: "`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)+`", clientId: "")`)
	require.True(t, IsRowVersionChanged(err), "%v", err)
}

// Whoever manages an account's people reads whose address was never shown, of those who
// are in it and of those whom they may put into it.
func TestManagersReadWhoseAddressWasNeverShown(t *testing.T) {
	e := boundaryCast(t)
	seedGroup(t, e, "acct-self", "Primary", "account", "self")
	letInByLink(t, e, "invited", nil)
	letInByLink(t, e, "shown", map[string]any{"addressShownAt": time.Now().UTC().Format(time.RFC3339Nano)})
	marked := func(actor string, role auth.Role) (marked, seen []string) {
		answer, err := hierarchyCall(t, e, actor, role, "self", nil)
		require.NoError(t, err)
		for _, list := range []string{"people", "candidates"} {
			for _, entry := range answer[list].([]any) {
				person := entry.(map[string]any)
				seen = append(seen, stringFromAny(person["id"]))
				if value, told := person["addressNotShown"]; told {
					require.Equal(t, true, value)
					marked = append(marked, stringFromAny(person["id"]))
				}
			}
		}
		return marked, seen
	}
	told, seen := marked("primary-owner", auth.RoleOwner)
	require.Equal(t, []string{"invited"}, told)
	require.Contains(t, seen, "shown")

	_, err := e.AddressShown(context.Background(), "invited", fromLetter)
	require.NoError(t, err)
	told, _ = marked("primary-owner", auth.RoleOwner)
	require.Empty(t, told)
}

// overAlready leaves many rows of the person that somebody made with their access and that let
// nobody in any more: keys and sessions that ended, and codes that were used or ran out. Every
// kind has as many.
func overAlready(t *testing.T, e *MemQLEngine, uid string, many int) (written func() int) {
	t.Helper()
	ctx, person := context.Background(), conceptIdentityUser+":"+uid
	past, ago := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano), time.Now().Add(-2*time.Hour)
	over := []struct{ concept, payload string }{
		{conceptIdentityIdentity, `{"active": false, "userId": "` + person + `", "identityType": "api_key", "credentials": {"keyHash": "over"}}`},
		{conceptIdentityAuthSession, `{"userId": "` + uid + `", "subject": "` + uid + `", "tokenHash": "over", "source": "oidc_cookie", "expiresAt": "2999-01-01T00:00:00Z", "revokedAt": "` + past + `"}`},
		{conceptIdentityAuthSession, `{"userId": "", "subject": "` + person + `", "tokenHash": "over", "source": "oidc_cookie", "expiresAt": "` + past + `", "revokedAt": ""}`},
		{conceptIdentityEnrolmentToken, `{"userId": "` + person + `", "tokenHash": "over", "issuedBy": "` + person + `", "expiresAt": "` + past + `"}`},
		{conceptIdentityAuthCode, `{"codeHash": "over", "clientId": "c", "redirectURI": "https://app.example.test/", "identityId": "i", "magicLinkRequestId": "none", "userId": "` + person + `", "expiresAt": "2999-01-01T00:00:00Z", "consumedAt": "` + past + `"}`},
		{conceptIdentityAuthCode, `{"codeHash": "over", "clientId": "c", "redirectURI": "https://app.example.test/", "identityId": "i", "magicLinkRequestId": "none", "userId": "` + person + `", "expiresAt": "` + past + `"}`},
		{conceptIdentityConnectTicket, `{"ticketHash": "over", "purpose": "connect", "identityId": "i", "userId": "` + person + `", "expiresAt": "` + past + `"}`},
		{conceptIdentityDeviceCode, `{"deviceCodeHash": "over", "clientId": "c", "userCodeHash": "over", "intervalSeconds": 5, "status": "redeemed", "approvedByUserId": "` + person + `", "expiresAt": "2999-01-01T00:00:00Z"}`},
		{conceptIdentityDeviceCode, `{"deviceCodeHash": "over", "clientId": "c", "userCodeHash": "over", "intervalSeconds": 5, "status": "approved", "approvedByUserId": "` + person + `", "expiresAt": "` + past + `"}`},
		{conceptIdentityApproval, `{"requestHash": "over", "says": "Something", "digest": "digest", "subject": "a.task", "identityId": "i", "state": "approved", "approvedBy": "` + person + `", "expiresAt": "` + past + `"}`},
	}
	t.Cleanup(func() {
		_, err := e.database().ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE id LIKE ?`, "%:over-"+uid+"-%")
		require.NoError(t, err)
	})
	for kind, row := range over {
		_, err := e.database().ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, concept)
			SELECT ? || n, ?::timestamptz, 'test-fixture', '{}', ?::jsonb, ? FROM generate_series(1, ?) n`,
			fmt.Sprintf("%s:over-%s-%d-", row.concept, uid, kind), ago, row.payload, row.concept, many/len(over))
		require.NoError(t, err)
	}
	return func() (versions int) {
		require.NoError(t, e.database().QueryRowContext(ctx, `SELECT count(*) FROM "MemoryNodes" WHERE id LIKE ?`, "%:over-"+uid+"-%").Scan(&versions))
		return versions
	}
}

// WHAT IS OVER COSTS THE SIGN-IN NOTHING. Whoever came first may have left ten thousand rows
// behind that let nobody in any more. The first letter still signs in at once, ends what is
// good and writes nothing of the rest.
func TestWhatIsOverDoesNotHoldUpTheFirstLetter(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", nil)
	good := seedAccessOf(t, e, "invited")
	written := overAlready(t, e, "invited", 10000)
	require.Equal(t, 10000, written())

	began := time.Now()
	ended, err := e.AddressShown(context.Background(), "invited", fromLetter)
	took := time.Since(began)
	require.NoError(t, err)
	require.True(t, ended)
	require.Less(t, took, 3*time.Second)
	t.Logf("took %s", took)
	require.Empty(t, good())
	require.Equal(t, 10000, written(), "a row that was over was written again")
}

// A code that ran out a moment ago may be good on a node whose clock is behind. It ends too.
func TestWhatRanOutAMomentAgoEndsToo(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", nil)
	seedAuthorityFixture(t, e, conceptIdentityAuthCode, "just-over", map[string]any{"codeHash": "just-over", "clientId": "c", "redirectURI": "https://app.example.test/",
		"userId": "invited", "identityId": "passkey-invited", "magicLinkRequestId": "none", "expiresAt": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)})
	_, err := e.AddressShown(context.Background(), "invited", fromLetter)
	require.NoError(t, err)
	require.NotEmpty(t, shownRow(t, e, conceptIdentityAuthCode, "just-over")["consumedAt"])
}

// THE ACCOUNT OF WHOEVER HAS THE ADDRESS IS NOT DELETED because somebody else asked for it
// before them.
func TestADeletionAskedForBeforeTheAddressWasShownIsCalledOff(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", map[string]any{"deletionScheduledAt": time.Now().UTC().Format(time.RFC3339Nano)})
	_, err := e.AddressShown(context.Background(), "invited", fromLetter)
	require.NoError(t, err)
	person := shownRow(t, e, conceptIdentityUser, "invited")
	require.Empty(t, person["deletionScheduledAt"])
	require.Equal(t, true, person["active"])
}
