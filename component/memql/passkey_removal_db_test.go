package memql

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/core/common"
)

// seedPasskey gives a person one more passkey.
func seedPasskey(t *testing.T, e *MemQLEngine, person, id string) {
	t.Helper()
	seedAuthorityFixture(t, e, conceptIdentityIdentity, id, map[string]any{
		"active": true, "userId": userRef(person), "identityType": "passkey", "label": "The passkey " + id,
		"credentials": map[string]any{"credentialId": "credential-" + id, "publicKey": "key", "signCount": 7, "registeredBy": userRef(person)}})
}

// heard is ctx for an act, and the rows of which whoever listens to it was told that it wrote them.
func heard(ctx context.Context) (context.Context, *[]string) {
	told := []string{}
	return common.ContextWithWriteObserver(ctx, func(concept, id string) { told = append(told, concept+":"+BareShortId(id)) }), &told
}

func entriesOf(t *testing.T, e *MemQLEngine, action string) (out []map[string]any) {
	t.Helper()
	rows, err := authorityRows(context.Background(), e.database(), conceptIdentityAuditEvent)
	require.NoError(t, err)
	for _, row := range rows {
		if p := accountRowPayload(row); p["action"] == action {
			out = append(out, p)
		}
	}
	return out
}

func passkeyWorks(t *testing.T, e *MemQLEngine, id string) bool {
	t.Helper()
	return shownRow(t, e, conceptIdentityIdentity, id)["active"] == true
}

// A person removes a passkey of theirs. It ends together with everything that was opened with
// it, in one write, and with every sign-in that no other passkey of theirs made.
func TestRemovingAPasskeyEndsWhatWasOpenedWithIt(t *testing.T) {
	e := boundaryCast(t)
	ctx := context.Background()
	mine, other := seedAccessOf(t, e, "member"), seedAccessOf(t, e, "adm")
	before, all := mine(), other()
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	session := func(id, passkey, source string) {
		seedAuthorityFixture(t, e, conceptIdentityAuthSession, id, map[string]any{
			"userId": userRef("member"), "subject": "member", "identityId": passkey, "tokenHash": "first-" + id, "refreshTokenHash": "refresh-" + id, "source": source, "expiresAt": soon})
	}
	session("by-it", conceptIdentityIdentity+":passkey-member", "oidc_cookie")
	session("by-it-bare", "passkey-member", "bff_exchange")
	session("assistant-by-it", conceptIdentityIdentity+":passkey-member", "assistant")
	session("by-another", conceptIdentityIdentity+":bare-passkey-member", "oidc_cookie")
	given := linkGiven(t, e, "member")

	listens, told := heard(ctx)
	removed, err := e.RemovePasskey(listens, PasskeyRemoval{PasskeyID: conceptIdentityIdentity + ":passkey-member", Person: userRef("member"), By: "member", SourceIP: "192.0.2.7", UserAgent: "a browser"})
	require.NoError(t, err)
	require.Equal(t, PasskeyRemoved{Sessions: 4, Connections: 1}, removed)
	require.Subset(t, *told, []string{conceptIdentityIdentity + ":passkey-member", conceptIdentityAuthSession + ":by-it", conceptIdentityAuthSession + ":assistant-by-it"}, "the nodes are told")

	row := shownRow(t, e, conceptIdentityIdentity, "passkey-member")
	require.Equal(t, false, row["active"])
	require.Equal(t, "cred-member", row["credentials"].(map[string]any)["credentialId"], "its credential id stays taken")
	for _, id := range []string{"by-it", "by-it-bare", "assistant-by-it"} {
		ended := shownRow(t, e, conceptIdentityAuthSession, id)
		require.NotEmpty(t, ended["revokedAt"], id)
		require.Equal(t, "user_action", ended["revokedReason"])
	}
	require.Empty(t, shownRow(t, e, conceptIdentityAuthSession, "by-another")["revokedAt"])
	// The code, the ticket and the approval of that touch are over with it, and so are the link for
	// another passkey that they made for themselves, and the sign-ins that name no passkey. The
	// rest is as it was, and so is a link that somebody else gave them.
	require.ElementsMatch(t, without(before, "passkey", "code", "ticket", "approval", "approval-given-out", "enrolment", "session", "subject-session", "device"), mine())
	require.Equal(t, "taken", shownRow(t, e, conceptIdentityApproval, "approval-given-out-member")["state"], "it was given out, and serves nothing now")
	require.True(t, given())
	require.ElementsMatch(t, all, other(), "somebody else's access ended with it")

	entries := entriesOf(t, e, "passkey_removed")
	require.Len(t, entries, 1)
	require.Equal(t, userRef("member"), entries[0]["actorUserId"])
	require.Equal(t, conceptIdentityIdentity+":passkey-member", entries[0]["targetId"])
	require.Equal(t, "192.0.2.7", entries[0]["sourceIP"])
	require.Equal(t, map[string]any{"userId": userRef("member"), "own": true, "sessions": 4.0, "connections": 1.0}, entries[0]["detail"])
	require.Empty(t, entries[0]["targetEmail"], "the entry names the person by their id")

	again, err := e.RemovePasskey(ctx, PasskeyRemoval{PasskeyID: "passkey-member", Person: "member", By: "member"})
	require.NoError(t, err)
	require.Equal(t, PasskeyRemoved{AlreadyRemoved: true}, again)
	require.Len(t, entriesOf(t, e, "passkey_removed"), 1, "it was removed once")
}

// linkGiven is a link that adds a passkey for somebody, made by the owner of the instance. It
// says whether the link still works.
func linkGiven(t *testing.T, e *MemQLEngine, person string) (works func() bool) {
	t.Helper()
	seedAuthorityFixture(t, e, conceptIdentityEnrolmentToken, "given", map[string]any{"userId": userRef(person), "tokenHash": "given", "issuedBy": userRef("primary-owner"),
		"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	return func() bool {
		return stringFromAny(shownRow(t, e, conceptIdentityEnrolmentToken, "given")["revokedAt"]) == ""
	}
}

func without(all []string, names ...string) []string {
	return slices.DeleteFunc(slices.Clone(all), func(one string) bool { return slices.Contains(names, one) })
}

// A SIGN-IN GOES ON BY ANOTHER PASSKEY ALONE, one that the person still has and with which they
// made it. A lost device may be signed in by email as well, often as its passkey was made there,
// and nobody can tell. With the last passkey, and when the owner of the instance removes one of
// theirs, every sign-in ends. What signs nobody in is as it was: the connection that another
// passkey made, a token and a badge.
func TestASignInGoesOnByAnotherPasskeyAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		by     string
		in     PasskeyRemoval
		left   []string
		goesOn bool
	}{
		"their last one, by themselves":           {by: "member", in: PasskeyRemoval{Ways: WaysIn{Letters: true}}},
		"their last one, by the instance's owner": {by: "primary-owner"},
		"one of several, by the instance's owner": {by: "primary-owner", left: []string{"bare-passkey"}},
		"one of several, by themselves":           {by: "member", left: []string{"bare-passkey"}, goesOn: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := boundaryCast(t)
			theirs, other := seedAccessOf(t, e, "member"), seedAccessOf(t, e, "adm")
			all, given := other(), linkGiven(t, e, "member")
			if tc.left == nil {
				seedAuthorityFixture(t, e, conceptIdentityIdentity, "bare-passkey-member", map[string]any{"active": false, "userId": "member", "identityType": "passkey", "label": "gone",
					"credentials": map[string]any{"credentialId": "cred2-member", "publicKey": "key", "registeredBy": "member"}})
			}
			seedAuthorityFixture(t, e, conceptIdentityAuthSession, "by-another", map[string]any{"userId": userRef("member"), "subject": "member", "identityId": conceptIdentityIdentity + ":bare-passkey-member",
				"tokenHash": "first", "refreshTokenHash": "refresh", "source": "bff_exchange", "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
			tc.in.PasskeyID, tc.in.Person, tc.in.By = "passkey-member", "member", tc.by
			removed, err := e.RemovePasskey(context.Background(), tc.in)
			require.NoError(t, err)
			require.ElementsMatch(t, append([]string{"token", "badge", "connection"}, tc.left...), theirs())
			require.ElementsMatch(t, all, other(), "somebody else's access ended with it")
			require.True(t, given(), "the link that the owner gave them")
			require.Equal(t, tc.goesOn, shownRow(t, e, conceptIdentityAuthSession, "by-another")["revokedAt"] == nil, "the sign-in with the other passkey")
			require.Equal(t, PasskeyRemoved{Sessions: map[bool]int{true: 2, false: 3}[tc.goesOn], EverySignIn: !tc.goesOn}, removed)
		})
	}
}

// Nobody shuts themselves out: the last passkey stays, unless an email or the directory would
// let its person in again.
func TestTheLastWayInIsNotRemovedByItsPerson(t *testing.T) {
	for name, tc := range map[string]struct {
		person  map[string]any
		in      PasskeyRemoval
		seed    func(t *testing.T, e *MemQLEngine)
		removes bool
	}{
		"nothing else":                      {},
		"the instance sends sign-in emails": {in: PasskeyRemoval{Ways: WaysIn{Letters: true}}, removes: true},
		"their sign-in emails are off":      {person: map[string]any{"signInPolicy": "passkey_only"}, in: PasskeyRemoval{Ways: WaysIn{Letters: true}}},
		"they have no address":              {person: map[string]any{"primaryEmail": ""}, in: PasskeyRemoval{Ways: WaysIn{Letters: true}}},
		// Their first sign-in is by email, whatever they chose, and shows that the address is theirs.
		"they have not shown their address yet": {person: map[string]any{"signInPolicy": "passkey_only", "letInBy": "an-invitation"}, in: PasskeyRemoval{Ways: WaysIn{Letters: true}}, removes: true},
		"an address that was verified once":     {seed: identityOfKind("magic_link", true, map[string]any{"verifiedAt": "2026-01-02T03:04:05Z"})},
		"a passkey that was removed":            {seed: identityOfKind("passkey", false, map[string]any{"credentialId": "gone", "publicKey": "key", "registeredBy": "solo"})},
		"a personal token and a recovery key": {seed: func(t *testing.T, e *MemQLEngine) {
			identityOfKind("api_key", true, map[string]any{"keyHash": "h"})(t, e)
			seedAuthorityFixture(t, e, conceptIdentityIdentity, "a-recovery-key", map[string]any{"active": true, "userId": "solo", "identityType": "recovery_key", "label": "a key",
				"credentials": map[string]any{"keyHash": "h2", "boundOwnerUserId": "solo", "mintedBy": "solo", "claimedAt": "2026-01-02T03:04:05Z"}})
		}},
		"the directory":                       {in: PasskeyRemoval{Ways: WaysIn{Directory: true}}, seed: identityOfKind("oidc", true, map[string]any{"issuer": "https://directory.example.test", "subject": "s", "email": "solo@example.test"}), removes: true},
		"a directory that is no longer there": {seed: identityOfKind("oidc", true, map[string]any{"issuer": "https://directory.example.test", "subject": "s", "email": "solo@example.test"})},
		"another passkey":                     {seed: identityOfKind("passkey", true, map[string]any{"credentialId": "second", "publicKey": "key", "registeredBy": "solo"}), removes: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := boundaryCast(t)
			row := map[string]any{"displayName": "Solo", "primaryEmail": "solo@example.test", "role": "writer", "active": true, "signInPolicy": "any"}
			for key, value := range tc.person {
				row[key] = value
			}
			seedAuthorityFixture(t, e, conceptIdentityUser, "solo", row)
			seedPasskey(t, e, "solo", "only")
			if tc.seed != nil {
				tc.seed(t, e)
			}
			tc.in.PasskeyID, tc.in.Person, tc.in.By = "only", "solo", "solo"
			_, err := e.RemovePasskey(context.Background(), tc.in)
			if tc.removes {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrLastWayIn)
				require.Empty(t, entriesOf(t, e, "passkey_removed"))
			}
			require.Equal(t, !tc.removes, passkeyWorks(t, e, "only"))
		})
	}
}

func identityOfKind(kind string, active bool, credentials map[string]any) func(t *testing.T, e *MemQLEngine) {
	return func(t *testing.T, e *MemQLEngine) {
		seedAuthorityFixture(t, e, conceptIdentityIdentity, "a-"+kind, map[string]any{"active": active, "userId": "solo", "identityType": kind, "label": kind, "credentials": credentials})
	}
}

// AN INVITATION TO AN OWNER ROLE ENDS WITH THE PASSKEY THAT IT WAS SENT WITH, whoever removes
// that. One that was sent with another passkey or by the other owner stays good.
func TestAnOwnerInvitationEndsWithItsPasskey(t *testing.T) {
	for name, tc := range map[string]struct {
		scope, sent, with, removed, of, by string
		stays                              bool
	}{
		"to the instance":                       {scope: "instance", sent: "operator", with: "lost", removed: "lost", of: "operator", by: "operator"},
		"to the organization, by its owner":     {scope: "organization", sent: "recipient", with: "theirs", removed: "theirs", of: "recipient", by: "recipient"},
		"to it, by whoever owns the instance":   {scope: "organization", sent: "recipient", with: "theirs", removed: "theirs", of: "recipient", by: "operator"},
		"one that does not say with which":      {scope: "instance", sent: "operator", removed: "lost", of: "operator", by: "operator"},
		"sent with another passkey":             {scope: "instance", sent: "operator", with: "kept", removed: "lost", of: "operator", by: "operator", stays: true},
		"sent by the other owner":               {scope: "organization", sent: "recipient", with: "theirs", removed: "lost", of: "operator", by: "operator", stays: true},
		"by the other owner, not saying either": {scope: "organization", sent: "recipient", removed: "lost", of: "operator", by: "operator", stays: true},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := ownerFixture(t, "")
			ctx := context.Background()
			handOn(t, e, "organization", "operator", "recipient")
			for passkey, person := range map[string]string{"lost": "operator", "kept": "operator", "theirs": "recipient", "their-other": "recipient"} {
				seedPasskey(t, e, person, passkey)
			}
			_, err := e.Ownership(ctx, OwnershipRequest{Actor: tc.sent, Action: "invite", Scope: tc.scope, Subject: "staff", Digest: "open", Passkey: tc.with,
				Email: stringFromAny(storedVersionOf(t, e, conceptIdentityUser, "staff")["primaryEmail"])})
			require.NoError(t, err)
			before, err := e.Ownership(ctx, OwnershipRequest{Actor: tc.sent, Action: "settings"})
			require.NoError(t, err)
			require.Equal(t, tc.scope, before.Pending)

			_, err = e.RemovePasskey(ctx, PasskeyRemoval{PasskeyID: tc.removed, Person: tc.of, By: tc.by})
			require.NoError(t, err)
			after, err := e.Ownership(ctx, OwnershipRequest{Actor: tc.sent, Action: "settings"})
			require.NoError(t, err)
			_, accepted := e.Ownership(ctx, OwnershipRequest{Actor: "staff", Action: "accept", Digest: "open"})
			removals := entriesOf(t, e, "passkey_removed")
			require.Len(t, removals, 1)
			ended := removals[0]["detail"].(map[string]any)["ownerInvitation"]
			if tc.stays {
				require.NoError(t, accepted)
				require.Nil(t, ended)
				return
			}
			require.ErrorIs(t, accepted, errOwnership)
			require.Equal(t, tc.scope, ended)
			require.Empty(t, after.Pending)
			require.NotEqual(t, before.Revision, after.Revision, "a screen from before chooses nothing any more")
		})
	}
}

// NOBODY HANDS A ROLE ON, OR GETS ONE, WITH A PASSKEY THAT IS NOT THEIRS ANY MORE, although they
// touched it a moment before that.
func TestNoOwnerRoleGoesOnWithAPasskeyThatWasRemoved(t *testing.T) {
	e, _ := ownerFixture(t, "")
	ctx := context.Background()
	handOn(t, e, "organization", "operator", "recipient")
	for passkey, person := range map[string]string{"lost": "operator", "kept": "operator", "of-staff": "staff"} {
		seedPasskey(t, e, person, passkey)
	}
	removes := func(passkey, of string) {
		t.Helper()
		_, err := e.RemovePasskey(ctx, PasskeyRemoval{PasskeyID: passkey, Person: of, By: "operator"})
		require.NoError(t, err)
	}
	invites := func(with string) error {
		_, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "invite", Scope: "instance", Subject: "staff", Digest: "open", Passkey: with,
			Email: stringFromAny(storedVersionOf(t, e, conceptIdentityUser, "staff")["primaryEmail"])})
		return err
	}
	removes("lost", "operator")
	for _, with := range []string{"lost", "of-staff", "no-such-passkey"} {
		require.ErrorIs(t, invites(with), errOwnership, with)
	}
	shown, err := e.Ownership(ctx, OwnershipRequest{Actor: "operator", Action: "settings"})
	require.NoError(t, err)
	require.Empty(t, shown.Pending)
	require.NoError(t, invites("kept"))
	removes("of-staff", "staff")
	_, err = e.Ownership(ctx, OwnershipRequest{Actor: "staff", Action: "accept", Digest: "open", Passkey: "of-staff"})
	require.ErrorIs(t, err, errOwnership)
	require.Equal(t, "owner", shownRow(t, e, conceptIdentityUser, "operator")["role"])
}

// The owner of the instance removes anybody's, the last one too. Nobody else does, whatever
// their role: not the organization's owner, and nobody the passkeys of that owner.
func TestSomebodyElsesPasskeyIsTheInstanceOwnersToRemove(t *testing.T) {
	e, _ := ownerFixture(t, "")
	ctx := context.Background()
	handOn(t, e, "organization", "operator", "recipient")
	seedAuthorityFixture(t, e, conceptIdentityUser, "an-admin", map[string]any{"displayName": "A", "primaryEmail": "an-admin@example.test", "role": "admin", "active": true})
	seedAuthorityFixture(t, e, conceptIdentityUser, "a-developer", map[string]any{"displayName": "D", "primaryEmail": "a-developer@example.test", "role": "developer", "active": true})
	seedAuthorityFixture(t, e, conceptIdentityUser, "a-former-owner", map[string]any{"displayName": "F", "primaryEmail": "former@example.test", "role": "owner", "active": false})
	for _, person := range []string{"recipient", "operator", "a-developer"} {
		seedPasskey(t, e, person, "of-"+person)
	}
	seedAuthorityFixture(t, e, conceptIdentityAuthSession, "open", map[string]any{"userId": userRef("recipient"), "subject": "recipient", "identityId": "of-recipient",
		"tokenHash": "h", "source": "oidc_cookie", "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})

	for _, by := range []string{"an-admin", "a-developer", "a-former-owner", "nobody"} {
		_, err := e.RemovePasskey(ctx, PasskeyRemoval{PasskeyID: "of-recipient", Person: "recipient", By: by})
		require.ErrorIs(t, err, ErrPasskeyOfAnother, by)
	}
	for _, theirs := range []string{"operator", "a-developer"} {
		_, err := e.RemovePasskey(ctx, PasskeyRemoval{PasskeyID: "of-" + theirs, Person: theirs, By: "recipient"})
		require.ErrorIs(t, err, ErrPasskeyOfAnother, "the owner of the organization, %s's", theirs)
	}
	for _, person := range []string{"recipient", "operator", "a-developer"} {
		require.True(t, passkeyWorks(t, e, "of-"+person), person)
	}

	removed, err := e.RemovePasskey(ctx, PasskeyRemoval{PasskeyID: "of-recipient", Person: "recipient", By: "operator"})
	require.NoError(t, err)
	require.Equal(t, PasskeyRemoved{Sessions: 1, EverySignIn: true}, removed)
	require.False(t, passkeyWorks(t, e, "of-recipient"))
	require.Equal(t, "admin", shownRow(t, e, conceptIdentityAuthSession, "open")["revokedReason"])
	entries := entriesOf(t, e, "passkey_removed")
	require.Len(t, entries, 1)
	require.Equal(t, userRef("operator"), entries[0]["actorUserId"])
	require.Equal(t, map[string]any{"userId": userRef("recipient"), "own": false, "sessions": 1.0, "connections": 0.0}, entries[0]["detail"])
	require.Empty(t, entries[0]["targetEmail"], "the address of somebody who did not remove it")

	_, err = e.RemovePasskey(ctx, PasskeyRemoval{PasskeyID: "of-operator", Person: "operator", By: "operator"})
	require.ErrorIs(t, err, ErrLastWayIn, "the owner of the instance is no exception with their own")
}

// An id that is no passkey of the person named is refused, whatever else it is.
func TestOnlyAPasskeyOfThatPersonIsRemoved(t *testing.T) {
	e := boundaryCast(t)
	theirs, mine := seedAccessOf(t, e, "member"), seedAccessOf(t, e, "adm")
	before, own := theirs(), mine()
	for name, id := range map[string]string{"nothing": "", "no row": "no-such-row", "another person's": "passkey-member", "a badge": "badge-adm", "a session": "session-adm"} {
		_, err := e.RemovePasskey(context.Background(), PasskeyRemoval{PasskeyID: id, Person: "adm", By: "adm"})
		require.ErrorIs(t, err, ErrNoSuchPasskey, name)
	}
	seedPasskey(t, e, "left", "of-somebody-suspended")
	seedPasskey(t, e, "left", "another")
	seedAuthorityFixture(t, e, conceptIdentityUser, "left", map[string]any{"displayName": "Left", "primaryEmail": "left@example.test", "role": "writer", "active": false})
	_, err := e.RemovePasskey(context.Background(), PasskeyRemoval{PasskeyID: "of-somebody-suspended", Person: "left", By: "left"})
	require.ErrorIs(t, err, ErrPasskeyOfAnother, "nobody who is suspended removes anything, not even theirs")
	require.True(t, passkeyWorks(t, e, "of-somebody-suspended"))
	require.ElementsMatch(t, before, theirs())
	require.ElementsMatch(t, own, mine())
	require.Empty(t, entriesOf(t, e, "passkey_removed"))
}

// WHOEVER HANDS THE INSTANCE ON AT THAT MOMENT REMOVES NOBODY ELSE'S ANY MORE: who owns it is asked
// once the handover is stored.
func TestARemovalWaitsForAHandoverOfTheInstance(t *testing.T) {
	e, other := ownerFixture(t, "")
	ctx, db := context.Background(), e.database()
	seedPasskey(t, e, "staff", "theirs")
	handover, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = handover.Rollback() })
	_, err = handover.ExecContext(ctx, accountAuthorityLock)
	require.NoError(t, err)
	_, err = handover.ExecContext(ctx, `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", concept, type, schema, payload, provenance)
		SELECT id, clock_timestamp(), "createdBy", concept, type, schema, jsonb_set(payload, '{role}', '"viewer"'), provenance FROM "MemoryNodes"
		WHERE concept = ? AND id = ? ORDER BY "createdAt" DESC LIMIT 1`, conceptIdentityUser, userRef("operator"))
	require.NoError(t, err)
	removed := make(chan error, 1)
	go func() {
		_, err := other.RemovePasskey(ctx, PasskeyRemoval{PasskeyID: "theirs", Person: "staff", By: "operator"})
		removed <- err
	}()
	waitForAccountAuthorityWaiter(t, e)
	require.NoError(t, handover.Commit())
	require.ErrorIs(t, <-removed, ErrPasskeyOfAnother)
	require.True(t, passkeyWorks(t, e, "theirs"))
}

// A sign-in that read the passkey before it was removed and writes its session afterwards is
// refused, and one that wrote it first is found and ended.
func TestASignInAtTheMomentOfARemovalDoesNotOutlastIt(t *testing.T) {
	for _, first := range []string{"the removal", "the sign-in"} {
		t.Run(first+" comes first", func(t *testing.T) {
			e := boundaryCast(t)
			ctx, db := context.Background(), e.database()
			seedPasskey(t, e, "member", "in-use")
			seedPasskey(t, e, "member", "another")
			read, _, err := authorityRow(ctx, db, conceptIdentityIdentity, "in-use")
			require.NoError(t, err)
			does := map[string]func() error{
				"the removal": func() error {
					_, err := e.RemovePasskey(ctx, PasskeyRemoval{PasskeyID: "in-use", Person: "member", By: "member"})
					return err
				},
				"the sign-in": func() error {
					_, err := e.Execute(ContextWithRowVersionFence(groupSeedCtx(), conceptIdentityIdentity, "in-use", read.CreatedAt),
						`mutation createAuthSession(sessionId: "at-that-moment", subject: "member", userId: "member", tokenHash: "h", refreshTokenHash: "r", source: "oidc_cookie", identityId: "in-use", clientLabel: "", expiresAt: "`+
							time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)+`", clientId: "")`)
					return err
				},
			}
			second := map[string]string{"the removal": "the sign-in", "the sign-in": "the removal"}[first]
			done := map[string]chan error{first: make(chan error, 1), second: make(chan error, 1)}
			release := holdsVersions(t, db, conceptIdentityIdentity, "in-use")
			for at, what := range []string{first, second} {
				go func() { done[what] <- does[what]() }()
				waitUntilQueued(t, db, at+1, conceptIdentityIdentity+":in-use")
			}
			release()
			require.NoError(t, <-done["the removal"])
			err = <-done["the sign-in"]
			row, found, readErr := authorityRow(ctx, db, conceptIdentityAuthSession, "at-that-moment")
			require.NoError(t, readErr)
			if first == "the removal" {
				require.True(t, IsRowVersionChanged(err), "%v", err)
				require.False(t, found)
				return
			}
			require.NoError(t, err)
			require.True(t, found)
			require.NotEmpty(t, accountRowPayload(row)["revokedAt"])
			t.Cleanup(func() {
				_, err := db.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE id = ?`, conceptIdentityAuthSession+":at-that-moment")
				require.NoError(t, err)
			})
		})
	}
}

// All of it or nothing: while something that was opened with it cannot be ended, the passkey
// is not removed either.
func TestAPasskeyIsNotRemovedByHalf(t *testing.T) {
	e := boundaryCast(t)
	seedPasskey(t, e, "member", "in-use")
	seedPasskey(t, e, "member", "another")
	seedAuthorityFixture(t, e, conceptIdentityAuthSession, "cannot-end", map[string]any{"userId": userRef("member"), "identityId": "in-use", "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	_, err := e.RemovePasskey(context.Background(), PasskeyRemoval{PasskeyID: "in-use", Person: "member", By: "member"})
	require.Error(t, err)
	var refusal *BuiltinRefusal
	require.False(t, errors.As(err, &refusal), "a failure is told as a refusal: %v", err)
	require.True(t, passkeyWorks(t, e, "in-use"))
	require.Empty(t, entriesOf(t, e, "passkey_removed"))
}
