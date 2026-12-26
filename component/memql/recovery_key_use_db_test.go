package memql

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// seedRecoveryKey gives a person a recovery key that somebody fetched. Its row has a field that
// this release does not know.
func seedRecoveryKey(t *testing.T, e *MemQLEngine, person, id string, over map[string]any) {
	t.Helper()
	credentials := map[string]any{"keyHash": "hash-" + id, "boundOwnerUserId": userRef(person), "mintedBy": "system:identity-svc",
		"claimedAt": "2026-01-02T03:04:05Z", "claimedFromIP": "", "redeemedAt": "", "redeemedFromIP": "", "rotatedFrom": "", "ofALaterRelease": "kept"}
	for key, value := range over {
		credentials[key] = value
	}
	seedAuthorityFixture(t, e, conceptIdentityIdentity, id, map[string]any{"active": true, "userId": userRef(person), "identityType": "recovery_key", "label": "A key", "credentials": credentials})
}

// ofKey is what the row of a key says in one field.
func ofKey(t *testing.T, e *MemQLEngine, id, field string) string {
	t.Helper()
	holds, _ := shownRow(t, e, conceptIdentityIdentity, id)["credentials"].(map[string]any)
	return stringFromAny(holds[field])
}

func aNewPasskey(id string) NewPasskey {
	return NewPasskey{ID: id, Label: "A new one", CredentialID: "credential-" + id, PublicKey: "new-key", AAGUID: "aaguid", SignCount: 3, Transports: []string{"internal"}, BackupEligible: true, BackupState: true}
}

// recoveryAt is the use of the key of the tests at a time.
func recoveryAt(now time.Time) RecoveryKeyUse {
	return RecoveryKeyUse{KeyID: conceptIdentityIdentity + ":the-key", Now: now, SourceIP: "192.0.2.7", UserAgent: "a browser"}
}

func theMoment() time.Time { return time.Now().UTC().Truncate(time.Second) }

// newsOf is what a screen tells somebody about recovery keys, asked on a node.
func newsOf(t *testing.T, e *MemQLEngine, person string) any {
	t.Helper()
	got, err := callAccountBuiltin(e, signedIn(t, e, person, auth.RoleReader, "sid-"+person, nil), "myAccounts()")
	require.NoError(t, err)
	require.Contains(t, got, "accounts")
	return got["recoveryKey"]
}

// WHO HEARS OF A KEY THAT WAITS: its person and both owners, whoever it belongs to, by a letter
// and on their screen. Nobody else does, and neither does somebody who is suspended.
func TestWhoHearsOfARecoveryKeyThatWaits(t *testing.T) {
	for person, tc := range map[string]struct {
		owns string
		told []string
	}{
		"operator":  {"instance", []string{"operator", "recipient"}},
		"recipient": {"organization", []string{"operator", "recipient"}},
		"staff":     {"", []string{"operator", "recipient", "staff"}},
	} {
		t.Run(person, func(t *testing.T) {
			e, other := ownerFixture(t, "")
			ctx := context.Background()
			handOn(t, e, "organization", "operator", "recipient")
			seedPrincipal(t, e, "former", auth.RoleOwner)
			former := storedVersionOf(t, e, conceptIdentityUser, "former")
			former["active"] = false
			seedAuthorityFixture(t, e, conceptIdentityUser, "former", former)
			seedPrincipal(t, e, "colleague", auth.RoleDeveloper)
			seedPasskey(t, e, person, "theirs")
			seedRecoveryKey(t, e, "operator", "fetched", nil)
			seedRecoveryKey(t, e, person, "the-key", nil)
			everybody := []string{"operator", "recipient", "staff", "colleague"}
			for _, reader := range everybody {
				require.Nil(t, newsOf(t, e, reader), "%s, while nothing waits", reader)
			}

			began := theMoment()
			asked, err := e.AskToUseRecoveryKey(ctx, recoveryAt(began))
			require.NoError(t, err)
			require.Equal(t, tc.owns, asked.Owns)
			var letters []ToldOfRecovery
			for _, reader := range tc.told {
				letters = append(letters, ToldOfRecovery{Address: reader + "@example.test", Own: reader == person})
			}
			require.ElementsMatch(t, letters, asked.Tell)
			for _, reader := range everybody {
				var want any
				if slices.Contains(tc.told, reader) {
					want = map[string]any{"opensAt": storedTime(began.Add(24 * time.Hour)), "own": reader == person, "owns": tc.owns}
				}
				for _, node := range []*MemQLEngine{e, other} {
					require.Equal(t, want, newsOf(t, node, reader), "%s, while it waits", reader)
				}
			}

			require.NoError(t, other.CallOffRecovery(ctx, RecoverySignIn{Person: person, How: "directory", Now: began.Add(time.Hour)}))
			for _, reader := range everybody {
				require.Nil(t, newsOf(t, e, reader), "%s, after it was called off", reader)
			}
			// The key of somebody who is suspended opens nothing, so there is nothing to stop.
			_, err = e.AskToUseRecoveryKey(ctx, recoveryAt(began.Add(2*time.Hour)))
			require.NoError(t, err)
			if person == "staff" {
				theirs := storedVersionOf(t, e, conceptIdentityUser, person)
				theirs["active"] = false
				seedAuthorityFixture(t, e, conceptIdentityUser, person, theirs)
				require.Nil(t, newsOf(t, e, "operator"))
			}
		})
	}
}

// An owner who is suspended owns nothing for as long as that, so no letter goes to them.
func TestASuspendedOwnerHearsOfNoRecoveryKey(t *testing.T) {
	e, _ := ownerFixture(t, "")
	handOn(t, e, "organization", "operator", "recipient")
	organizationOwner := storedVersionOf(t, e, conceptIdentityUser, "recipient")
	organizationOwner["active"] = false
	seedAuthorityFixture(t, e, conceptIdentityUser, "recipient", organizationOwner)
	seedPasskey(t, e, "operator", "lost")
	seedRecoveryKey(t, e, "operator", "the-key", nil)
	asked, err := e.AskToUseRecoveryKey(context.Background(), recoveryAt(theMoment()))
	require.NoError(t, err)
	require.Equal(t, []ToldOfRecovery{{Address: "operator@example.test", Own: true}}, asked.Tell)
}

// Whoever owns the instance reads that they have no recovery key, until they fetch one and again
// once they have used it: the one that the instance made by itself is nobody's to use. What waits
// comes before that, a key of their own before one of somebody else, and of those the one that
// opens first.
func TestAnInstanceOwnerWithoutARecoveryKeyIsTold(t *testing.T) {
	e, _ := ownerFixture(t, "")
	ctx := context.Background()
	handOn(t, e, "organization", "operator", "recipient")
	missing := map[string]any{"missing": true}
	require.Equal(t, missing, newsOf(t, e, "operator"))
	require.Nil(t, newsOf(t, e, "recipient"), "the Instance Owner gives them another way in")
	require.Nil(t, newsOf(t, e, "staff"))
	seedRecoveryKey(t, e, "operator", "made-by-itself", map[string]any{"claimedAt": ""})
	require.Equal(t, missing, newsOf(t, e, "operator"))
	seedRecoveryKey(t, e, "recipient", "of-the-other", nil)
	require.Equal(t, missing, newsOf(t, e, "operator"))

	began := theMoment()
	seedPasskey(t, e, "recipient", "the-others")
	_, err := e.AskToUseRecoveryKey(ctx, RecoveryKeyUse{KeyID: "of-the-other", Now: began})
	require.NoError(t, err)
	others := map[string]any{"opensAt": storedTime(began.Add(24 * time.Hour)), "own": false, "owns": "organization"}
	require.Equal(t, others, newsOf(t, e, "operator"))
	seedPasskey(t, e, "staff", "a-colleagues")
	seedRecoveryKey(t, e, "staff", "a-later-one", nil)
	_, err = e.AskToUseRecoveryKey(ctx, RecoveryKeyUse{KeyID: "a-later-one", Now: began.Add(time.Minute)})
	require.NoError(t, err)
	require.Equal(t, others, newsOf(t, e, "operator"))
	require.NoError(t, e.CallOffRecovery(ctx, RecoverySignIn{Person: "staff", How: "directory", Now: began.Add(2 * time.Minute)}))

	seedRecoveryKey(t, e, "operator", "the-key", nil)
	seedPasskey(t, e, "operator", "lost")
	require.Equal(t, others, newsOf(t, e, "operator"))
	_, err = e.AskToUseRecoveryKey(ctx, recoveryAt(began.Add(time.Hour)))
	require.NoError(t, err)
	require.Equal(t, map[string]any{"opensAt": storedTime(began.Add(25 * time.Hour)), "own": true, "owns": "instance"}, newsOf(t, e, "operator"))

	require.NoError(t, e.UseRecoveryKey(ctx, recoveryAt(began.Add(25*time.Hour)), aNewPasskey("new")))
	require.NoError(t, e.CallOffRecovery(ctx, RecoverySignIn{Person: "recipient", How: "directory", Now: began.Add(26 * time.Hour)}))
	require.Equal(t, missing, newsOf(t, e, "operator"), "a key is good once")
}

// The key opens at once for whoever has no way in left, and only for them. An address that was
// verified once is no way in where no sign-in email goes out.
func TestARecoveryKeyOpensAtOnceOnlyWithNoWayInLeft(t *testing.T) {
	directory := map[string]any{"issuer": "https://directory.example.test", "subject": "s", "email": "solo@example.test"}
	for name, tc := range map[string]struct {
		person map[string]any
		ways   WaysIn
		seed   func(t *testing.T, e *MemQLEngine)
		waits  bool
	}{
		"nothing":                                     {},
		"a passkey":                                   {seed: identityOfKind("passkey", true, map[string]any{"credentialId": "c", "publicKey": "key", "registeredBy": "solo"}), waits: true},
		"a passkey that was removed":                  {seed: identityOfKind("passkey", false, map[string]any{"credentialId": "c", "publicKey": "key", "registeredBy": "solo"})},
		"an email":                                    {ways: WaysIn{Letters: true}, waits: true},
		"an address that was verified once":           {seed: identityOfKind("magic_link", true, map[string]any{"verifiedAt": "2026-01-02T03:04:05Z"})},
		"that address, and their emails are off":      {person: map[string]any{"signInPolicy": "passkey_only"}, ways: WaysIn{Letters: true}, seed: identityOfKind("magic_link", true, map[string]any{"verifiedAt": "2026-01-02T03:04:05Z"})},
		"the directory":                               {ways: WaysIn{Directory: true}, seed: identityOfKind("oidc", true, directory), waits: true},
		"a directory that is no longer there":         {seed: identityOfKind("oidc", true, directory)},
		"a token of theirs, which signs nobody in":    {seed: identityOfKind("api_key", true, map[string]any{"keyHash": "h"})},
		"somebody else's passkey, and theirs is lost": {seed: func(t *testing.T, e *MemQLEngine) { seedPasskey(t, e, "member", "of-member") }},
	} {
		t.Run(name, func(t *testing.T) {
			e := boundaryCast(t)
			row := map[string]any{"displayName": "Solo", "primaryEmail": "solo@example.test", "role": "writer", "active": true, "signInPolicy": "any"}
			for key, value := range tc.person {
				row[key] = value
			}
			seedAuthorityFixture(t, e, conceptIdentityUser, "solo", row)
			seedRecoveryKey(t, e, "solo", "the-key", nil)
			if tc.seed != nil {
				tc.seed(t, e)
			}
			now := theMoment()
			use := recoveryAt(now)
			use.Ways = tc.ways

			asked, err := e.AskToUseRecoveryKey(context.Background(), use)
			require.NoError(t, err)
			require.Equal(t, !tc.waits, asked.Opens)
			err = e.UseRecoveryKey(context.Background(), use, aNewPasskey("new"))
			if tc.waits {
				require.Equal(t, now.Add(24*time.Hour), asked.OpensAt)
				require.ErrorIs(t, err, ErrRecoveryWaits)
				return
			}
			require.NoError(t, err)
			require.Empty(t, asked.Tell, "nobody waits, so nobody has to stop it")
			require.Empty(t, entriesOf(t, e, "recovery_key_asked"))
			require.True(t, passkeyWorks(t, e, "new"))
		})
	}
}

// While a way in is on record the key waits a day. The day is stored, so another node goes by
// the same one, and asking again neither moves it nor tells anybody again.
func TestARecoveryKeyWaitsOneDay(t *testing.T) {
	e, other := ownerFixture(t, "")
	ctx := context.Background()
	handOn(t, e, "organization", "operator", "recipient")
	seedPasskey(t, e, "operator", "lost")
	seedRecoveryKey(t, e, "operator", "the-key", nil)
	began := theMoment()
	opens := began.Add(24 * time.Hour)

	require.ErrorIs(t, e.UseRecoveryKey(ctx, recoveryAt(began), aNewPasskey("new")), ErrRecoveryWaits, "nobody has asked yet")
	asked, err := e.AskToUseRecoveryKey(ctx, recoveryAt(began))
	require.NoError(t, err)
	require.ElementsMatch(t, []ToldOfRecovery{{Address: "operator@example.test", Own: true}, {Address: "recipient@example.test"}}, asked.Tell)
	asked.Tell = nil
	require.Equal(t, RecoveryKeyAsked{OpensAt: opens, Owns: "instance"}, asked)

	for _, later := range []time.Duration{time.Second, 23*time.Hour + 59*time.Minute, 24*time.Hour - time.Second} {
		again, err := other.AskToUseRecoveryKey(ctx, recoveryAt(began.Add(later)))
		require.NoError(t, err)
		require.Equal(t, RecoveryKeyAsked{OpensAt: opens}, again, "%s later", later)
		require.ErrorIs(t, other.UseRecoveryKey(ctx, recoveryAt(began.Add(later)), aNewPasskey("new")), ErrRecoveryWaits, "%s later", later)
	}
	require.True(t, passkeyWorks(t, e, "lost"))
	_, found, err := authorityRow(ctx, e.database(), conceptIdentityIdentity, "new")
	require.NoError(t, err)
	require.False(t, found)

	open, err := other.AskToUseRecoveryKey(ctx, recoveryAt(opens))
	require.NoError(t, err)
	require.Equal(t, RecoveryKeyAsked{Opens: true, OpensAt: opens}, open)
	require.NoError(t, other.UseRecoveryKey(ctx, recoveryAt(opens.Add(time.Minute)), aNewPasskey("new")))
	require.False(t, passkeyWorks(t, e, "lost"))
	require.True(t, passkeyWorks(t, e, "new"))
	require.ErrorIs(t, e.UseRecoveryKey(ctx, recoveryAt(opens.Add(time.Hour)), aNewPasskey("another")), ErrRecoveryKeySpent)
	_, err = e.AskToUseRecoveryKey(ctx, recoveryAt(opens.Add(time.Hour)))
	require.ErrorIs(t, err, ErrRecoveryKeySpent)

	entries := entriesOf(t, e, "recovery_key_asked")
	require.Len(t, entries, 1, "it was asked for once")
	require.Equal(t, map[string]any{"opensAt": storedTime(opens)}, entries[0]["detail"])
	require.Equal(t, conceptIdentityIdentity+":the-key", entries[0]["targetId"])
	require.Equal(t, userRef("operator"), entries[0]["actorUserId"])
	require.Equal(t, "192.0.2.7", entries[0]["sourceIP"])
	require.Empty(t, entries[0]["targetEmail"])
}

// Whoever uses the key has one passkey afterwards, and nothing from before opens anything. The
// passkey is stored as one that somebody adds while signed in.
func TestARecoveryKeyEndsAllThatWasBeforeIt(t *testing.T) {
	e := boundaryCast(t)
	ctx := context.Background()
	seedAuthorityFixture(t, e, conceptIdentityUser, "own2", map[string]any{"displayName": "own2", "primaryEmail": "own2@example.test", "role": "owner", "active": true, "revocationEpoch": 4, "signInPolicy": "passkey_only"})
	theirs, others := seedAccessOf(t, e, "own2"), seedAccessOf(t, e, "adm")
	all := others()
	seedRecoveryKey(t, e, "own2", "the-key", map[string]any{"askedAt": "2026-01-02T03:04:05Z", "opensAt": "2026-01-03T03:04:05Z"})
	seedRecoveryKey(t, e, "own2", "another-key", nil)
	now := theMoment()

	listens, told := heard(ctx)
	require.NoError(t, e.UseRecoveryKey(listens, recoveryAt(now), aNewPasskey("new")))
	require.Subset(t, *told, []string{conceptIdentityUser + ":own2", conceptIdentityIdentity + ":new", conceptIdentityIdentity + ":the-key"}, "the nodes are told")
	require.Empty(t, theirs(), "what still works")
	require.ElementsMatch(t, all, others(), "somebody else's")
	require.Equal(t, false, shownRow(t, e, conceptIdentityIdentity, "another-key")["active"])
	person := shownRow(t, e, conceptIdentityUser, "own2")
	require.EqualValues(t, 5, person["revocationEpoch"], "a token that was issued before is refused")
	require.Equal(t, "passkey_only", person["signInPolicy"])

	key := shownRow(t, e, conceptIdentityIdentity, "the-key")
	require.Equal(t, false, key["active"])
	require.Equal(t, storedTime(now), ofKey(t, e, "the-key", "redeemedAt"))
	require.Equal(t, "192.0.2.7", ofKey(t, e, "the-key", "redeemedFromIP"))
	require.Equal(t, "hash-the-key", ofKey(t, e, "the-key", "keyHash"))
	require.Equal(t, "kept", ofKey(t, e, "the-key", "ofALaterRelease"))

	_, err := e.Execute(systemKeyWriter(), `mutation createPasskeyIdentity(identityId: "added", userId: "own2", label: "A new one", credentialId: "credential-new", publicKey: "new-key", signCount: 3, aaguid: "aaguid", transports: ["internal"], backupEligible: true, backupState: true, registeredBy: "`+userRef("own2")+`")`)
	require.NoError(t, err)
	require.Equal(t, shownRow(t, e, conceptIdentityIdentity, "added"), shownRow(t, e, conceptIdentityIdentity, "new"))

	entries := entriesOf(t, e, "recovery_key_used")
	require.Len(t, entries, 1)
	require.Equal(t, conceptIdentityIdentity+":the-key", entries[0]["targetId"])
	require.Equal(t, map[string]any{"passkeyId": conceptIdentityIdentity + ":new", "waited": true, "signInKeys": 5.0, "sessions": 2.0, "connections": 1.0}, entries[0]["detail"])
}

// makesForThemselves is all that lets somebody in without the session that they make it in: what
// lastsWithoutASession has for its own person, and a link for a passkey.
func makesForThemselves(uid string) map[string]func(context.Context, *MemQLEngine, string) error {
	makes := lastsWithoutASession(uid)
	delete(makes, "a badge for somebody else")
	delete(makes, "the deletion of their account")
	makes["a link for a passkey"] = func(ctx context.Context, e *MemQLEngine, id string) error {
		_, err := e.Execute(auth.ContextWithInternalOrigin(ctx), fmt.Sprintf(`mutation createEnrolmentToken(enrolmentId: %q, userId: %q, tokenHash: "h", issuedBy: %q, expiresAt: %q)`,
			id, uid, uid, storedTime(time.Now().Add(time.Hour))))
		return err
	}
	makes["a personal token, late in an operation"] = func(ctx context.Context, e *MemQLEngine, id string) error {
		ctx, err := startOperation(ctx, "of.an.app")
		if err == nil {
			_, err = askOfCaller(ctx) // as for what it stored before
		}
		if err == nil {
			err = makes["a personal token"](ctx, e, id)
		}
		return err
	}
	return makes
}

// isStored is whether there is a key with this id, or a link.
func isStored(t *testing.T, e *MemQLEngine, id string) bool {
	t.Helper()
	for _, kind := range []string{conceptIdentityIdentity, conceptIdentityEnrolmentToken} {
		_, found, err := authorityRow(context.Background(), e.database(), kind, id)
		require.NoError(t, err)
		if found {
			return true
		}
	}
	return false
}

// NOTHING THAT LETS SOMEBODY IN IS STORED RIGHT AFTER THE USE. Whoever was the person until then
// makes a key, the sign-in that they came with stands, the recovery key is used, and then theirs
// would be stored: nothing would end it any more.
func TestNothingLastingIsMadeWhileARecoveryKeyIsUsed(t *testing.T) {
	for what, makes := range makesForThemselves("primary-owner") {
		t.Run(what, func(t *testing.T) {
			e := boundaryCast(t)
			seedRecoveryKey(t, e, "primary-owner", "the-key", nil)
			ended, used := errors.New("this session has ended"), false
			ctx := auth.ContextWithCredentialStanding(ownSession(t, e, "primary-owner", auth.RoleOwner), "primary-owner", func() error {
				if used {
					return ended
				}
				used = true
				require.NoError(t, e.UseRecoveryKey(context.Background(), recoveryAt(theMoment()), aNewPasskey("new")))
				return nil // as it was asked a moment before
			})
			require.ErrorIs(t, makes(ctx, e, "lasting"), ended)
			require.True(t, used)
			require.False(t, isStored(t, e, "lasting"))
		})
	}
}

// Something else on their row may change at that moment, their name for one. What they make is
// made then, once they were asked about again.
func TestWhatLastsIsMadeWhileANameChanges(t *testing.T) {
	for what, makes := range makesForThemselves("primary-owner") {
		t.Run(what, func(t *testing.T) {
			e, asked := boundaryCast(t), 0
			ctx := auth.ContextWithCredentialStanding(ownSession(t, e, "primary-owner", auth.RoleOwner), "primary-owner", func() error {
				if asked++; asked == 1 {
					seedPrincipal(t, e, "primary-owner", auth.RoleOwner)
				}
				return nil
			})
			require.NoError(t, makes(ctx, e, "lasting"))
			require.Equal(t, 2, asked)
			require.True(t, isStored(t, e, "lasting"))
		})
	}
}

// Where the row of whoever makes it cannot be read, nothing is made, and they are told to try
// again. A write that fails at any other read stores nothing either.
func TestNothingLastingIsMadeWhileItsMakerCannotBeRead(t *testing.T) {
	for what, makes := range makesForThemselves("primary-owner") {
		t.Run(what, func(t *testing.T) {
			e, told := boundaryCast(t), false
			e.database().AddQueryHook(&readThatFails{})
			for at := int64(1); ; at++ {
				ctx := auth.ContextWithCredentialStanding(ownSession(t, e, "primary-owner", auth.RoleOwner), "primary-owner", func() error { return nil })
				id, failing := fmt.Sprintf("lasting-%d", at), &readThatFails{}
				failing.at.Store(at)
				err := makes(context.WithValue(ctx, readThatFailsKey{}, failing), e, id)
				if failing.seen.Load() < at { // it made fewer
					require.NoError(t, err)
					break
				}
				require.Equal(t, err == nil, isStored(t, e, id), "read %d: %v", at, err)
				told = told || err != nil && strings.Contains(err.Error(), "whether whoever asks is still signed in could not be read just now; try again")
			}
			require.True(t, told)
		})
	}
}

// A sign-in of the person calls the request off, in its day and after it, for as long as the
// key was not used. Somebody who asks again waits a day of their own, and learns of it.
func TestASignInCallsARecoveryOff(t *testing.T) {
	for name, tc := range map[string]struct {
		after   time.Duration
		passkey string
		how     string
	}{
		"with a passkey, in the day":  {3 * time.Hour, "lost", "passkey"},
		"by a letter, in the day":     {3 * time.Hour, "", "letter"},
		"with a passkey, a day later": {30 * time.Hour, "lost", "passkey"},
	} {
		t.Run(name, func(t *testing.T) {
			e, other := ownerFixture(t, "")
			ctx := context.Background()
			seedPasskey(t, e, "operator", "lost")
			seedRecoveryKey(t, e, "operator", "the-key", nil)
			began := theMoment()
			signsIn := RecoverySignIn{Person: userRef("operator"), Passkey: tc.passkey, How: tc.how, Now: began.Add(tc.after), SourceIP: "198.51.100.4", UserAgent: "another browser"}

			require.NoError(t, e.CallOffRecovery(ctx, signsIn), "nobody has asked")
			_, err := e.AskToUseRecoveryKey(ctx, recoveryAt(began))
			require.NoError(t, err)
			require.NoError(t, e.CallOffRecovery(ctx, RecoverySignIn{Person: "recipient", How: "letter", Now: began}), "somebody else's sign-in")
			require.NotEmpty(t, ofKey(t, e, "the-key", "opensAt"))
			require.Empty(t, entriesOf(t, e, "recovery_key_called_off"))

			require.NoError(t, other.CallOffRecovery(ctx, signsIn))
			require.Empty(t, ofKey(t, e, "the-key", "opensAt"))
			require.Equal(t, "kept", ofKey(t, e, "the-key", "ofALaterRelease"))
			entries := entriesOf(t, e, "recovery_key_called_off")
			require.Len(t, entries, 1)
			require.Equal(t, map[string]any{"by": tc.how, "askedAt": storedTime(began), "opensAt": storedTime(began.Add(24 * time.Hour))}, entries[0]["detail"])
			require.Equal(t, "198.51.100.4", entries[0]["sourceIP"])
			require.NoError(t, e.CallOffRecovery(ctx, signsIn))
			require.Len(t, entriesOf(t, e, "recovery_key_called_off"), 1, "it is called off once")

			later := began.Add(31 * time.Hour)
			require.ErrorIs(t, e.UseRecoveryKey(ctx, recoveryAt(later), aNewPasskey("new")), ErrRecoveryCalledOff)
			require.True(t, passkeyWorks(t, e, "lost"))
			again, err := e.AskToUseRecoveryKey(ctx, recoveryAt(later))
			require.NoError(t, err)
			require.NotEmpty(t, again.Tell)
			again.Tell = nil
			require.Equal(t, RecoveryKeyAsked{OpensAt: later.Add(24 * time.Hour), CalledOffAt: began.Add(tc.after), Owns: "instance"}, again)
			require.ErrorIs(t, e.UseRecoveryKey(ctx, recoveryAt(later), aNewPasskey("new")), ErrRecoveryWaits)
		})
	}
}

// A sign-in at the moment of a use: whichever comes first, the other is refused.
func TestASignInAndARecoveryAtTheSameMoment(t *testing.T) {
	for _, first := range []string{"the use", "the sign-in"} {
		t.Run(first+" comes first", func(t *testing.T) {
			e, other := ownerFixture(t, "")
			ctx, db := context.Background(), e.database()
			seedPasskey(t, e, "operator", "lost")
			began := theMoment()
			seedRecoveryKey(t, e, "operator", "the-key", map[string]any{"askedAt": storedTime(began), "opensAt": storedTime(began.Add(24 * time.Hour))})
			later := began.Add(25 * time.Hour)
			does := map[string]func() error{
				"the use": func() error { return e.UseRecoveryKey(ctx, recoveryAt(later), aNewPasskey("new")) },
				"the sign-in": func() error {
					return other.CallOffRecovery(ctx, RecoverySignIn{Person: "operator", Passkey: "lost", How: "passkey", Now: later})
				},
			}
			second := map[string]string{"the use": "the sign-in", "the sign-in": "the use"}[first]
			done := map[string]chan error{first: make(chan error, 1), second: make(chan error, 1)}
			release := holdsVersions(t, db, conceptIdentityUser, "operator")
			for at, what := range []string{first, second} {
				go func() { done[what] <- does[what]() }()
				waitUntilQueued(t, db, at+1, conceptIdentityUser+":operator")
			}
			release()
			require.NoError(t, <-done[first])
			require.ErrorIs(t, <-done[second], map[string]error{"the use": ErrRecoveryCalledOff, "the sign-in": ErrSignInEnded}[second])
			require.Equal(t, first == "the sign-in", passkeyWorks(t, e, "lost"))
			require.Len(t, append(entriesOf(t, e, "recovery_key_used"), entriesOf(t, e, "recovery_key_called_off")...), 1)
		})
	}
}

// A KEY THAT ANOTHER ONE REPLACES AT THAT MOMENT STAYS ENDED. Whoever signs in or brings the key
// does not write over its end what they had read before.
func TestAKeyThatIsJustReplacedStaysEnded(t *testing.T) {
	for what, does := range map[string]struct {
		act  func(ctx context.Context, e *MemQLEngine) error
		want error
	}{
		"a sign-in": {act: func(ctx context.Context, e *MemQLEngine) error {
			return e.CallOffRecovery(ctx, RecoverySignIn{Person: "operator", How: "letter", Now: theMoment()})
		}},
		"whoever has the key": {act: func(ctx context.Context, e *MemQLEngine) error {
			_, err := e.AskToUseRecoveryKey(ctx, recoveryAt(theMoment()))
			return err
		}, want: ErrRecoveryKeyEnded},
	} {
		t.Run(what, func(t *testing.T) {
			e, other := ownerFixture(t, "")
			ctx, db := context.Background(), e.database()
			seedPasskey(t, e, "operator", "a-passkey")
			seedRecoveryKey(t, e, "operator", "the-key", map[string]any{"askedAt": storedTime(theMoment()), "opensAt": storedTime(theMoment().Add(24 * time.Hour))})
			replaced, done := make(chan error, 1), make(chan error, 1)
			release := holdsVersions(t, db, conceptIdentityIdentity, "the-key")
			go func() {
				_, err := e.Execute(systemKeyWriter(), `mutation deactivateRecoveryKey(identityId: "the-key")`)
				replaced <- err
			}()
			waitUntilQueued(t, db, 1, conceptIdentityIdentity+":the-key")
			go func() { done <- does.act(ctx, other) }()
			waitUntilQueued(t, db, 2, conceptIdentityIdentity+":the-key")
			release()
			require.NoError(t, <-replaced)
			require.ErrorIs(t, <-done, does.want)
			require.Equal(t, false, shownRow(t, e, conceptIdentityIdentity, "the-key")["active"])
		})
	}
}

// A node that knows nothing of the day writes on the passkey that it was used, and that calls
// the request off as well. One from before the request does not, whatever that node's clock says.
func TestATouchThatNobodyStoredWithTheKeyCallsItOff(t *testing.T) {
	e, _ := ownerFixture(t, "")
	ctx := context.Background()
	began := theMoment()
	touched := func(at time.Time) {
		seedAuthorityFixture(t, e, conceptIdentityIdentity, "lost", map[string]any{"active": true, "userId": "operator", "identityType": "passkey", "label": "A passkey",
			"credentials": map[string]any{"credentialId": "lost", "publicKey": "key", "registeredBy": "operator", "lastUsedAt": storedTime(at)}})
	}
	touched(began.Add(5 * time.Second)) // that clock is ahead
	seedRecoveryKey(t, e, "operator", "the-key", nil)
	asked, err := e.AskToUseRecoveryKey(ctx, recoveryAt(began))
	require.NoError(t, err)
	require.Equal(t, began.Add(24*time.Hour), asked.OpensAt)
	again, err := e.AskToUseRecoveryKey(ctx, recoveryAt(began.Add(time.Hour)))
	require.NoError(t, err)
	require.Equal(t, RecoveryKeyAsked{OpensAt: asked.OpensAt}, again, "the use was before it")

	touched(began.Add(2 * time.Hour))
	later := began.Add(25 * time.Hour)
	require.ErrorIs(t, e.UseRecoveryKey(ctx, recoveryAt(later), aNewPasskey("new")), ErrRecoveryCalledOff)
	require.True(t, passkeyWorks(t, e, "lost"))
	again, err = e.AskToUseRecoveryKey(ctx, recoveryAt(later))
	require.NoError(t, err)
	require.Equal(t, later.Add(24*time.Hour), again.OpensAt)
	require.Equal(t, began.Add(2*time.Hour), again.CalledOffAt)
	require.Len(t, entriesOf(t, e, "recovery_key_asked"), 2)
	entries := entriesOf(t, e, "recovery_key_called_off")
	require.Len(t, entries, 1)
	require.Equal(t, storedTime(began.Add(2*time.Hour)), entries[0]["occurredAt"])
	for _, field := range []string{"sourceIP", "userAgent"} {
		require.Empty(t, entries[0][field], "whoever brings the key is not who signed in")
	}
}

// A DAY ON WHICH THE PERSON WAS SUSPENDED DOES NOT COUNT: they could not sign in and call it off.
// It begins anew with whoever comes with the key once they are back, and is told anew.
func TestADayOfASuspensionDoesNotCount(t *testing.T) {
	e, other := ownerFixture(t, "")
	ctx := context.Background()
	seedPasskey(t, e, "staff", "theirs")
	seedRecoveryKey(t, e, "staff", "the-key", nil)
	staff := storedVersionOf(t, e, conceptIdentityUser, "staff")
	isActive := func(active bool) {
		row := maps.Clone(staff)
		row["active"] = active
		seedAuthorityFixture(t, e, conceptIdentityUser, "staff", row)
	}
	isActive(false)
	isActive(true) // a suspension from before is none of it
	began := time.Now().UTC().Truncate(time.Microsecond)
	asked, err := e.AskToUseRecoveryKey(ctx, recoveryAt(began))
	require.NoError(t, err)
	again, err := other.AskToUseRecoveryKey(ctx, recoveryAt(began.Add(time.Hour)))
	require.NoError(t, err)
	require.Equal(t, RecoveryKeyAsked{OpensAt: asked.OpensAt}, again)

	isActive(false)
	later := began.Add(48 * time.Hour)
	_, err = other.AskToUseRecoveryKey(ctx, recoveryAt(later))
	require.ErrorIs(t, err, ErrRecoveryPersonNotActive)
	isActive(true)
	require.ErrorIs(t, other.UseRecoveryKey(ctx, recoveryAt(later), aNewPasskey("new")), ErrRecoveryWaits)
	anew, err := other.AskToUseRecoveryKey(ctx, recoveryAt(later))
	require.NoError(t, err)
	require.False(t, anew.Opens)
	require.Equal(t, later.Add(24*time.Hour), anew.OpensAt)
	require.Equal(t, asked.Tell, anew.Tell)
	require.NotEmpty(t, anew.Tell)
	require.True(t, passkeyWorks(t, e, "theirs"))
}

// A key that is over opens nothing and waits for nothing, and neither does a row that is none.
func TestAnEndedRecoveryKeyIsRefused(t *testing.T) {
	e := boundaryCast(t)
	ctx := context.Background()
	now := theMoment()
	seedAuthorityFixture(t, e, conceptIdentityUser, "suspended", map[string]any{"displayName": "S", "primaryEmail": "suspended@example.test", "role": "owner", "active": false})
	seedRecoveryKey(t, e, "own2", "used", map[string]any{"redeemedAt": "2026-01-02T03:04:05Z"})
	seedRecoveryKey(t, e, "suspended", "of-somebody-suspended", nil)
	seedPasskey(t, e, "own2", "a-passkey")
	seedAuthorityFixture(t, e, conceptIdentityIdentity, "ended", map[string]any{"active": false, "userId": "own2", "identityType": "recovery_key", "label": "A key", "credentials": map[string]any{"keyHash": "h", "boundOwnerUserId": "own2", "mintedBy": "own2"}})
	for id, want := range map[string]error{"used": ErrRecoveryKeySpent, "ended": ErrRecoveryKeyEnded, "of-somebody-suspended": ErrRecoveryPersonNotActive, "a-passkey": ErrRecoveryKeyEnded, "no-such-row": ErrRecoveryKeyEnded} {
		use := RecoveryKeyUse{KeyID: id, Now: now}
		_, err := e.AskToUseRecoveryKey(ctx, use)
		require.ErrorIs(t, err, want, id)
		require.ErrorIs(t, e.UseRecoveryKey(ctx, use, aNewPasskey("new")), want, id)
	}
	require.True(t, passkeyWorks(t, e, "a-passkey"))
}

// A day that cannot be read is not over: whoever asks tries again.
func TestARecoveryKeyWhoseDayCannotBeReadDoesNotOpen(t *testing.T) {
	for _, field := range []string{"opensAt", "askedAt"} {
		t.Run(field, func(t *testing.T) {
			e, _ := ownerFixture(t, "")
			seedPasskey(t, e, "operator", "lost")
			day := map[string]any{"askedAt": "2026-01-02T03:04:05Z", "opensAt": "2026-01-03T03:04:05Z"}
			day[field] = "the day after"
			seedRecoveryKey(t, e, "operator", "the-key", day)
			_, asked := e.AskToUseRecoveryKey(context.Background(), recoveryAt(theMoment()))
			for _, err := range []error{asked, e.UseRecoveryKey(context.Background(), recoveryAt(theMoment()), aNewPasskey("new"))} {
				require.Error(t, err)
				var refused *BuiltinRefusal
				require.False(t, errors.As(err, &refused), "%v", err)
			}
			require.True(t, passkeyWorks(t, e, "lost"))
		})
	}
}

// All of it or nothing: while something of before cannot be ended, the key is not spent and
// registers nothing.
func TestARecoveryKeyIsNotUsedByHalf(t *testing.T) {
	e, _ := ownerFixture(t, "")
	seedPasskey(t, e, "operator", "lost")
	seedRecoveryKey(t, e, "operator", "the-key", map[string]any{"askedAt": "2026-01-02T03:04:05Z", "opensAt": "2026-01-03T03:04:05Z"})
	seedAuthorityFixture(t, e, conceptIdentityAuthSession, "cannot-end", map[string]any{"userId": userRef("operator"), "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	err := e.UseRecoveryKey(context.Background(), recoveryAt(theMoment()), aNewPasskey("new"))
	require.Error(t, err)
	var refused *BuiltinRefusal
	require.False(t, errors.As(err, &refused), "%v", err)
	require.True(t, passkeyWorks(t, e, "lost"))
	require.Equal(t, true, shownRow(t, e, conceptIdentityIdentity, "the-key")["active"])
	_, found, err := authorityRow(context.Background(), e.database(), conceptIdentityIdentity, "new")
	require.NoError(t, err)
	require.False(t, found)
	require.Empty(t, entriesOf(t, e, "recovery_key_used"))
}

// AN INVITATION TO AN OWNER ROLE THAT WAS SENT BEFORE THE USE HANDS NOTHING ON. It was sent in
// the name of the person, and may be of whoever had their passkey. One that the other owner
// sent stays good.
func TestAnInvitationFromBeforeARecoveryHandsNothingOn(t *testing.T) {
	for _, sent := range []struct{ by, scope string }{{"operator", "instance"}, {"recipient", "organization"}} {
		t.Run(sent.scope, func(t *testing.T) {
			e, _ := ownerFixture(t, "")
			ctx := context.Background()
			handOn(t, e, "organization", "operator", "recipient")
			seedPasskey(t, e, "operator", "lost")
			seedRecoveryKey(t, e, "operator", "the-key", nil)
			began := theMoment()
			_, err := e.AskToUseRecoveryKey(ctx, recoveryAt(began))
			require.NoError(t, err)
			_, err = e.Ownership(ctx, OwnershipRequest{Actor: sent.by, Action: "invite", Scope: sent.scope, Subject: "staff", Digest: "of-before",
				Email: stringFromAny(storedVersionOf(t, e, conceptIdentityUser, "staff")["primaryEmail"])})
			require.NoError(t, err)
			before, err := e.Ownership(ctx, OwnershipRequest{Actor: sent.by, Action: "settings"})
			require.NoError(t, err)
			require.Equal(t, sent.scope, before.Pending)

			require.NoError(t, e.UseRecoveryKey(ctx, recoveryAt(began.Add(25*time.Hour)), aNewPasskey("new")))
			after, err := e.Ownership(ctx, OwnershipRequest{Actor: sent.by, Action: "settings"})
			require.NoError(t, err)
			_, accepted := e.Ownership(ctx, OwnershipRequest{Actor: "staff", Action: "accept", Digest: "of-before"})
			used := entriesOf(t, e, "recovery_key_used")
			require.Len(t, used, 1)
			canceled := used[0]["detail"].(map[string]any)["ownerInvitation"]
			if sent.by != "operator" {
				require.NoError(t, accepted)
				require.Nil(t, canceled)
				return
			}
			require.ErrorIs(t, accepted, errOwnership)
			require.Equal(t, "owner", shownRow(t, e, conceptIdentityUser, "operator")["role"])
			require.Equal(t, "", after.Pending)
			require.NotEqual(t, before.Revision, after.Revision, "a screen from before chooses nothing any more")
			require.Equal(t, "instance", canceled)
		})
	}
}

// Whoever hands the instance on is its owner no more, and their recovery key is over with it,
// with what waits for it.
func TestAHandoverOfTheInstanceEndsTheRecoveryKey(t *testing.T) {
	e, _ := ownerFixture(t, "")
	ctx := context.Background()
	handOn(t, e, "organization", "operator", "recipient")
	seedPasskey(t, e, "operator", "lost")
	seedRecoveryKey(t, e, "operator", "the-key", nil)
	seedRecoveryKey(t, e, "operator", "nobody-came-with", nil)
	seedRecoveryKey(t, e, "recipient", "of-another", map[string]any{"mintedBy": userRef("recipient")})
	began := theMoment()
	_, err := e.AskToUseRecoveryKey(ctx, recoveryAt(began))
	require.NoError(t, err)

	handOn(t, e, "instance", "operator", "staff")
	require.ErrorIs(t, e.UseRecoveryKey(ctx, recoveryAt(began.Add(25*time.Hour)), aNewPasskey("new")), ErrRecoveryKeyEnded)
	require.True(t, passkeyWorks(t, e, "lost"))
	require.Equal(t, true, shownRow(t, e, conceptIdentityIdentity, "of-another")["active"], "the organization has the same owner")
	require.Equal(t, false, shownRow(t, e, conceptIdentityIdentity, "nobody-came-with")["active"])
	entries := entriesOf(t, e, "recovery_key_revoked")
	require.Len(t, entries, 2)
	ended := []string{}
	for _, entry := range entries {
		require.Equal(t, userRef("staff"), entry["actorUserId"])
		require.Equal(t, "operator", entry["targetId"])
		detail, _ := entry["detail"].(map[string]any)
		ended = append(ended, stringFromAny(detail["recoveryKeyId"]))
		require.Equal(t, map[string]any{"recoveryKeyId": detail["recoveryKeyId"], "madeBy": "system:identity-svc", "reason": "ownership_accept"}, detail)
	}
	require.ElementsMatch(t, []string{conceptIdentityIdentity + ":the-key", conceptIdentityIdentity + ":nobody-came-with"}, ended)
}
