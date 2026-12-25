package memql

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// asTheServer is identity.ContextWithSystemCredentialActor.
func asTheServer(ctx context.Context) context.Context {
	claims := map[string]any{"sub": "system:identity-credential", "role": "system"}
	return auth.ContextWithInternalOrigin(auth.ContextWithToken(auth.ContextWithClaims(ctx, claims), auth.BuildTokenInfo(claims)))
}

// lastsWithoutASession is every way in which somebody makes what goes on without them, each as
// its own caller writes it: a client in its own words, and the server for whoever asked it to,
// in their name or in its own.
func lastsWithoutASession(uid string) map[string]func(context.Context, *MemQLEngine, string) error {
	run := func(ctx context.Context, e *MemQLEngine, statement string, args ...any) error {
		_, err := e.Execute(ctx, fmt.Sprintf(statement, args...))
		return err
	}
	return map[string]func(context.Context, *MemQLEngine, string) error{
		"a personal token": func(ctx context.Context, e *MemQLEngine, id string) error {
			return run(ctx, e, `mutation createPATIdentity(identityId: %q, userId: %q, label: "mine", keyHash: %q)`, id, uid, id)
		},
		"a badge": func(ctx context.Context, e *MemQLEngine, id string) error {
			return run(asTheServer(ctx), e, `mutation createBadgeIdentity(identityId: %q, userId: %q, label: "a card", keyHash: %q, registeredBy: %q)`, id, uid, id, uid)
		},
		"a badge for somebody else": func(ctx context.Context, e *MemQLEngine, id string) error {
			return run(asTheServer(ctx), e, `mutation createBadgeIdentity(identityId: %q, userId: "member", label: "a card", keyHash: %q, registeredBy: %q)`, id, id, uid)
		},
		"an account token": func(ctx context.Context, e *MemQLEngine, id string) error {
			return run(auth.ContextWithInternalOrigin(ctx), e, `mutation createAccountTokenIdentity(identityId: %q, accountId: "self", label: "a script", keyHash: %q)`, id, id)
		},
		"a recovery key": func(ctx context.Context, e *MemQLEngine, id string) error {
			return run(asTheServer(ctx), e, `mutation createRecoveryKeyIdentity(identityId: %q, userId: "primary-owner", label: "a key", keyHash: %q, boundOwnerUserId: "primary-owner", mintedBy: %q, rotatedFrom: "")`, id, id, uid)
		},
		"the deletion of their account": func(ctx context.Context, e *MemQLEngine, _ string) error {
			return run(ctx, e, `mutation scheduleMyAccountDeletion()`)
		},
	}
}

// madeNothing holds that neither a key with this id is there nor a request on the person's row.
func madeNothing(t *testing.T, e *MemQLEngine, uid, id string) {
	t.Helper()
	_, found, err := authorityRow(context.Background(), e.database(), conceptIdentityIdentity, id)
	require.NoError(t, err)
	require.False(t, found, "the key was stored")
	require.Empty(t, shownRow(t, e, conceptIdentityUser, uid)["deletionScheduledAt"], "the deletion was asked for")
}

func forgets(t *testing.T, e *MemQLEngine, id string) {
	t.Cleanup(func() {
		_, err := e.database().NewRaw(`DELETE FROM "MemoryNodes" WHERE id = ?`, conceptIdentityIdentity+":"+id).Exec(context.Background())
		require.NoError(t, err)
	})
}

// WHO ONLY HAS THE LINK MAKES NOTHING THAT OUTLASTS THEIR SESSION.
func TestNothingLastingIsMadeBeforeAnAddressIsShown(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", map[string]any{"role": "admin"})
	for what, makes := range lastsWithoutASession("invited") {
		t.Run(what, func(t *testing.T) {
			id := uniqueSuffix("lasting")
			forgets(t, e, id)
			err := makes(ownSession(t, e, "invited", auth.RoleAdmin), e, id)
			var refusal *BuiltinRefusal
			require.True(t, errors.As(err, &refusal), "%v", err)
			require.Equal(t, "address_not_shown", refusal.Code)
			require.EqualValues(t, 9, refusal.Status)
			require.Contains(t, refusal.Sentence, "sign in once by email or through the directory")
			madeNothing(t, e, "invited", id)
		})
	}
}

// Whoever has shown their address makes them, and so does everybody who never came by a link:
// for whoever was there before the mark was, nothing changes.
func TestWhoeverHasNoMarkMakesWhatLasts(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "shown", map[string]any{"role": "admin", "addressShownAt": time.Now().UTC().Format(time.RFC3339Nano)})
	seedPrincipal(t, e, "before", auth.RoleAdmin)
	require.NotContains(t, shownRow(t, e, conceptIdentityUser, "before"), "letInBy", "a row from before the mark")
	for _, uid := range []string{"shown", "before"} {
		for what, makes := range lastsWithoutASession(uid) {
			t.Run(uid+" makes "+what, func(t *testing.T) {
				id, asked := uniqueSuffix("lasting"), 0
				forgets(t, e, id)
				ctx := auth.ContextWithCredentialStanding(ownSession(t, e, uid, auth.RoleAdmin), uid, func() error { asked++; return nil })
				require.NoError(t, makes(ctx, e, id))
				if uid == "before" {
					require.LessOrEqual(t, asked, 1, "nobody else is asked about more than before")
				}
			})
		}
	}
}

// What an administrator makes for somebody who came by a link is theirs to make, and so is the
// server's own. It ends when the address is shown.
func TestOthersMakeALastingKeyForWhoeverCameByALink(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", nil)
	badge, key := uniqueSuffix("badge"), uniqueSuffix("key")
	forgets(t, e, badge)
	forgets(t, e, key)
	_, err := e.Execute(asTheServer(ownSession(t, e, "adm", auth.RoleAdmin)), fmt.Sprintf(`mutation createBadgeIdentity(identityId: %q, userId: "invited", label: "a card", keyHash: %q, registeredBy: "adm")`, badge, badge))
	require.NoError(t, err)
	_, err = e.Execute(asTheServer(ownSession(t, e, "invited", auth.RoleReader)), fmt.Sprintf(`mutation touchBadgeLastUsed(identityId: %q, credentials: {keyHash: %q, registeredBy: "adm", lastUsedAt: %q})`, badge, badge, time.Now().UTC().Format(time.RFC3339Nano)))
	require.NoError(t, err, "they use what is theirs")
	_, err = e.Execute(asTheServer(context.Background()), fmt.Sprintf(`mutation createRecoveryKeyIdentity(identityId: %q, userId: "invited", label: "a key", keyHash: %q, boundOwnerUserId: "invited", mintedBy: "system:identity-svc", rotatedFrom: "")`, key, key))
	require.NoError(t, err)

	_, err = e.AddressShown(context.Background(), "invited", fromLetter)
	require.NoError(t, err)
	for _, id := range []string{badge, key} {
		require.Equal(t, false, shownRow(t, e, conceptIdentityIdentity, id)["active"])
	}
}

// THE ADDRESS IS SHOWN WHILE THE KEY IS BEING MADE. The caller's credential is asked about, the
// person follows their first letter, and then the key would be stored: whoever asked for it is
// that person no longer.
func TestNothingLastingIsMadeWhileAnAddressIsBeingShown(t *testing.T) {
	e := boundaryCast(t)
	for what, makes := range lastsWithoutASession("invited") {
		t.Run(what, func(t *testing.T) {
			letInByLink(t, e, "invited", map[string]any{"role": "admin"})
			id, ended, shown := uniqueSuffix("lasting"), errors.New("this session has ended"), false
			forgets(t, e, id)
			ctx := auth.ContextWithCredentialStanding(ownSession(t, e, "invited", auth.RoleAdmin), "invited", func() error {
				if shown {
					return ended
				}
				shown = true
				_, err := e.AddressShown(context.Background(), "invited", fromLetter)
				require.NoError(t, err)
				return nil // as it was asked a moment before
			})
			if what != "a personal token" && what != "the deletion of their account" {
				// The server writes these for a message, which its stream has asked about.
				require.NoError(t, auth.CredentialStands(ctx))
			}
			require.ErrorIs(t, makes(ctx, e, id), ended)
			madeNothing(t, e, "invited", id)
		})
	}
}

// WHAT THE SERVER MAKES IN ITS OWN NAME names whom it is made for, and goes by them.
func TestNothingLastingIsMadeInTheServersNameForWhoeverCameByALink(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", map[string]any{"role": "admin"})
	for _, what := range []string{"a badge", "a recovery key"} {
		id := uniqueSuffix("lasting")
		forgets(t, e, id)
		require.ErrorIs(t, lastsWithoutASession("invited")[what](context.Background(), e, id), ErrOwnAddressNotShown, what)
		madeNothing(t, e, "invited", id)
	}
}

// Nobody's key is made while it cannot be read whether they have shown their address.
func TestNothingLastingIsMadeForAMakerWhoCannotBeRead(t *testing.T) {
	e := boundaryCast(t)
	ctx, cancel := context.WithCancel(ownSession(t, e, "adm", auth.RoleAdmin))
	cancel()
	require.Error(t, e.refuseUntilAddressIsShown(ctx, conceptIdentityIdentity, "a-key", nil,
		map[string]any{"identityType": "api_key", "active": true, "userId": "adm"}, writeMeta{}))
}

// waysIn is every way in which somebody is let in as a person or is about to be, each as the
// server writes it.
func waysIn(t *testing.T, e *MemQLEngine, uid string) map[string]func(id string) error {
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	run := func(ctx context.Context, statement string, args ...any) error {
		_, err := e.Execute(ctx, fmt.Sprintf(statement, args...))
		return err
	}
	server := asTheServer(context.Background())
	return map[string]func(id string) error{
		"a session": func(id string) error {
			return run(server, `mutation createAuthSession(sessionId: %q, subject: %q, userId: %q, tokenHash: "h", refreshTokenHash: "r", source: "oidc_cookie", identityId: "", clientLabel: "", expiresAt: %q, clientId: "")`, id, uid, uid, soon)
		},
		"an assistant's connection": func(id string) error {
			return run(server, `mutation createAssistantAuthSession(sessionId: %q, subject: %q, userId: %q, tokenHash: "h", refreshTokenHash: "r", identityId: "", clientLabel: "", expiresAt: %q, clientId: "c", assistant: "Helper", account: "self", resource: "https://door.example.test/")`, id, uid, uid, soon)
		},
		"a code": func(id string) error {
			return run(server, `mutation createAuthCode(codeId: %q, codeHash: "h", clientId: "c", redirectURI: "https://app.example.test/", userId: %q, identityId: "i", magicLinkRequestId: "none", expiresAt: %q)`, id, uid, soon)
		},
		"a ticket": func(id string) error {
			return run(server, `mutation createConnectTicket(ticketId: %q, ticketHash: "h", purpose: "connect", userId: %q, identityId: "i", expiresAt: %q)`, id, uid, soon)
		},
		"a link for a passkey": func(id string) error {
			return run(server, `mutation createEnrolmentToken(enrolmentId: %q, userId: %q, tokenHash: "h", issuedBy: "adm", expiresAt: %q)`, id, uid, soon)
		},
		"a passkey": func(id string) error {
			return run(server, `mutation createPasskeyIdentity(identityId: %q, userId: %q, label: "mine", credentialId: %q, publicKey: "k", signCount: 0, aaguid: "", transports: [], backupEligible: false, backupState: false, registeredBy: %q)`, id, uid, id, uid)
		},
		"a device": func(id string) error {
			seedAuthorityFixture(t, e, conceptIdentityDeviceCode, id, map[string]any{"clientId": "c", "deviceCodeHash": "d-" + id, "userCodeHash": "u-" + id, "status": "pending", "intervalSeconds": 5, "expiresAt": soon})
			return run(auth.ContextWithInternalOrigin(ownSession(t, e, uid, auth.RoleReader)), `mutation approveDeviceCode(deviceCodeId: %q)`, id)
		},
		"an approval": func(id string) error {
			seedAuthorityFixture(t, e, conceptIdentityApproval, id, map[string]any{"requestHash": "r-" + id, "says": "Something", "digest": "d", "subject": "a.task", "userId": uid, "sessionId": "s", "state": "waiting", "expiresAt": soon})
			return run(server, `mutation approveApprovalRequest(requestId: %q, userId: %q, identityId: "i")`, id, uid)
		},
	}
}

// WHOEVER CAME BY A LINK IS SIGNED IN ONLY SO MANY TIMES, so that what the first letter has to
// end stays small. What is over does not count, a session that they have goes on, and nobody
// else is counted at all.
func TestWhoeverCameByALinkHasOnlySoManyWaysInAtATime(t *testing.T) {
	e := boundaryCast(t)
	letInByLink(t, e, "invited", nil)
	letInByLink(t, e, "shown", map[string]any{"addressShownAt": time.Now().UTC().Format(time.RFC3339Nano)})
	overAlready(t, e, "invited", 1000)
	made := 0
	another := func() string { made++; return fmt.Sprintf("way-%d", made) }
	clears := func(id string) {
		t.Cleanup(func() {
			_, err := e.database().NewRaw(`DELETE FROM "MemoryNodes" WHERE id LIKE ?`, "%:"+id).Exec(context.Background())
			require.NoError(t, err)
		})
	}
	sessions := func(uid string, many int) {
		_, err := e.database().ExecContext(context.Background(), `INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, concept)
			SELECT ? || n, now(), 'test-fixture', '{}', ?::jsonb, ? FROM generate_series(1, ?) n`, conceptIdentityAuthSession+":many-"+uid+"-",
			`{"userId": "`+uid+`", "subject": "`+uid+`", "tokenHash": "many", "refreshTokenHash": "r", "source": "oidc_cookie", "expiresAt": "2999-01-01T00:00:00Z"}`, conceptIdentityAuthSession, many)
		require.NoError(t, err)
		clears("many-" + uid + "-%")
	}
	sessions("invited", mostWaysIn-len(waysIn(t, e, "invited")))
	sessions("shown", mostWaysIn)
	seedPrincipal(t, e, "before", auth.RoleReader)
	sessions("before", mostWaysIn)

	for _, uid := range []string{"invited", "shown", "before"} {
		for what, makes := range waysIn(t, e, uid) {
			id := another()
			clears(id)
			require.NoError(t, makes(id), "%s for %s", what, uid)
		}
	}
	for what, makes := range waysIn(t, e, "invited") {
		id := another()
		clears(id)
		err := makes(id)
		var refusal *BuiltinRefusal
		require.True(t, errors.As(err, &refusal), "%s: %v", what, err)
		require.Equal(t, "address_not_shown", refusal.Code)
		require.Contains(t, refusal.Sentence, "sign in once by email or through the directory")
	}

	server := asTheServer(context.Background())
	letter := another()
	clears(letter)
	_, err := e.Execute(server, fmt.Sprintf(`mutation createIdentity(identityId: %q, userId: "invited", identityType: "magic_link", credentials: {verifiedAt: "2026-12-24T10:00:00Z"})`, letter))
	require.NoError(t, err, "whoever follows a letter to the address is kept out by none of it")
	_, err = e.Execute(server, `mutation rotateAuthSession(sessionId: "many-invited-1", newRefreshTokenHash: "r2", previousRefreshTokenHash: "r", newExpiresAt: "2999-01-01T00:00:00Z")`)
	require.NoError(t, err, "a session that they have goes on")
	_, err = e.Execute(server, `mutation revokeAuthSession(sessionId: "many-invited-1", revokedReason: "user_action")`)
	require.NoError(t, err)
	id := another()
	clears(id)
	require.NoError(t, waysIn(t, e, "invited")["a session"](id), "one ended, so there is room for another")
}
