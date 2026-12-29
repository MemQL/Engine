package http

// recovery_key_db_test.go -- somebody comes back in with their recovery key, and whoever still
// signs in calls that off: driven as the page at /recover drives it, on two sign-in nodes over
// one database and on the test's clock. component/memql, recovery_key_use_db_test.go, tries
// what the engine writes.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/oidc"
	"github.com/MemQL/Engine/component/identity/recoverykey"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// fetchesAKey gives somebody a recovery key as whoever runs the instance does, with a new one
// ending those from before it. It returns the text of the key.
func fetchesAKey(t *testing.T, s *Server, person string) string {
	t.Helper()
	ctx := identity.ContextWithSystemCredentialActor(context.Background())
	keys := &recoverykey.Store{Engine: s.Store.Engine}
	before, err := keys.ActiveForUser(ctx, person)
	require.NoError(t, err)
	plain, hash, err := recoverykey.Mint()
	require.NoError(t, err)
	keyId, err := recoverykey.NewId()
	require.NoError(t, err)
	require.NoError(t, keys.Create(ctx, keyId, person, hash, "system:identity-svc", "", recoverykey.DefaultLabel))
	require.NoError(t, keys.Claim(ctx, keyId, "", time.Now()))
	for _, key := range before {
		require.NoError(t, keys.Deactivate(ctx, key.ID))
	}
	return plain
}

// brings has somebody come to a node with a key, to add a passkey.
func brings(t *testing.T, s *Server, key string) *httptest.ResponseRecorder {
	t.Helper()
	return asksForAPasskey(t, s, "Recovery "+key, "begin", map[string]any{})
}

// waits requires that a good key opens nothing yet, and returns what whoever has it is told.
func waits(t *testing.T, rec *httptest.ResponseRecorder) (answer recoveryWaitsResponse) {
	t.Helper()
	answered(t, rec, http.StatusForbidden, shape{"a key that waits", "errorCode", "error", "errorId", []string{"success", "opensAt", "letterOwed", "calledOffAt"}}, "recovery_waits", "")
	setsNoCookie(t, "a key that waits", rec)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
	return answer
}

// atRecovery is somebody with a passkey on record and a recovery key that they fetched. A letter
// reached their address once, and the instance sends none now.
type atRecovery struct {
	*atConnections
	key string
}

// newAtRecovery returns nil when there is no database to run on.
func newAtRecovery(t *testing.T) *atRecovery {
	t.Helper()
	c := newAtConnections(t)
	if c == nil {
		return nil
	}
	c.clock = c.clock.Truncate(time.Second)
	require.NoError(t, c.nodes[0].Store.CreateIdentityMagicLink(identity.ContextWithSystemCredentialActor(context.Background()), id.NewShortId(), c.person, "Magic-link sign-in"))
	return &atRecovery{atConnections: c, key: fetchesAKey(t, c.nodes[0], c.person)}
}

// begins brings the key to a node where it opens, and returns the last step: the new passkey
// is stored there.
func (c *atRecovery) begins(at *Server) (device *httpSoftwareAuthenticator, finish func() *httptest.ResponseRecorder) {
	c.t.Helper()
	rec := brings(c.t, at, c.key)
	require.Equal(c.t, http.StatusOK, rec.Code, rec.Body.String())
	begun := decodeBegin(c.t, rec)
	device = newHTTPSoftwareAuthenticator(c.t)
	device.origin, device.rpID = c.passkey.origin, c.passkey.rpID
	made := WebAuthnRegisterFinishRequest{ChallengeId: begun.ChallengeId, Credential: device.create(begun.CreationOptions.Response.Challenge.String())}
	return device, func() *httptest.ResponseRecorder { return asksForAPasskey(c.t, at, "Recovery "+c.key, "finish", made) }
}

// asOf is a time as the page is told it.
func asOf(at time.Time) string { return at.UTC().Format(time.RFC3339) }

// board is a sign-in in the browser for a client of the instance.
func board() WebAuthnLoginBeginRequest {
	return WebAuthnLoginBeginRequest{ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0], State: "s1",
		CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256"}
}

// recoveries is what the audit log has of one step of the person's recovery.
func recoveries(t *testing.T, db *bun.DB, action, person string) (entries []map[string]any) {
	t.Helper()
	var rows []string
	require.NoError(t, db.NewRaw(`SELECT payload::text FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' = ? AND payload->>'actorUserId' = ? ORDER BY "createdAt"`, action, person).
		Scan(context.Background(), &rows))
	for _, row := range rows {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(row), &entry))
		entries = append(entries, entry)
	}
	return entries
}

// THE PROOF: the only passkey is still on record, a letter reached the address once, and none
// goes out. Nothing opens before the day is over, wherever the key is brought and however often.
// Then the person is in, and neither the old passkey nor an older sign-in opens anything.
func TestARecoveryKeyLetsItsPersonInAfterADay(t *testing.T) {
	c := newAtRecovery(t)
	if c == nil {
		return
	}
	session, connection := c.signedIn(c.person), c.connection(c.person, nil)
	asked := c.clock
	first := waits(t, brings(t, c.nodes[0], c.key))
	require.Equal(t, asOf(asked.Add(24*time.Hour)), first.OpensAt)
	require.Empty(t, first.CalledOffAt)

	for _, later := range []time.Duration{5 * time.Hour, 24*time.Hour - time.Second} {
		c.clock = asked.Add(later)
		for _, node := range c.nodes {
			require.Equal(t, first.OpensAt, waits(t, brings(t, node, c.key)).OpensAt, "asking again begins no other day, and makes this one no shorter")
		}
	}
	c.stands(session)
	c.stands(connection)
	require.Len(t, recoveries(t, c.db, "recovery_key_asked", c.person), 1)

	c.clock = asked.Add(24 * time.Hour)
	lost := passkeysOf(t, c.db, c.person)
	device, finish := c.begins(c.nodes[1])
	rec := finish()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	now := passkeysOf(t, c.db, c.person)
	require.Len(t, now, 1)
	require.NotEqual(t, lost, now)
	require.Equal(t, now[0], decodeFinish(t, rec).IdentityId)
	require.False(t, c.row(session).RevokedAt.IsZero(), "an older sign-in goes on")
	require.False(t, c.row(connection).RevokedAt.IsZero(), "an older connection goes on")
	require.Len(t, recoveries(t, c.db, "recovery_key_used", c.person), 1)

	old := c.passkey
	for _, node := range c.nodes {
		c.node, c.ask = node, board()
		c.passkey = old
		answered(t, c.connect(), http.StatusUnauthorized, codedShape, "assertion_rejected", "")
		c.passkey = device
		rec := c.connect()
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		answered(t, brings(t, node, c.key), http.StatusConflict, codedShape, "recovery_already_redeemed", "")
	}

	next, err := (&recoverykey.Store{Engine: c.nodes[0].Store.Engine}).ActiveForUser(identity.ContextWithSystemCredentialActor(context.Background()), c.person)
	require.NoError(t, err)
	require.Len(t, next, 1, "another key takes the place of the one that was used")
	require.False(t, next[0].IsClaimed(), "and nobody was shown it")

	// The key itself is nowhere but in the hands of whoever has it.
	var kept int
	require.NoError(t, c.db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE payload::text LIKE ?`, "%"+c.key+"%").Scan(context.Background(), &kept))
	require.Zero(t, kept)
	require.NotContains(t, c.log.buf.String(), c.key)
	require.NotContains(t, toJSON(t, c.audit.snapshot()), c.key)
}

// Whoever asked may close the page. The day has begun all the same.
func TestADayBeginsThoughThePageIsClosed(t *testing.T) {
	c := newAtRecovery(t)
	if c == nil {
		return
	}
	key, _, err := (&recoverykey.Store{Engine: c.nodes[0].Store.Engine}).Resolve(identity.ContextWithSystemCredentialActor(context.Background()), c.key)
	require.NoError(t, err)
	closed, closes := context.WithCancel(context.Background())
	closes()
	rec, r := httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, instancePage+"/auth/webauthn/register/begin", nil)
	require.False(t, c.nodes[0].requireRecoveryOpen(rec, r.WithContext(closed), passkeyEnroller{UserId: c.person, Recovery: key}))
	begun := waits(t, rec)
	c.clock = c.clock.Add(time.Hour)
	require.Equal(t, begun.OpensAt, waits(t, brings(t, c.nodes[1], c.key)).OpensAt)
}

// EVERY SIGN-IN CALLS IT OFF, on whichever node and with whatever the person comes in, also when
// the day is over and the new passkey is being made. Whoever comes with the key again is told,
// and waits another day.
func TestEverySignInCallsTheRecoveryOff(t *testing.T) {
	touch := func(ask WebAuthnLoginBeginRequest) func(*atRecovery) {
		return func(c *atRecovery) {
			c.ask = ask
			rec := c.connect()
			require.Equal(c.t, http.StatusOK, rec.Code, rec.Body.String())
		}
	}
	for name, signIn := range map[string]func(*atRecovery){
		"a sign-in":               touch(board()),
		"a browser's own":         touch(WebAuthnLoginBeginRequest{FirstParty: true}),
		"their connections":       touch(WebAuthnLoginBeginRequest{Purpose: "connections"}),
		"their passkeys":          touch(WebAuthnLoginBeginRequest{Purpose: "passkeys"}),
		"connecting an assistant": touch(WebAuthnLoginBeginRequest{ClientId: helperClient.ClientId, RedirectURI: helperClient.RedirectURIs[0], State: "s1", CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256", Resource: instanceDoor}),
		"approving what is asked": func(c *atRecovery) {
			at := &atApprovals{c.atConnections}
			plain, _ := at.asked(ofADevice)
			at.approved(at.approves(plain))
		},
		"a sign-in with the directory": func(c *atRecovery) {
			r := httptest.NewRequest(http.MethodGet, instancePage+"/auth/oidc/callback", nil)
			require.NoError(c.t, c.node.DefaultOIDCSignIn(httptest.NewRecorder(), r.WithContext(identity.ContextWithSystemActor(r.Context())),
				oidc.Claims{Issuer: "https://directory.example.test", Subject: "s-1", Email: "elsewhere@example.test"}, oidc.LinkDecision{Action: oidc.LinkExisting, UserId: c.person}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newAtRecovery(t)
			if c == nil {
				return
			}
			c.t = t
			asked := c.clock
			waits(t, brings(t, c.nodes[0], c.key))
			c.clock = asked.Add(24 * time.Hour)
			_, finish := c.begins(c.nodes[0])
			passkeys := passkeysOf(t, c.db, c.person)

			c.clock = asked.Add(24*time.Hour + time.Minute)
			c.node = c.nodes[1]
			signIn(c)

			answered(t, finish(), http.StatusForbidden, codedShape, "recovery_called_off", "")
			require.Equal(t, passkeys, passkeysOf(t, c.db, c.person))
			require.Len(t, recoveries(t, c.db, "recovery_key_called_off", c.person), 1)
			again := waits(t, brings(t, c.nodes[0], c.key))
			require.Equal(t, asOf(c.clock), again.CalledOffAt)
			require.Equal(t, asOf(c.clock.Add(24*time.Hour)), again.OpensAt)
			require.Len(t, recoveries(t, c.db, "recovery_key_asked", c.person), 2)
		})
	}
}

// A SIGN-IN LETTER CALLS IT OFF TOO, where the instance sends them. There the address is a way
// in, and with no passkey on record the key waits for it as well.
func TestASignInLetterCallsTheRecoveryOff(t *testing.T) {
	for _, way := range []string{"complete", "redeem"} {
		t.Run(way, func(t *testing.T) {
			f, signIn := byLetter(t)
			key := fetchesAKey(t, f.servers[0], f.person)
			_, err := f.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:identity' AND payload->>'identityType'='passkey' AND payload->>'userId'=?`, f.person)
			require.NoError(t, err)

			waits(t, brings(t, f.servers[0], key))
			signIn(way)
			require.NotEmpty(t, waits(t, brings(t, f.servers[1], key)).CalledOffAt)
			require.Len(t, recoveries(t, f.db, "recovery_key_called_off", f.person), 1)

			// Without letters the same address is no way in, and the key opens at once.
			for _, s := range f.servers {
				s.BrowserIssuer, s.MLVerifier = nil, nil
				require.Equal(t, http.StatusOK, brings(t, s, key).Code)
			}
		})
	}
}

// A NEW KEY ENDS WHAT WAITED FOR THE ONE BEFORE, and waits a day of its own.
func TestANewKeyEndsTheRecoveryWithTheOneBefore(t *testing.T) {
	c := newAtRecovery(t)
	if c == nil {
		return
	}
	asked := c.clock
	waits(t, brings(t, c.nodes[0], c.key))
	next := fetchesAKey(t, c.nodes[1], c.person)
	c.clock = asked.Add(24 * time.Hour)
	for _, node := range c.nodes {
		answered(t, brings(t, node, c.key), http.StatusForbidden, codedShape, "recovery_deactivated", "")
		require.Equal(t, asOf(asked.Add(48*time.Hour)), waits(t, brings(t, node, next)).OpensAt)
	}
}

// A SIGN-IN THAT COULD NOT CALL IT OFF IS NONE: the person would be in, and take the recovery
// for stopped. They are told to try again, and it still waits.
func TestASignInThatCannotCallTheRecoveryOffIsRefused(t *testing.T) {
	for _, word := range []string{"query activeRecoveryKeys", "nothing"} { // the last one has no CallOffRecovery
		t.Run(word, func(t *testing.T) {
			c := newAtRecovery(t)
			if c == nil {
				return
			}
			first := waits(t, brings(t, c.nodes[0], c.key))
			c.node, c.ask = c.nodes[1], board()
			engine := c.node.Store.Engine
			c.node.Store.Engine = failsAt{engine, word}
			rec := c.connect()
			answered(t, rec, http.StatusServiceUnavailable, codedShape, "lookup_failed", "")
			setsNoCookie(t, "a failure", rec)
			require.Zero(t, codesOf(t, c.db, c.person))
			r := httptest.NewRequest(http.MethodGet, instancePage+"/auth/oidc/callback", nil)
			require.Error(t, c.node.DefaultOIDCSignIn(httptest.NewRecorder(), r.WithContext(identity.ContextWithSystemActor(r.Context())),
				oidc.Claims{Issuer: "https://directory.example.test", Subject: "s-1"}, oidc.LinkDecision{Action: oidc.LinkExisting, UserId: c.person}))
			require.Zero(t, liveSessions(t, c.db, c.person))

			c.node.Store.Engine = engine
			require.Equal(t, first.OpensAt, waits(t, brings(t, c.node, c.key)).OpensAt)
			require.Equal(t, http.StatusOK, c.connect().Code)
			require.NotEmpty(t, waits(t, brings(t, c.node, c.key)).CalledOffAt)
		})
	}
}

// Whether a key opens is not known when that cannot be read. So it opens nothing, whoever has
// it tries again, and the key is not spent.
func TestARecoveryThatCannotBeReadOpensNothing(t *testing.T) {
	c := newAtRecovery(t)
	if c == nil {
		return
	}
	asked := c.clock
	waits(t, brings(t, c.nodes[0], c.key))
	c.clock = asked.Add(24 * time.Hour)
	_, finish := c.begins(c.nodes[0])
	engine, passkeys := c.nodes[0].Store.Engine, passkeysOf(t, c.db, c.person)

	c.nodes[0].Store.Engine = failsAt{engine, "nothing"} // which knows nothing of recovery keys
	rec := brings(t, c.nodes[0], c.key)
	answered(t, rec, http.StatusServiceUnavailable, codedShape, "lookup_failed", "")
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	answered(t, finish(), http.StatusServiceUnavailable, codedShape, "persist_failed", "")
	require.Equal(t, passkeys, passkeysOf(t, c.db, c.person))

	c.nodes[0].Store.Engine = engine
	_, finish = c.begins(c.nodes[0])
	require.Equal(t, http.StatusOK, finish().Code)
}

// using has the key be used on the other node when a node comes to a word. The person asked for
// it a day ago.
func using(t *testing.T, node, other *Server, person, word string) *showsMeanwhile {
	t.Helper()
	key := fetchesAKey(t, other, person)
	authority := other.Store.Engine.(*memqlengine.MemQLEngine)
	row, _, err := (&recoverykey.Store{Engine: authority}).Resolve(identity.ContextWithSystemCredentialActor(context.Background()), key)
	require.NoError(t, err)
	engine := &showsMeanwhile{EngineExecutor: node.Store.Engine, word: word, show: func() {
		use := memqlengine.RecoveryKeyUse{KeyID: row.ID, Now: time.Now()}
		asked := use
		asked.Now = use.Now.Add(-25 * time.Hour)
		_, err := authority.AskToUseRecoveryKey(context.Background(), asked)
		require.NoError(t, err)
		require.NoError(t, authority.UseRecoveryKey(context.Background(), use, memqlengine.NewPasskey{ID: id.NewShortId(), Label: "The new one", CredentialID: "new-" + id.NewShortId(), PublicKey: "key"}))
	}}
	node.Store.Engine = engine
	return engine
}

// removesFirst is an engine on which a passkey is removed right before a sign-in calls a recovery
// off.
type removesFirst struct {
	*memqlengine.MemQLEngine
	remove func()
}

func (e removesFirst) CallOffRecovery(ctx context.Context, by memqlengine.RecoverySignIn) error {
	e.remove()
	return e.MemQLEngine.CallOffRecovery(ctx, by)
}

// NOTHING THAT BEGAN BEFORE THE USE IS LEFT AFTER IT, wherever a node was at that moment: no
// session by a code that somebody already had, by a letter, through the directory, or by a touch
// of the lost passkey, and no other passkey by a session or a link of before.
func TestNothingThatBeganBeforeARecoveryOutlivesIt(t *testing.T) {
	t.Run("a touch", func(t *testing.T) {
		c := newAtRecovery(t)
		if c == nil {
			return
		}
		c.ask = board()
		begun := c.begin()
		engine := using(t, c.nodes[0], c.nodes[1], c.person, "query activeRecoveryKeys")
		rec := c.touch(begun)
		require.Nil(t, engine.show)
		answered(t, rec, http.StatusUnauthorized, codedShape, "assertion_rejected", "")
		require.Zero(t, codesOf(t, c.db, c.person))
		require.Len(t, passkeysOf(t, c.db, c.person), 1)
	})
	t.Run("a touch whose passkey is removed as it calls the recovery off", func(t *testing.T) {
		c := newAtRecovery(t)
		if c == nil {
			return
		}
		first := waits(t, brings(t, c.nodes[0], c.key))
		touched := passkeysOf(t, c.db, c.person)[0]
		anotherPasskey(t, c.nodes[1], c.person)
		engine := c.nodes[0].Store.Engine.(*memqlengine.MemQLEngine)
		c.nodes[0].Store.Engine = removesFirst{engine, func() {
			_, err := engine.RemovePasskey(context.Background(), memqlengine.PasskeyRemoval{PasskeyID: touched, Person: c.person, By: c.person})
			require.NoError(t, err)
		}}
		c.ask = board()
		answered(t, c.connect(), http.StatusUnauthorized, codedShape, "assertion_rejected", "")
		require.Zero(t, codesOf(t, c.db, c.person))
		c.nodes[0].Store.Engine = engine
		again := waits(t, brings(t, c.nodes[0], c.key))
		require.Equal(t, []string{first.OpensAt, ""}, []string{again.OpensAt, again.CalledOffAt}, "nobody signed in")
	})
	for _, word := range []string{"query activeRecoveryKeys", "mutation createAuthSession"} {
		t.Run("a letter, before "+word, func(t *testing.T) {
			f, email, box, post, cookie := browserMailFixture(t, 100)
			t.Cleanup(func() {
				_, _ = f.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:identity' AND payload->>'userId'=?`, f.person)
			})
			bound := cookie(post(0, "/auth/email/request", `{"email":"`+email+`"}`, nil, http.StatusNoContent), emailBinding)
			link := <-box
			engine := using(t, f.servers[1], f.servers[0], f.person, word)
			f.servers[1].MLVerifier = &magiclink.Verifier{Cfg: f.servers[1].Cfg, Store: f.servers[1].Store}
			rec := post(1, "/auth/email/complete", `{"token":"`+strings.Split(link, "#signin=")[1]+`"}`, bound, 0)
			require.Nil(t, engine.show)
			require.NotEqual(t, http.StatusNoContent, rec.Code)
			require.Empty(t, rec.Header().Values("Set-Cookie"))
			require.Zero(t, liveSessions(t, f.db, f.person))
		})
	}
	for _, word := range []string{"query activeRecoveryKeys", "mutation createAuthSession"} {
		t.Run("the directory, before "+word, func(t *testing.T) {
			c := newAtRecovery(t)
			if c == nil {
				return
			}
			engine := using(t, c.nodes[0], c.nodes[1], c.person, word)
			rec, r := httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, instancePage+"/auth/oidc/callback", nil)
			err := c.nodes[0].DefaultOIDCSignIn(rec, r.WithContext(identity.ContextWithSystemActor(r.Context())),
				oidc.Claims{Issuer: "https://directory.example.test", Subject: "s-1", Email: "elsewhere@example.test"}, oidc.LinkDecision{Action: oidc.LinkExisting, UserId: c.person})
			require.Nil(t, engine.show)
			require.ErrorIs(t, err, identity.ErrAccessEnded)
			require.Empty(t, rec.Header().Values("Set-Cookie"))
			require.Zero(t, liveSessions(t, c.db, c.person))
		})
	}
	system := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
	for name, begins := range map[string]func(t *testing.T, f *limitFixture) (goesOn func() *httptest.ResponseRecorder){
		"a code": func(t *testing.T, f *limitFixture) func() *httptest.ResponseRecorder {
			code, verifier := f.code(t)
			return func() *httptest.ResponseRecorder { return f.redeem(t, f.servers[0], code, verifier) }
		},
		"a device that the person approved": func(t *testing.T, f *limitFixture) func() *httptest.ResponseRecorder {
			return approvedDevice(t, f)
		},
		"another passkey by a session": func(t *testing.T, f *limitFixture) func() *httptest.ResponseRecorder {
			return beginsAPasskey(t, f.servers[0], "Bearer "+f.signIn(t, f.servers[0]).AccessToken)
		},
		"another passkey by a link": func(t *testing.T, f *limitFixture) func() *httptest.ResponseRecorder {
			plain, hash, err := enrolment.Mint()
			require.NoError(t, err)
			require.NoError(t, (&enrolment.Store{Engine: f.servers[1].Store.Engine}).Create(system, id.NewShortId(), f.person, hash, f.person, time.Now().Add(time.Minute), ""))
			return beginsAPasskey(t, f.servers[0], "Enrolment "+plain)
		},
	} {
		t.Run(name, func(t *testing.T) {
			// The key is used before the first statement of the node, then before its second one, and
			// so on until the node makes no more of them.
			for at := 0; ; at++ {
				f := newStandingFixture(t)
				if f == nil {
					return
				}
				goesOn := begins(t, f)
				engine := using(t, f.servers[0], f.servers[1], f.person, "")
				engine.skips = at
				f.servers[0].DeviceCodes = &devicecode.Store{Engine: engine}
				rec := goesOn()
				if engine.show != nil {
					require.Equal(t, http.StatusOK, rec.Code, "without a recovery: %s", rec.Body.String())
					require.Greater(t, at, 3, "the node asks who it is, and for how long")
					return
				}
				require.Zero(t, liveSessions(t, f.db, f.person), "sessions, with the use before statement %d", at+1)
				require.Len(t, passkeysOf(t, f.db, f.person), 1, "that of the recovery alone, with the use before statement %d", at+1)
			}
		})
	}
}
