package verifier_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/pat"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/metrics"
)

// assistant_test.go -- an assistant's token is refused by the verifier itself,
// so nothing that asks it who is calling can be handed one, and the one
// function that accepts it accepts nothing else.

// assistantToken mints the made-up assistant's token for the standing
// fixture's person, on their session.
func assistantToken(t *testing.T, iss *identity.JWTIssuer, at time.Time) string {
	t.Helper()
	tok, _, err := iss.IssueAssistantAccessToken(identity.AssistantIssueInput{
		UserId: standingUser, Name: "Example Person", Role: "admin", SessionId: standingSession,
		Door: "https://api.example.test/mcp", Assistant: "helper", Account: "a1", AccountName: "Example Organization",
	}, at)
	require.NoError(t, err)
	return tok
}

func TestVerifiedClaimsCarryTheConnection(t *testing.T) {
	f := newStandingFixture(t)

	vc, err := f.v.VerifyAssistant(context.Background(), assistantToken(t, f.iss, time.Now().UTC()))
	require.NoError(t, err)
	assert.Equal(t, verifier.ClassAssistant, vc.Class)
	assert.Equal(t, "https://api.example.test/mcp", vc.Door)
	assert.Equal(t, "helper", vc.Assistant)
	assert.Equal(t, "a1", vc.Account)
	assert.Equal(t, "Example Organization", vc.AccountName)
	assert.Equal(t, standingUser, vc.UserId)
	assert.Equal(t, standingSession, vc.SessionId)

	own, err := f.v.VerifyBearer(context.Background(), f.session(t, 0))
	require.NoError(t, err)
	assert.Empty(t, own.Door+own.Assistant+own.Account+own.AccountName, "a person's own token names no connection")
}

func TestVerifyBearerRefusesAnAssistant(t *testing.T) {
	f := newStandingFixture(t)

	vc, err := f.v.VerifyBearer(context.Background(), assistantToken(t, f.iss, time.Now().UTC()))
	require.ErrorIs(t, err, identity.ErrNotAPersonsSession)
	assert.Nil(t, vc, "a refusal handed out claims")
	assert.Equal(t, "caller_class_rejected", verifier.StandingCode(err))
	sessions, people := f.rows.reads()
	assert.Zero(t, sessions+people, "the class is refused before a row is read")
}

// THE CLASS IS NAMED ONLY TO WHOEVER HOLDS A GOOD TOKEN. A token this node
// would not accept for any other reason gets the answer every such token gets,
// at each place that asks.
func TestAnAssistantTokenThatDoesNotVerifyGetsTheGenericAnswer(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	km, iss := newIdentityIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))
	v := newVerifier(t, srv.URL)
	v.SetStanding(verifier.SessionStanding{Source: liveRows()})

	_, stranger := newIdentityIssuer(t, srv.URL)
	named := func(issuer, audience string) *identity.JWTIssuer {
		t.Helper()
		other, err := identity.NewJWTIssuer(km, identity.Config{BaseURL: issuer, JWTAudience: audience})
		require.NoError(t, err)
		return other
	}
	now := time.Now().UTC()
	good, another := assistantToken(t, iss, now), assistantToken(t, iss, now)
	_, err := v.VerifyAssistant(context.Background(), good)
	require.NoError(t, err, "the token the spoiled ones are compared with")

	for name, token := range map[string]string{
		"signed with a key nobody publishes": assistantToken(t, stranger, now),
		"with another token's signature":     good[:strings.LastIndex(good, ".")] + another[strings.LastIndex(another, "."):],
		"from another issuer":                assistantToken(t, named("https://elsewhere.example.test", "memql"), now),
		"for another audience":               assistantToken(t, named(srv.URL, "elsewhere"), now),
		"expired":                            assistantToken(t, iss, now.Add(-24*time.Hour)),
		"not valid yet":                      assistantToken(t, iss, now.Add(24*time.Hour)),
	} {
		t.Run(name, func(t *testing.T) {
			vc, err := v.VerifyBearer(context.Background(), token)
			require.Error(t, err)
			assert.NotErrorIs(t, err, identity.ErrNotAPersonsSession)
			assert.Nil(t, vc)

			vc, err = v.VerifyAssistant(context.Background(), token)
			require.Error(t, err)
			assert.Nil(t, vc)

			rec, reached := serveBearer(v, verifier.MiddlewareOptions{}, inHeader(token))
			envelopeFrom(t, rec, http.StatusUnauthorized, "unauthenticated")
			assert.False(t, reached)

			reached, err = openStream(v, nil, token)
			assert.Equal(t, codes.Unauthenticated, status.Code(err))
			assert.Empty(t, status.Convert(err).Details(), "the refusal names a reason")
			assert.False(t, reached)
		})
	}
}

// anyPAT accepts every personal access token, and counts how often it is asked.
type anyPAT struct{ asked int }

func (p *anyPAT) VerifyToken(context.Context, string) (*pat.Claims, error) {
	p.asked++
	return &pat.Claims{UserId: standingUser, Role: "admin", PATID: "v1:identity:identity:pat-1", ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func TestVerifyAssistantTakesNoOtherClass(t *testing.T) {
	authtest.RolesDecide(t)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	km, iss := newIdentityIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))
	cfg := verifier.Config{BaseURL: srv.URL, ExpectedAudience: "memql", JWKSRefreshInterval: time.Hour, JWKSFetchTimeout: 5 * time.Second}
	cache, err := verifier.NewJWKSCache(cfg, nil)
	require.NoError(t, err)
	pats := &anyPAT{}
	v, err := verifier.New(cfg, cache, pats, nil)
	require.NoError(t, err)
	v.SetRoleTestVerifier(&testVerifier{expiry: time.Now().Add(time.Minute)})

	now := time.Now().UTC()
	must := func(tok string, _ time.Time, err error) string {
		t.Helper()
		require.NoError(t, err)
		return tok
	}
	labelled := identity.ServiceAccountIssueInput{Subject: standingUser, Label: "run-1"}
	for name, token := range map[string]string{
		"a person's own token":              must(iss.IssueAccessToken(identity.IssueInput{UserId: standingUser, SessionId: standingSession, Role: "admin"}, now)),
		"a service account's token":         must(iss.IssueServiceAccountAccessToken(labelled, now)),
		"an app session's token":            must(iss.IssueAppSessionAccessToken(labelled, now)),
		"a badge's token":                   must(iss.IssueBadgeGrantToken(identity.BadgeGrantIssueInput{UserId: standingUser, RoleCeiling: "writer"}, now)),
		"a node's token":                    must(iss.IssueNodeAccessToken(identity.NodeIssueInput{IdentityId: "v1:identity:identity:n1", NodeId: "bff-1", NodeType: "bff"}, now)),
		"a token of a class nobody defined": must(iss.IssueAccessToken(identity.IssueInput{UserId: standingUser, SessionId: standingSession, Class: "a-class-nobody-defined"}, now)),
		"a personal access token":           pat.TokenPrefix + strings.Repeat("a", 43),
		"a role-test token":                 "mql_test_example",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.VerifyBearer(context.Background(), token)
			if name == "a token of a class nobody defined" {
				require.ErrorIs(t, err, identity.ErrNotAPersonsSession)
			} else {
				require.NoError(t, err, "the token is good; only its kind is wrong")
			}
			asked := pats.asked

			vc, err := v.VerifyAssistant(context.Background(), token)
			require.Error(t, err)
			assert.Nil(t, vc, "a refusal handed out claims")
			assert.Equal(t, asked, pats.asked, "a personal access token is no assistant's, whoever holds it")
		})
	}
	for _, token := range []string{"", "  ", "not-a-token"} {
		vc, err := v.VerifyAssistant(context.Background(), token)
		require.Error(t, err, "%q", token)
		assert.Nil(t, vc)
	}
}

// signedByHand signs the token of the made-up assistant's connection, changed by
// `spoil`, with the issuer's own key: for tokens the issuer never signs itself.
func signedByHand(t *testing.T, km *identity.KeyManager, issuer string, spoil func(jwt.MapClaims)) string {
	t.Helper()
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": issuer, "aud": "memql/assistant", "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"class": verifier.ClassAssistant, "sub": standingUser, "sid": standingSession,
		"door": "https://api.example.test/mcp", "assistant": "helper", "account": "a1",
	}
	spoil(claims)
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = km.Current().KID
	out, err := tok.SignedString(km.Current().Private)
	require.NoError(t, err)
	return out
}

// CLASS AND AUDIENCE GO TOGETHER, for the one verifier and for the other. An
// assistant's token is for the assistant's audience and every other for the
// instance's. A token of the wrong pair is a bad one like any other: nobody is
// told what is wrong with it.
func TestNoVerifierTakesATokenForTheAudienceOfAnotherClass(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	km, _ := newIdentityIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))
	v := newVerifier(t, srv.URL)

	for _, class := range []string{
		"", verifier.ClassUser, verifier.ClassNode, verifier.ClassServiceAccount, verifier.ClassAppSession, identity.ClassBadge,
		"a-class-nobody-defined", verifier.ClassAssistant, verifier.ClassAssistant + " ",
	} {
		assistant := strings.TrimSpace(class) == verifier.ClassAssistant
		own, others := "memql", "memql/assistant"
		if assistant {
			own, others = others, own
		}
		signed := func(t *testing.T, audience any) string {
			return signedByHand(t, km, srv.URL, func(c jwt.MapClaims) { c["class"], c["aud"] = class, audience })
		}
		t.Run("class "+class, func(t *testing.T) {
			_, asPerson := v.VerifyBearer(context.Background(), signed(t, own))
			_, asAssistant := v.VerifyAssistant(context.Background(), signed(t, own))
			if assistant || class == "a-class-nobody-defined" {
				require.ErrorIs(t, asPerson, identity.ErrNotAPersonsSession)
			} else {
				require.NoError(t, asPerson)
			}
			if assistant {
				require.NoError(t, asAssistant)
			} else {
				require.Error(t, asAssistant)
			}

			for how, audience := range map[string]any{
				"the other's": others, "both": []string{own, others}, "both, the other way round": []string{others, own},
				"another instance's": "elsewhere/assistant", "none": nil,
			} {
				for asked, verify := range map[string]func(context.Context, string) (*verifier.VerifiedClaims, error){"VerifyBearer": v.VerifyBearer, "VerifyAssistant": v.VerifyAssistant} {
					vc, err := verify(context.Background(), signed(t, audience))
					require.Error(t, err, "%s, for %s", asked, how)
					assert.Nil(t, vc, "a refusal handed out claims")
					assert.NotErrorIs(t, err, identity.ErrNotAPersonsSession, "%s, for %s", asked, how)
					assert.Equal(t, metrics.ReasonInvalidToken, verifier.RejectReason(err), "%s, for %s", asked, how)
					assert.Equal(t, verifier.GenericRejectMessage, verifier.RejectMessage(err), "%s, for %s", asked, how)
				}
				rec, reached := serveBearer(v, verifier.MiddlewareOptions{}, inHeader(signed(t, audience)))
				envelopeFrom(t, rec, http.StatusUnauthorized, "unauthenticated")
				assert.False(t, reached, how)
			}
		})
	}
}

// A token of the class that leaves out a part names no connection: no door to
// honour it, nobody to act for, or nothing that could be ended. The issuer
// signs none, so these are signed by hand with the issuer's own key.
func TestVerifyAssistantRefusesATokenWithAPartMissing(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	km, _ := newIdentityIssuer(t, srv.URL)
	mux.Handle("/.well-known/jwks.json", jwksHandler(km))
	v := newVerifier(t, srv.URL)

	signed := func(t *testing.T, spoil func(jwt.MapClaims)) string { return signedByHand(t, km, srv.URL, spoil) }
	vc, err := v.VerifyAssistant(context.Background(), signed(t, func(jwt.MapClaims) {}))
	require.NoError(t, err, "the whole token the others are compared with")
	require.Equal(t, "helper", vc.Assistant)

	for part, claim := range map[string]string{
		"door": "door", "label": "assistant", "account": "account", "person": "sub", "session": "sid",
	} {
		for how, spoil := range map[string]func(jwt.MapClaims){
			"missing":      func(c jwt.MapClaims) { delete(c, claim) },
			"empty":        func(c jwt.MapClaims) { c[claim] = "" },
			"blank":        func(c jwt.MapClaims) { c[claim] = " \t" },
			"not a string": func(c jwt.MapClaims) { c[claim] = 7 },
		} {
			t.Run(part+" "+how, func(t *testing.T) {
				vc, err := v.VerifyAssistant(context.Background(), signed(t, spoil))
				require.ErrorContains(t, err, "names no "+part)
				assert.Nil(t, vc, "a refusal handed out claims")
			})
		}
	}
}

// An assistant's token names the session of its connection, so ending that
// session, a change of the person's role or their deactivation ends it as it
// ends the person's own.
func TestAnAssistantSessionMustStillStand(t *testing.T) {
	for _, tc := range standingCases() {
		t.Run(tc.name, func(t *testing.T) {
			f := newStandingFixture(t)
			tc.arrange(f.rows)
			vc, err := f.v.VerifyAssistant(context.Background(), assistantToken(t, f.iss, time.Now().UTC()))
			require.NoError(t, err)
			require.True(t, verifier.CarriesSession(vc))

			err = f.v.CheckStanding(context.Background(), vc)
			switch {
			case tc.unavail:
				require.Error(t, err)
				assert.False(t, verifier.StandingRefused(err), "an unreadable row read as a refusal: %v", err)
			case tc.refusal != nil:
				require.ErrorIs(t, err, tc.refusal)
			default:
				require.NoError(t, err)
			}
		})
	}

	f := newStandingFixture(t)
	vc, err := f.v.VerifyAssistant(context.Background(), assistantToken(t, f.iss, time.Now().UTC()))
	require.NoError(t, err)
	f.rows.revoked[standingSession] = true
	assert.Equal(t, "session_revoked", verifier.StandingCode(f.v.CheckStanding(context.Background(), vc)))
	f.v.SetStanding(nil)
	assert.ErrorIs(t, f.v.CheckStanding(context.Background(), vc), verifier.ErrStandingNotConfigured,
		"a verifier with nothing to ask admits no assistant either")
}

func TestHTTPMiddlewareRefusesAnAssistant(t *testing.T) {
	f := newStandingFixture(t)
	carriers := map[string]func(token string) func(*http.Request){
		"the Authorization header": inHeader,
		"the WebSocket offer": func(token string) func(*http.Request) {
			return func(r *http.Request) { r.Header.Set("Sec-WebSocket-Protocol", "bearer, "+token) }
		},
		"the cookie": func(token string) func(*http.Request) {
			return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "memql_auth", Value: token}) }
		},
		"the bearer_token parameter": inQuery("bearer_token"),
		"the token parameter":        inQuery("token"),
	}
	for name, carry := range carriers {
		t.Run(name, func(t *testing.T) {
			_, reached := serveBearer(f.v, verifier.MiddlewareOptions{}, carry(f.session(t, 0)))
			require.True(t, reached, "a person's own token carried this way must be served")

			var log bytes.Buffer
			token := assistantToken(t, f.iss, time.Now().UTC())
			counted := metrics.AuthRejectValue(metrics.SurfaceHTTP, metrics.ReasonWrongClass, metrics.CodeUnauthenticated)
			rec, reached := serveBearer(f.v, verifier.MiddlewareOptions{Logger: slog.New(slog.NewJSONHandler(&log, nil))}, carry(token))
			assert.False(t, reached, "an assistant's token reached a handler")
			ref := envelopeFrom(t, rec, http.StatusUnauthorized, "caller_class_rejected")
			// The line says whose connection it was, the answer does not.
			line, _ := lineUnder(t, &log, ref)["error"].(string)
			assert.Contains(t, line, standingUser)
			assert.Contains(t, line, standingSession)
			assert.NotContains(t, rec.Body.String(), standingSession)
			assert.NotContains(t, log.String(), token)
			assert.Equal(t, counted+1, metrics.AuthRejectValue(metrics.SurfaceHTTP, metrics.ReasonWrongClass, metrics.CodeUnauthenticated))
		})
	}

	t.Run("through the installer's own unauthorized handler", func(t *testing.T) {
		rec, reached := serveBearer(f.v, verifier.MiddlewareOptions{
			UnauthorizedHandler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			},
		}, inHeader(assistantToken(t, f.iss, time.Now().UTC())))
		assert.False(t, reached)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "Bearer", rec.Header().Get("WWW-Authenticate"))
	})
}

func TestStreamInterceptorRefusesAnAssistant(t *testing.T) {
	f := newStandingFixture(t)
	reached, err := openStream(f.v, nil, f.session(t, 0))
	require.NoError(t, err)
	require.True(t, reached, "a person's own token must open the stream")

	var log bytes.Buffer
	token := assistantToken(t, f.iss, time.Now().UTC())
	counted := metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonWrongClass, metrics.CodeUnauthenticated)
	reached, err = openStream(f.v, slog.New(slog.NewJSONHandler(&log, nil)), token)
	assert.False(t, reached, "an assistant's token reached the stream's handler")
	refusal := status.Convert(err)
	assert.Equal(t, codes.Unauthenticated, refusal.Code())
	reason, ok := firstErrorInfo(refusal.Details())
	require.True(t, ok, "the refusal carries no reason: %v", err)
	assert.Equal(t, "caller_class_rejected", reason.GetReason())
	assert.NotContains(t, err.Error(), standingSession)
	assert.Contains(t, log.String(), identity.ErrNotAPersonsSession.Error())
	assert.Contains(t, log.String(), standingSession)
	assert.NotContains(t, log.String(), token)
	assert.Equal(t, counted+1, metrics.AuthRejectValue(metrics.SurfaceGRPC, metrics.ReasonWrongClass, metrics.CodeUnauthenticated))
}

func inHeader(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

func inQuery(name string) func(string) func(*http.Request) {
	return func(token string) func(*http.Request) {
		return func(r *http.Request) { r.URL.RawQuery = url.Values{name: {token}}.Encode() }
	}
}

// serveBearer sends one request through the middleware and reports whether
// the handler behind it ran.
func serveBearer(v *verifier.Verifier, opts verifier.MiddlewareOptions, carry func(*http.Request)) (rec *httptest.ResponseRecorder, reached bool) {
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/memql/query", nil)
	carry(req)
	verifier.HTTPMiddleware(v, opts)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		reached = true
	})).ServeHTTP(rec, req)
	return rec, reached
}

// openStream opens one stream through the interceptor and reports whether the
// handler behind it ran.
func openStream(v *verifier.Verifier, logger *slog.Logger, token string) (reached bool, err error) {
	err = verifier.StreamInterceptor(v, logger)(nil, &fakeStream{ctx: ctxWithToken(token)},
		&grpc.StreamServerInfo{FullMethod: "/test/Stream"},
		func(any, grpc.ServerStream) error { reached = true; return nil })
	return reached, err
}
