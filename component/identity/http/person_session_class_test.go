package http

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/badge"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// person_session_class_test.go -- identity's bearer routes act only for a
// person's OWN signed-in session.
//
// THE FAULT. The identity node verifies its own tokens, and its signature
// check reads nothing about a token's class. sessionStands, the one question
// every bearer route here asks after the signature, answered "stands" for
// every class but a person's own: such a token "has no row to read and
// passes ... whether such a class may use a given route is that route's own
// decision". Some routes made that decision themselves (passkey enrolment,
// the badge grant); one did not, so a token that is not a session at all was
// a session there: with an app-session token whose subject is an owner (the
// credential a local app runs under: read/query-pinned, eight hours at most),
// a pinned short-lived credential became a standing one.
//
// The routes here already refused; their cases below are regression tests,
// and they say so.

// classToken is one token that is NOT a person's own session, named for a
// failure message.
type classToken struct {
	name  string
	token string
}

// otherClassTokens mints one token of each class that is not a person's own
// session, every one of them a token this issuer signed and VerifyAccessToken
// accepts. person is the subject where the class carries a person's id:
//
//   - an app session's subject is the person who owns the machine;
//   - a badge grant's subject is the operator who tapped;
//   - a service account and a node carry ids of their own;
//   - the last is a class nobody defined, carrying everything a person's token
//     carries (their id, their live session id, a role). No mint produces it
//     today. It is here so that a class added later is refused until somebody
//     decides otherwise.
func otherClassTokens(t *testing.T, iss *identity.JWTIssuer, person, session string) []classToken {
	t.Helper()
	now := time.Now().UTC()
	must := func(token string, _ time.Time, err error) string {
		t.Helper()
		if err != nil {
			t.Fatalf("mint: %v", err)
		}
		return token
	}
	return []classToken{
		{"an app_session token", must(iss.IssueAppSessionAccessToken(identity.ServiceAccountIssueInput{
			Subject: person, Label: "app-session:run-1"}, now))},
		{"a badge token", must(iss.IssueBadgeGrantToken(identity.BadgeGrantIssueInput{
			UserId: person, RoleCeiling: "developer", BadgeIdentityId: "v1:identity:identity:bdg-class"}, now))},
		{"a service_account token", must(iss.IssueServiceAccountAccessToken(identity.ServiceAccountIssueInput{
			Subject: "system:deploy-gate", Label: "deploy-gate"}, now))},
		{"a node token", must(iss.IssueNodeAccessToken(identity.NodeIssueInput{
			IdentityId: "v1:identity:identity:node-token-1", NodeId: "bff-1", NodeType: "bff"}, now))},
		{"a token of a class nobody defined", must(iss.IssueAccessToken(identity.IssueInput{
			UserId: person, SessionId: session, Role: "owner", Class: "a-class-nobody-defined"}, now))},
	}
}

// setsNoCookie fails when a refusal set a cookie. These routes answer JSON and
// set none, so a Set-Cookie on a refusal could only rewrite the person's own:
// it would sign their browser out because somebody else's token was refused,
// which is what the admin console's refusals used to do. It passes on main;
// it is here so a later change to how these routes refuse cannot start.
func setsNoCookie(t *testing.T, who string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if set := rec.Header().Values("Set-Cookie"); len(set) != 0 {
		t.Errorf("%s: the refusal set %v; refusing somebody else's token must leave the person's cookies alone", who, set)
	}
}

// classPairEngine is standingEngine with one thing made honest for these
// cases: a person's row is found only by that person's id. The embedded stub
// answers an owner whoever is asked for, which would let a service account's
// or a node's subject read as an owner and say nothing about the class.
type classPairEngine struct {
	standingEngine
	reads []string
}

func (e *classPairEngine) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if !strings.HasPrefix(strings.TrimSpace(q), "mutation") {
		e.reads = append(e.reads, q)
	}
	if strings.Contains(q, "userByIdSystem") && !strings.Contains(q, "kiosk-7") {
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{}}, nil
	}
	return e.standingEngine.Execute(ctx, q)
}

func newClassPairServer(t *testing.T) (*Server, *classPairEngine) {
	t.Helper()
	s := newBadgeGrantTestServer(t, &badgeStubEngine{})
	e := &classPairEngine{}
	s.Store.Engine = e
	return s, e
}

// Regression: this route already refused every other class, with its own code
// (requirePasskeyEnroller). Kept so the refusal survives the shared check.
func TestAPasskeyIsEnrolledOnlyOnAPersonsOwnSession(t *testing.T) {
	engine := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, engine)
	audit := &capturingAudit{}
	s.Audit = audit

	rec, resp := drivePasskeyBegin(t, s, mintPasskeyBearer(t, s, passkeyTestUserId, "writer"))
	if rec.Code != http.StatusOK || resp.ChallengeId == "" {
		t.Fatalf("status %d: the person's own session must begin a registration (body %s)", rec.Code, rec.Body.String())
	}

	for _, tok := range otherClassTokens(t, s.Issuer, passkeyTestUserId, passkeyTestSession) {
		t.Run(tok.name, func(t *testing.T) {
			for _, step := range []struct {
				path    string
				handler http.HandlerFunc
				body    any
			}{
				{"/auth/webauthn/register/begin", s.handleWebAuthnRegisterBegin, WebAuthnRegisterBeginRequest{}},
				{"/auth/webauthn/register/finish", s.handleWebAuthnRegisterFinish, WebAuthnRegisterFinishRequest{ChallengeId: "any"}},
			} {
				before := len(engine.mutations)
				rec := drivePasskey(t, s, step.path, tok.token, step.body, step.handler)
				var resp WebAuthnRegisterBeginResponse
				_ = json.Unmarshal(rec.Body.Bytes(), &resp)
				if rec.Code != http.StatusForbidden || resp.ErrorCode != "caller_class_rejected" {
					t.Errorf("%s, POST %s: status %d code %q, want 403 caller_class_rejected (body %s)",
						tok.name, step.path, rec.Code, resp.ErrorCode, rec.Body.String())
				}
				if resp.ChallengeId != "" {
					t.Errorf("%s, POST %s: a registration challenge was issued", tok.name, step.path)
				}
				if len(engine.mutations) != before {
					t.Errorf("%s, POST %s: it wrote %s", tok.name, step.path, strings.Join(engine.mutations[before:], "; "))
				}
				setsNoCookie(t, tok.name+", POST "+step.path, rec)
			}
		})
	}
}

// Regression: this route already refused every other class, with its own code
// (handleBadgeGrant: no chaining of grants, no machine class at a station).
func TestABadgeGrantIsMintedOnlyOnAPersonsOwnSession(t *testing.T) {
	const badgeId = "04:A3:1B:9C"
	hash := badge.HashBadgeId(badgeId)
	rows := map[string]map[string]any{hash: badgeRow("v1:identity:identity:bdg-1", "v1:identity:user:op-1", true, hash)}

	s := newBadgeGrantTestServer(t, &badgeStubEngine{rows: rows})
	rec := driveBadgeGrant(t, s, mintTerminalBearer(t, s, "writer"), BadgeGrantRequest{BadgeId: badgeId})
	if rec.Code != http.StatusOK || decodeBadgeGrant(t, rec).AccessToken == "" {
		t.Fatalf("status %d: the terminal's own session must mint a grant (body %s)", rec.Code, rec.Body.String())
	}

	for _, tok := range otherClassTokens(t, s.Issuer, badgeTerminalUser, badgeTerminalSession) {
		t.Run(tok.name, func(t *testing.T) {
			rec := driveBadgeGrant(t, s, tok.token, BadgeGrantRequest{BadgeId: badgeId})
			resp := decodeBadgeGrant(t, rec)
			if rec.Code != http.StatusForbidden || resp.ErrorCode != "terminal_class_rejected" {
				t.Errorf("%s: status %d code %q, want 403 terminal_class_rejected (body %s)",
					tok.name, rec.Code, resp.ErrorCode, rec.Body.String())
			}
			if resp.AccessToken != "" {
				t.Errorf("%s: an operator grant left the server", tok.name)
			}
			setsNoCookie(t, tok.name, rec)
		})
	}
}

// The shared question itself. Every bearer route in this package asks it
// (TestEveryBearerRouteAsksWhetherTheSessionStands), so what it answers for a
// class is what a route added later gets without deciding anything.
func TestSessionStandsRefusesEveryClassButAPersonsOwn(t *testing.T) {
	s, e := newClassPairServer(t)
	ctx := context.Background()
	verify := func(token string) *identity.AccessTokenClaims {
		t.Helper()
		claims, err := s.Issuer.VerifyAccessToken(token, time.Now().UTC())
		if err != nil {
			t.Fatalf("the issuer must accept its own token: %v", err)
		}
		return claims
	}

	if err := s.sessionStands(ctx, verify(mintTerminalBearer(t, s, "owner"))); err != nil {
		t.Fatalf("a person's own live session must stand: %v", err)
	}

	for _, tok := range otherClassTokens(t, s.Issuer, badgeTerminalUser, badgeTerminalSession) {
		err := s.sessionStands(ctx, verify(tok.token))
		if err == nil {
			t.Errorf("%s: sessionStands says it stands", tok.name)
			continue
		}
		if !verifier.StandingRefused(err) {
			t.Errorf("%s: %v, want a refusal, not a check that could not be made", tok.name, err)
		}
	}

	t.Run("the class is refused without reading a row, readable or not", func(t *testing.T) {
		e.reads = nil
		e.rows.standingFailure = errors.New("statement timeout")
		defer func() { e.rows.standingFailure = nil }()
		for _, tok := range otherClassTokens(t, s.Issuer, badgeTerminalUser, badgeTerminalSession) {
			if err := s.sessionStands(ctx, verify(tok.token)); !verifier.StandingRefused(err) {
				t.Errorf("%s: %v; a class this route never admits is not a reason to retry", tok.name, err)
			}
		}
		if len(e.reads) != 0 {
			t.Errorf("refusing a class read %s", strings.Join(e.reads, "; "))
		}
	})

	t.Run("an empty class is a person's, and is still held to the rows", func(t *testing.T) {
		// Every token minted for a person omits the claim, so empty cannot
		// mean "refuse". What keeps that from being a way in is the row check
		// that follows: a token with no class and no session names no session
		// on record.
		claims := verify(mintTerminalBearer(t, s, "owner"))
		if claims.Class != "" {
			t.Fatalf("a person's token carries class %q; the decision below is about the empty one", claims.Class)
		}
		noSession, _, err := s.Issuer.IssueAccessToken(identity.IssueInput{UserId: badgeTerminalUser, Role: "owner"}, time.Now().UTC())
		if err != nil {
			t.Fatalf("mint: %v", err)
		}
		if err := s.sessionStands(ctx, verify(noSession)); !errors.Is(err, verifier.ErrSessionUnknown) {
			t.Errorf("no class and no session: %v, want the refusal for a session no row has", err)
		}
		e.rows.sessionRevoked = true
		defer func() { e.rows.sessionRevoked = false }()
		if err := s.sessionStands(ctx, claims); !errors.Is(err, verifier.ErrSessionRevoked) {
			t.Errorf("no class and a revoked session: %v, want the revocation", err)
		}
	})
}
