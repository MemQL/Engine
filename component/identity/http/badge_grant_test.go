package http

// POST /auth/badge/grant handler tests (memql#2513). Drives the
// handler directly with httptest against a real JWT issuer (throwaway
// key) and a stub engine that serves badge rows, asserting the full
// exchange contract: golden path claims, unknown/revoked badge,
// class-gated terminal bearer, missing bearer.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/badge"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

// The terminal the tests sign in as: one person, one session. And the person whose
// badge is held to it.
const (
	badgeTerminalUser    = "v1:identity:user:kiosk-7"
	badgeTerminalSession = "kiosk-session-1"
	badgeOperatorUser    = "v1:identity:user:op-1"
)

// badgeStubEngine serves badgeByKeyHash lookups from a fixed row set,
// answers the two reads the terminal's standing check makes (its session by
// id, its person by id), and swallows every mutation.
type badgeStubEngine struct {
	rows map[string]map[string]any // keyHash -> payload fields

	// The terminal's session and person, as the standing check reads them.
	sessionMissing  bool  // no row has the terminal session's id
	sessionRevoked  bool  // the row carries revokedAt
	personInactive  bool  // the active-only lookup finds nobody
	personEpoch     int64 // the person's revocation counter
	standingFailure error // both reads fail with this

	// The person whose badge it is, as the same active-only lookup finds them.
	operatorInactive bool
	operatorFailure  error

	queries []string
}

func (e *badgeStubEngine) node(fields map[string]any) (*memqlengine.ExecuteResult, error) {
	st, err := structpb.NewStruct(fields)
	if err != nil {
		return nil, err
	}
	id, _ := fields["id"].(string)
	return &memqlengine.ExecuteResult{
		Bundle: &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{Id: id, Payload: st}}},
	}, nil
}

func (e *badgeStubEngine) Execute(_ context.Context, query string) (*memqlengine.ExecuteResult, error) {
	e.queries = append(e.queries, query)
	empty := &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{}}
	switch {
	case strings.Contains(query, "authSessionByIdSystem"):
		if e.standingFailure != nil {
			return nil, e.standingFailure
		}
		if e.sessionMissing || !strings.Contains(query, badgeTerminalSession) {
			return empty, nil
		}
		fields := map[string]any{"id": "v1:identity:authSession:" + badgeTerminalSession, "userId": badgeTerminalUser}
		if e.sessionRevoked {
			fields["revokedAt"] = "2026-07-14T00:00:00Z"
			fields["revokedReason"] = "admin"
		}
		return e.node(fields)
	case strings.Contains(query, "userByIdSystem") && strings.Contains(query, badgeOperatorUser):
		if e.operatorFailure != nil || e.operatorInactive {
			return empty, e.operatorFailure
		}
		return e.node(map[string]any{"id": badgeOperatorUser, "active": true, "role": "writer"})
	case strings.Contains(query, "userByIdSystem"):
		if e.standingFailure != nil {
			return nil, e.standingFailure
		}
		if e.personInactive {
			return empty, nil
		}
		return e.node(map[string]any{"id": badgeTerminalUser, "active": true, "role": "writer", "revocationEpoch": float64(e.personEpoch)})
	case strings.Contains(query, "authSessionByTokenHash"):
		// The lookup the check used to make. Nothing on this path may make it
		// again: it finds a session for its first token only.
		return nil, errors.New("badge grant looked the terminal session up by its bearer's hash")
	}
	if !strings.Contains(query, "badgeByKeyHash") {
		return nil, nil
	}
	for hash, fields := range e.rows {
		if strings.Contains(query, hash) {
			return e.node(fields)
		}
	}
	return empty, nil
}

func badgeRow(id, userId string, active bool, keyHash string) map[string]any {
	return map[string]any{
		"id":     id,
		"userId": userId,
		"label":  "Test badge",
		"active": active,
		"credentials": map[string]any{
			"keyHash":      keyHash,
			"registeredBy": "v1:identity:user:admin-1",
			"lastUsedAt":   "",
		},
	}
}

func newBadgeGrantTestServer(t *testing.T, engine *badgeStubEngine) *Server {
	t.Helper()
	dir := t.TempDir()
	km, err := identity.NewKeyManager(dir, "")
	require.NoError(t, err)
	require.NoError(t, km.Load())
	cfg := identity.Config{
		Enabled:     true,
		BaseURL:     "https://identity.test",
		JWTAudience: "memql",
		KeyDir:      dir,
	}
	iss, err := identity.NewJWTIssuer(km, cfg)
	require.NoError(t, err)
	return &Server{
		Cfg:    cfg,
		Issuer: iss,
		Store:  &identity.Store{Engine: engine},
	}
}

// mintTerminalBearer mints a token of the terminal's session. Called twice it
// returns two different tokens of the one session, which is what a station
// holds ten minutes after it signs in.
func mintTerminalBearer(t *testing.T, s *Server, role string) string {
	t.Helper()
	token, _, err := s.Issuer.IssueAccessToken(identity.IssueInput{
		UserId:    badgeTerminalUser,
		SessionId: badgeTerminalSession,
		Role:      role,
	}, time.Now().UTC())
	require.NoError(t, err)
	return token
}

func driveBadgeGrant(t *testing.T, s *Server, bearer string, body BadgeGrantRequest) *httptest.ResponseRecorder {
	t.Helper()
	t.Setenv(envAllowInsecurePair, "1")
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "http://identity.test/auth/badge/grant", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	s.handleBadgeGrant(rec, req)
	return rec
}

func decodeBadgeGrant(t *testing.T, rec *httptest.ResponseRecorder) BadgeGrantResponse {
	t.Helper()
	var resp BadgeGrantResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	return resp
}

func TestHandleBadgeGrant_GoldenPath(t *testing.T) {
	const badgeId = "04:A3:1B:9C"
	hash := badge.HashBadgeId(badgeId)
	engine := &badgeStubEngine{rows: map[string]map[string]any{
		hash: badgeRow("v1:identity:identity:bdg-1", badgeOperatorUser, true, hash),
	}}
	s := newBadgeGrantTestServer(t, engine)
	bearer := mintTerminalBearer(t, s, "writer")

	rec := driveBadgeGrant(t, s, bearer, BadgeGrantRequest{BadgeId: badgeId})
	require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())
	resp := decodeBadgeGrant(t, rec)
	require.True(t, resp.Success)
	require.Equal(t, badgeOperatorUser, resp.OperatorUserId)
	require.NotEmpty(t, resp.AccessToken)
	require.NotContains(t, resp.AccessToken, badgeId, "plaintext badge id must never echo")

	claims, err := s.Issuer.VerifyAccessToken(resp.AccessToken, time.Now().UTC())
	require.NoError(t, err)
	require.Equal(t, badgeOperatorUser, claims.Subject, "sub = the OPERATOR")
	require.Equal(t, identity.ClassBadge, claims.Class)
	require.Equal(t, "writer", claims.RoleCeiling, "ceiling = the TERMINAL's role")
	require.Equal(t, "v1:identity:identity:bdg-1", claims.NodeId)

	exp, err := time.Parse(time.RFC3339Nano, resp.ExpiresAt)
	require.NoError(t, err)
	require.WithinDuration(t,
		time.Now().Add(time.Duration(identity.DefaultBadgeGrantTTLSeconds)*time.Second), exp, 5*time.Second)
}

func TestHandleBadgeGrant_UnknownBadge(t *testing.T) {
	engine := &badgeStubEngine{rows: map[string]map[string]any{}}
	s := newBadgeGrantTestServer(t, engine)
	bearer := mintTerminalBearer(t, s, "writer")

	rec := driveBadgeGrant(t, s, bearer, BadgeGrantRequest{BadgeId: "not-registered"})
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "unknown_badge", decodeBadgeGrant(t, rec).ErrorCode)
}

func TestHandleBadgeGrant_RevokedBadge(t *testing.T) {
	const badgeId = "04:A3:1B:9C"
	hash := badge.HashBadgeId(badgeId)
	engine := &badgeStubEngine{rows: map[string]map[string]any{
		hash: badgeRow("v1:identity:identity:bdg-1", badgeOperatorUser, false, hash),
	}}
	s := newBadgeGrantTestServer(t, engine)
	bearer := mintTerminalBearer(t, s, "writer")

	rec := driveBadgeGrant(t, s, bearer, BadgeGrantRequest{BadgeId: badgeId})
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "badge_revoked", decodeBadgeGrant(t, rec).ErrorCode)
}

func TestHandleBadgeGrant_NoChaining(t *testing.T) {
	// A badge grant cannot mint from another badge grant: the terminal
	// bearer must be user-class.
	const badgeId = "04:A3:1B:9C"
	hash := badge.HashBadgeId(badgeId)
	engine := &badgeStubEngine{rows: map[string]map[string]any{
		hash: badgeRow("v1:identity:identity:bdg-1", badgeOperatorUser, true, hash),
	}}
	s := newBadgeGrantTestServer(t, engine)

	grantBearer, _, err := s.Issuer.IssueBadgeGrantToken(identity.BadgeGrantIssueInput{
		UserId:      badgeOperatorUser,
		RoleCeiling: "writer",
	}, time.Now().UTC())
	require.NoError(t, err)

	rec := driveBadgeGrant(t, s, grantBearer, BadgeGrantRequest{BadgeId: badgeId})
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "terminal_class_rejected", decodeBadgeGrant(t, rec).ErrorCode)
}

func TestHandleBadgeGrant_MissingBearer(t *testing.T) {
	s := newBadgeGrantTestServer(t, &badgeStubEngine{})
	rec := driveBadgeGrant(t, s, "", BadgeGrantRequest{BadgeId: "x"})
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestHandleBadgeGrant_TTLOverrideCapped(t *testing.T) {
	const badgeId = "04:A3:1B:9C"
	hash := badge.HashBadgeId(badgeId)
	engine := &badgeStubEngine{rows: map[string]map[string]any{
		hash: badgeRow("v1:identity:identity:bdg-1", badgeOperatorUser, true, hash),
	}}
	s := newBadgeGrantTestServer(t, engine)
	bearer := mintTerminalBearer(t, s, "writer")

	rec := driveBadgeGrant(t, s, bearer, BadgeGrantRequest{BadgeId: badgeId, TTLSeconds: 86400})
	require.Equal(t, http.StatusOK, rec.Code)
	resp := decodeBadgeGrant(t, rec)
	exp, err := time.Parse(time.RFC3339Nano, resp.ExpiresAt)
	require.NoError(t, err)
	require.WithinDuration(t, time.Now().Add(time.Hour), exp, 5*time.Second,
		"per-request TTL must cap at one hour")
}

func TestHandleBadgeGrant_RevokedTerminalSession(t *testing.T) {
	// The identity node verifies its own tokens and runs none of the mesh
	// nodes' checks, so the grant endpoint asks whether the terminal's session
	// still stands itself: a station whose session an admin revoked cannot
	// keep minting operator grants.
	//
	// ON ANY TOKEN OF THE SESSION. The check used to look the session up by
	// the bearer's hash, and the row holds the hash of the session's first
	// token only, so a revoked station kept minting from every refreshed
	// token. Two tokens of one session are both refused here; the stub fails
	// the test outright if the hash lookup is ever made again.
	const badgeId = "04:A3:1B:9C"
	hash := badge.HashBadgeId(badgeId)
	engine := &badgeStubEngine{rows: map[string]map[string]any{
		hash: badgeRow("v1:identity:identity:bdg-1", badgeOperatorUser, true, hash),
	}}
	s := newBadgeGrantTestServer(t, engine)
	first, refreshed := mintTerminalBearer(t, s, "writer"), mintTerminalBearer(t, s, "writer")
	require.NotEqual(t, first, refreshed)
	for _, bearer := range []string{first, refreshed} {
		require.Equal(t, http.StatusOK, driveBadgeGrant(t, s, bearer, BadgeGrantRequest{BadgeId: badgeId}).Code)
	}

	// The terminal's session is revoked.
	engine.sessionRevoked = true

	for name, bearer := range map[string]string{"the session's first token": first, "a refreshed token": refreshed} {
		rec := driveBadgeGrant(t, s, bearer, BadgeGrantRequest{BadgeId: badgeId})
		require.Equal(t, http.StatusUnauthorized, rec.Code, "%s: body=%s", name, rec.Body.String())
		require.Equal(t, "terminal_session_revoked", decodeBadgeGrant(t, rec).ErrorCode, name)
	}
}

// The terminal's session must STAND, which is more than "not revoked": the
// grant's role ceiling is the terminal's role as written in its token, so a
// terminal demoted a minute ago would otherwise mint grants capped at the
// role it no longer has.
func TestHandleBadgeGrant_TerminalNoLongerStands(t *testing.T) {
	const badgeId = "04:A3:1B:9C"
	hash := badge.HashBadgeId(badgeId)
	for _, tc := range []struct {
		name    string
		arrange func(*badgeStubEngine)
		status  int
		code    string
	}{
		{"its role changed since the token was minted", func(e *badgeStubEngine) { e.personEpoch = 1 },
			http.StatusUnauthorized, "terminal_token_superseded"},
		{"its account was deactivated", func(e *badgeStubEngine) { e.personInactive = true },
			http.StatusUnauthorized, "terminal_account_inactive"},
		{"its token names a session no row has", func(e *badgeStubEngine) { e.sessionMissing = true },
			http.StatusUnauthorized, "terminal_session_unknown"},
		// Not a refusal of the terminal and not a grant either: the previous
		// code proceeded here, which bought a window in which a revoked
		// station still worked.
		{"the rows cannot be read", func(e *badgeStubEngine) { e.standingFailure = errors.New("connection reset") },
			http.StatusServiceUnavailable, "session_check_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine := &badgeStubEngine{rows: map[string]map[string]any{
				hash: badgeRow("v1:identity:identity:bdg-1", badgeOperatorUser, true, hash),
			}}
			s := newBadgeGrantTestServer(t, engine)
			bearer := mintTerminalBearer(t, s, "writer")
			tc.arrange(engine)

			rec := driveBadgeGrant(t, s, bearer, BadgeGrantRequest{BadgeId: badgeId})
			require.Equal(t, tc.status, rec.Code, "body=%s", rec.Body.String())
			resp := decodeBadgeGrant(t, rec)
			require.Equal(t, tc.code, resp.ErrorCode)
			require.Empty(t, resp.AccessToken, "no grant")
		})
	}
}

func TestHandleBadgeGrant_EmptyTerminalRole(t *testing.T) {
	// An external user carries an empty role claim; a grant needs a role
	// for its ceiling, so refuse with a typed error, not a 500.
	const badgeId = "04:A3:1B:9C"
	hash := badge.HashBadgeId(badgeId)
	engine := &badgeStubEngine{rows: map[string]map[string]any{
		hash: badgeRow("v1:identity:identity:bdg-1", badgeOperatorUser, true, hash),
	}}
	s := newBadgeGrantTestServer(t, engine)
	bearer := mintTerminalBearer(t, s, "") // empty role

	rec := driveBadgeGrant(t, s, bearer, BadgeGrantRequest{BadgeId: badgeId})
	require.Equal(t, http.StatusForbidden, rec.Code, "body=%s", rec.Body.String())
	require.Equal(t, "terminal_role_missing", decodeBadgeGrant(t, rec).ErrorCode)
}

// A TERMINAL SIGNED IN AS AN OWNER TAKES NO BADGE. A grant has the terminal's role for its
// limit, and a role that stands as high as the owner limits nobody. It is refused with a
// code of its own before the badge is looked up, and the audit trail has it once. Every
// other terminal takes badges, one whose role this node does not know too.
func TestBadgeGrant_AnOwnersTerminalIsRefused(t *testing.T) {
	authtest.RolesDecide(t)
	const badgeId = "04:A3:1B:9C"
	hash := badge.HashBadgeId(badgeId)
	for name, node := range authtest.Nodes {
		auth.SetCapabilityCatalog(node.Catalog)
		t.Cleanup(func() { auth.SetCapabilityCatalog(nil) })
		tap := func(t *testing.T, role string) (*Server, *badgeStubEngine, *capturingAudit, *logLines, *httptest.ResponseRecorder) {
			t.Helper()
			engine := &badgeStubEngine{rows: map[string]map[string]any{
				hash: badgeRow("v1:identity:identity:bdg-1", badgeOperatorUser, true, hash),
			}}
			s, audit, log := newBadgeGrantTestServer(t, engine), &capturingAudit{}, &logLines{}
			s.Audit, s.Logger = audit, log.logger()
			return s, engine, audit, log, driveBadgeGrant(t, s, mintTerminalBearer(t, s, role), BadgeGrantRequest{BadgeId: badgeId})
		}
		for _, role := range node.NotLent {
			t.Run(name+", a terminal whose role is "+role, func(t *testing.T) {
				_, engine, audit, log, rec := tap(t, role)
				const why = "a terminal signed in as an owner cannot take badges; sign the terminal in with a lower role"
				loggedOnce(t, log, answered(t, rec, http.StatusForbidden, codedShape, "terminal_role_owner", why), why)
				for _, query := range engine.queries {
					require.NotContains(t, query, "badgeByKeyHash")
				}
				events := audit.all()
				require.Len(t, events, 1)
				require.Equal(t, "badge_grant_denied", events[0].Action)
				require.Equal(t, identity.AuditOutcomeBlocked, events[0].Outcome)
				require.Equal(t, "terminal_role_owner", events[0].FailureReason)
				require.Equal(t, badgeTerminalUser, events[0].ActorUserId)
			})
		}
		for _, role := range node.Lent {
			t.Run(name+", a terminal whose role is "+role, func(t *testing.T) {
				s, _, audit, _, rec := tap(t, role)
				require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())
				claims, err := s.Issuer.VerifyAccessToken(decodeBadgeGrant(t, rec).AccessToken, time.Now().UTC())
				require.NoError(t, err)
				require.Equal(t, badgeOperatorUser, claims.Subject)
				require.Equal(t, role, claims.RoleCeiling)
				require.Equal(t, "badge_grant_issued", audit.all()[0].Action)
			})
		}
	}
}

// A badge signs in the person it names, so that person is active, as whoever signs in
// another way is. A suspended person's badge is refused with a code of its own, and
// when their account cannot be read there is no grant either.
func TestHandleBadgeGrant_OperatorNotActive(t *testing.T) {
	const badgeId = "04:A3:1B:9C"
	hash := badge.HashBadgeId(badgeId)
	for _, tc := range []struct {
		name    string
		arrange func(*badgeStubEngine)
		status  int
		code    string
		audited []string // the reasons in the audit trail
	}{
		{"their account is suspended", func(e *badgeStubEngine) { e.operatorInactive = true },
			http.StatusForbidden, "operator_account_inactive", []string{"operator_account_inactive"}},
		{"their account cannot be read", func(e *badgeStubEngine) { e.operatorFailure = errors.New("connection reset") },
			http.StatusServiceUnavailable, "operator_check_unavailable", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine := &badgeStubEngine{rows: map[string]map[string]any{
				hash: badgeRow("v1:identity:identity:bdg-1", badgeOperatorUser, true, hash),
			}}
			s := newBadgeGrantTestServer(t, engine)
			audit := &capturingAudit{}
			s.Audit = audit
			bearer := mintTerminalBearer(t, s, "writer")
			tc.arrange(engine)

			rec := driveBadgeGrant(t, s, bearer, BadgeGrantRequest{BadgeId: badgeId})
			require.Equal(t, tc.status, rec.Code, "body=%s", rec.Body.String())
			resp := decodeBadgeGrant(t, rec)
			require.Equal(t, tc.code, resp.ErrorCode)
			require.Empty(t, resp.AccessToken, "no grant")
			require.NotContains(t, rec.Body.String(), "connection reset")

			var reasons []string
			for _, ev := range audit.events {
				reasons = append(reasons, ev.FailureReason)
				require.Equal(t, "badge_grant_denied", ev.Action)
				require.Equal(t, identity.AuditOutcomeBlocked, ev.Outcome)
				require.Equal(t, badgeTerminalUser, ev.ActorUserId)
				require.Equal(t, badgeOperatorUser, ev.Detail["operatorUserId"])
			}
			require.Equal(t, tc.audited, reasons)
			for _, query := range engine.queries {
				require.NotContains(t, query, "mutation ", "a badge that signs nobody in was not used")
			}
		})
	}
}
