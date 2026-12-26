package adminops

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// sessionEngine answers the reads of an ending: the session, the token or the
// badge, then the person it signs in. A nil row is a row that is not there.
type sessionEngine struct {
	clientAnswers
	session, token, badge, person map[string]any
	readErr, personErr            error
	writes                        []string
	origins                       []auth.CallOrigin
}

func (e *sessionEngine) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	e.origins = append(e.origins, auth.OriginFromContext(ctx))
	id, fields, failed := "", map[string]any(nil), e.readErr
	switch {
	case strings.HasPrefix(query, "query authSessionByIdSystem("):
		id, fields = "v1:identity:authSession:theirs", e.session
	case strings.HasPrefix(query, "query patIdentityByIdSystem("):
		id, fields = "v1:identity:identity:theirs", e.token
	case strings.HasPrefix(query, "query badgeById("):
		id, fields = "v1:identity:identity:theirs", e.badge
	case strings.HasPrefix(query, `query userByIdIncludingInactive(userId: "v1:identity:user:them"`):
		id, fields, failed = "v1:identity:user:them", e.person, e.personErr
	case strings.HasPrefix(query, "query userByIdSystem("):
		// This one finds active people only.
		id, failed = "v1:identity:user:them", e.personErr
		if e.person["active"] != false {
			fields = e.person
		}
	default:
		e.writes = append(e.writes, query)
		return &memqlengine.ExecuteResult{}, nil
	}
	if fields == nil || failed != nil {
		return &memqlengine.ExecuteResult{}, failed
	}
	payload, err := structpb.NewStruct(fields)
	if err != nil {
		return nil, err
	}
	return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{Id: id, Payload: payload}}}}, nil
}

// AN ADMINISTRATOR ENDS ONE SESSION OF SOMEBODY ELSE'S: the row read first, for
// whose it is; one write, for the reason that says who ended it; one audit event
// that names the person and the session.
func TestRevokeUserSessionEndsOneSessionAndRecordsWho(t *testing.T) {
	for _, field := range []string{"userId", "subject"} {
		t.Run("the row names them by "+field, func(t *testing.T) {
			engine := &sessionEngine{session: map[string]any{field: "v1:identity:user:them"},
				person: map[string]any{"role": "writer", "primaryEmail": "them@example.test"}}
			audit := &capturingAudit{}
			service, err := New(&Service{Engine: engine, Audit: audit})
			require.NoError(t, err)

			result := service.RevokeUserSession(ctxAs(auth.RoleAdmin), " theirs ")
			require.True(t, result.OK, result.ErrorMessage)
			require.Equal(t, []string{`mutation revokeAuthSession(sessionId: "v1:identity:authSession:theirs",revokedReason: "admin")`}, engine.writes)
			for _, origin := range engine.origins {
				require.Equal(t, auth.OriginInternal, origin, "a session is read and written by the server")
			}
			require.Len(t, audit.events, 1)
			event := audit.events[0]
			require.Equal(t, "session_revoked_admin", event.Action)
			require.Equal(t, identity.AuditOutcomeSuccess, event.Outcome)
			require.Equal(t, "v1:identity:user:them", event.TargetId)
			require.Equal(t, "them@example.test", event.TargetEmail)
			require.Equal(t, "v1:identity:authSession:theirs", event.Detail["sessionId"])
			require.Equal(t, result.AuditEventId, event.CorrelationId)
			require.False(t, result.Unchanged)
		})
	}
}

// WHO SIGNS IN WITH IT IS READ WHATEVER THEIR STATE, for a session as for a
// token or a badge: a suspended person's is ended like anybody's, by whoever
// outranks them. Somebody who is not there has no rank, so theirs is an owner's
// to end. A read that failed is a failure, whoever asks, and says nothing about
// a person.
func TestAnEndingReadsThePersonWhateverTheirState(t *testing.T) {
	const them, address = "v1:identity:user:them", "them@example.test"
	suspended := func(role string) map[string]any {
		return map[string]any{"role": role, "primaryEmail": address, "active": false}
	}
	for _, ending := range []struct {
		name, action string
		end          func(*Service, context.Context) Result
	}{
		{"a session", "session_revoked_admin", func(s *Service, ctx context.Context) Result { return s.RevokeUserSession(ctx, "theirs") }},
		{"a token", "pat_revoked_admin", func(s *Service, ctx context.Context) Result { return s.RevokePersonalAccessToken(ctx, "theirs") }},
		{"a badge", "badge_revoked", func(s *Service, ctx context.Context) Result { return s.EndBadge(ctx, "theirs") }},
	} {
		for _, tc := range []struct {
			name      string
			caller    auth.Role
			person    map[string]any
			personErr error

			code    int32
			outcome identity.AuditOutcome
			reason  string
			address string
			role    any
		}{
			{"a suspended writer's, by an admin", auth.RoleAdmin, suspended("writer"), nil, CodeOK, identity.AuditOutcomeSuccess, "", address, "writer"},
			{"a suspended admin's, by an admin", auth.RoleAdmin, suspended("admin"), nil, CodePermissionDenied, identity.AuditOutcomeBlocked, "target_outranks_caller", address, "admin"},
			{"a suspended owner's, by a developer", auth.RoleDeveloper, suspended("owner"), nil, CodePermissionDenied, identity.AuditOutcomeBlocked, "target_outranks_caller", address, "owner"},
			{"nobody's, by an admin", auth.RoleAdmin, nil, nil, CodePermissionDenied, identity.AuditOutcomeBlocked, "target_rank_unknown", "", nil},
			{"nobody's, by a developer", auth.RoleDeveloper, nil, nil, CodePermissionDenied, identity.AuditOutcomeBlocked, "target_rank_unknown", "", nil},
			{"nobody's, by an owner", auth.RoleOwner, nil, nil, CodeOK, identity.AuditOutcomeSuccess, "", "", nil},
			{"unread, by an admin", auth.RoleAdmin, suspended("writer"), errTestEngine, CodeInternal, identity.AuditOutcomeFailure, errTestEngine.Error(), "", nil},
			{"unread, by an owner", auth.RoleOwner, suspended("writer"), errTestEngine, CodeInternal, identity.AuditOutcomeFailure, errTestEngine.Error(), "", nil},
		} {
			if ending.name == "a badge" && tc.caller == auth.RoleDeveloper {
				continue // who ends nobody else's badge, whoever they are (badges_test.go)
			}
			t.Run(ending.name+": "+tc.name, func(t *testing.T) {
				row := map[string]any{"userId": them, "active": true}
				engine := &sessionEngine{session: row, token: row, badge: row, person: tc.person, personErr: tc.personErr}
				audit := &capturingAudit{}
				service, err := New(&Service{Engine: engine, Audit: audit})
				require.NoError(t, err)

				result := ending.end(service, ctxAs(tc.caller))
				require.Equal(t, tc.code, result.Code, result.ErrorMessage)
				require.Equal(t, tc.code == CodeOK, result.OK)
				require.Equal(t, tc.code == CodeOK, len(engine.writes) == 1, "%v", engine.writes)
				require.Len(t, audit.events, 1)
				event := audit.events[0]
				require.Equal(t, ending.action, event.Action)
				require.Equal(t, tc.outcome, event.Outcome)
				require.Equal(t, tc.reason, event.FailureReason)
				require.Equal(t, them, event.TargetId)
				require.Equal(t, tc.address, event.TargetEmail)
				require.Equal(t, tc.role, event.Detail["targetRole"])
			})
		}
	}
}

// endsMeanwhile is a session that somebody else ends right after it was read.
type endsMeanwhile struct{ *sessionEngine }

func (e endsMeanwhile) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(query, "query authSessionByIdSystem(") {
		defer func() { e.session["revokedAt"], e.session["revokedReason"] = "2026-01-02T03:04:05Z", "reuse_detected" }()
	}
	return e.sessionEngine.Execute(ctx, query)
}

// A session that has ended already is said to have ended, to whoever may end it,
// also when it ended only since it was read. Nothing is written, so its row goes on
// saying how it did, and the trail does not say that it was them.
func TestASessionThatHasEndedIsLeftAsItIs(t *testing.T) {
	for _, tc := range []struct {
		role          string
		meanwhile, ok bool
	}{{"writer", false, true}, {"writer", true, true}, {"developer", false, false}} {
		engine := &sessionEngine{person: map[string]any{"role": tc.role, "primaryEmail": "them@example.test"},
			session: map[string]any{"userId": "v1:identity:user:them"}}
		audit := &capturingAudit{}
		service, err := New(&Service{Engine: endsMeanwhile{engine}, Audit: audit})
		require.NoError(t, err)
		if !tc.meanwhile {
			_, err = service.Engine.Execute(context.Background(), "query authSessionByIdSystem(")
			require.NoError(t, err)
		}
		result := service.RevokeUserSession(ctxAs(auth.RoleAdmin), "theirs")
		require.Equal(t, tc.ok, result.OK, "%s: %s", tc.role, result.ErrorMessage)
		require.Equal(t, tc.ok, result.Unchanged, tc.role)
		require.Empty(t, engine.writes, tc.role)
		require.Len(t, audit.events, 1)
		require.Equal(t, tc.ok, audit.events[0].Detail["alreadyEnded"] == true, tc.role)
		if tc.ok {
			require.Equal(t, identity.AuditOutcomeSuccess, audit.events[0].Outcome)
			require.Equal(t, "reuse_detected", audit.events[0].Detail["revokedReason"])
		}
	}
}

func TestRevokeUserSessionWritesNothingItCannotPlace(t *testing.T) {
	session := map[string]any{"userId": "v1:identity:user:them"}
	for _, tc := range []struct {
		name, sessionID string
		engine          sessionEngine
		caller          auth.Role
		code            int32
	}{
		{"no session named", "  ", sessionEngine{session: session}, auth.RoleOwner, CodeInvalidArgument},
		{"a session no row has", "theirs", sessionEngine{}, auth.RoleOwner, CodeNotFound},
		{"a session that could not be read", "theirs", sessionEngine{readErr: errTestEngine}, auth.RoleOwner, CodeInternal},
		{"a person who outranks the caller", "theirs", sessionEngine{session: session, person: map[string]any{"role": "owner"}}, auth.RoleAdmin, CodePermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := &capturingAudit{}
			service, err := New(&Service{Engine: &tc.engine, Audit: audit})
			require.NoError(t, err)
			result := service.RevokeUserSession(ctxAs(tc.caller), tc.sessionID)
			require.False(t, result.OK)
			require.Equal(t, tc.code, result.Code, result.ErrorMessage)
			require.Empty(t, tc.engine.writes)
			require.Len(t, audit.events, 1)
			require.Equal(t, "session_revoked_admin", audit.events[0].Action)
			// A refusal says why, in the event's own word. A failure of the node's
			// is no refusal and says none.
			if tc.code == CodeInternal {
				require.Empty(t, result.Reason)
			} else {
				require.Equal(t, audit.events[0].FailureReason, result.Reason)
				require.NotEmpty(t, result.Reason)
			}
		})
	}
}
