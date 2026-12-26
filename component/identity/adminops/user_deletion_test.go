package adminops

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// personEngine answers the read of a person with one row, or none, and keeps
// what is written. As in the engine, the read that finds active people only does
// not find somebody suspended, the read of an address answers with everybody
// whose address contains it, and a write that names the version it was decided on
// is refused once the row has changed.
type personEngine struct {
	clientAnswers
	person    map[string]any
	readErr   error
	others    []map[string]any
	othersErr error
	changed   bool
	writes    []string
	origins   []auth.CallOrigin
}

func (e *personEngine) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if address, ok := strings.CutPrefix(query, `query usersByEmailIncludingInactive(primaryEmail: "`); ok {
		if e.othersErr != nil {
			return nil, e.othersErr
		}
		found := &memqlv1.GraphBundle{}
		for _, person := range append(e.others, e.person) {
			has, _ := person["primaryEmail"].(string)
			if !strings.Contains(strings.ToLower(has), strings.ToLower(strings.TrimSuffix(address, `")`))) {
				continue
			}
			payload, err := structpb.NewStruct(person)
			if err != nil {
				return nil, err
			}
			found.Nodes = append(found.Nodes, &memqlv1.MemoryNode{Id: person["id"].(string), Payload: payload})
		}
		return &memqlengine.ExecuteResult{Bundle: found}, nil
	}
	active := strings.HasPrefix(query, "query userByIdSystem(")
	if !active && !strings.HasPrefix(query, "query userByIdIncludingInactive(") {
		if e.changed && memqlengine.HasRowVersionFence(ctx, "v1:identity:user", "them") {
			return nil, fmt.Errorf("commit: %w", memqlengine.ErrRowVersionChanged)
		}
		e.writes, e.origins = append(e.writes, query), append(e.origins, auth.OriginFromContext(ctx))
		return &memqlengine.ExecuteResult{}, nil
	}
	if e.person == nil || e.readErr != nil || active && e.person["active"] == false {
		return &memqlengine.ExecuteResult{}, e.readErr
	}
	payload, err := structpb.NewStruct(e.person)
	if err != nil {
		return nil, err
	}
	return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{Id: "v1:identity:user:them", Payload: payload, CreatedAt: timestamppb.Now()}}}}, nil
}

const askedFor = "2026-05-01T08:00:00Z"

func TestCancelUserDeletionCallsOffAPendingOneAndRecordsWho(t *testing.T) {
	for name, person := range map[string]map[string]any{
		"an active person":    {"role": "writer", "primaryEmail": "them@example.test", "active": true, "deletionScheduledAt": askedFor},
		"a suspended person":  {"role": "writer", "primaryEmail": "them@example.test", "active": false, "suspendedAt": askedFor, "deletionScheduledAt": askedFor},
		"a row with no state": {"role": "writer", "primaryEmail": "them@example.test", "deletionScheduledAt": askedFor},
	} {
		t.Run(name, func(t *testing.T) {
			engine, audit := &personEngine{person: person}, &capturingAudit{}
			service, err := New(&Service{Engine: engine, Audit: audit})
			require.NoError(t, err)

			result := service.CancelUserDeletion(ctxAs(auth.RoleAdmin), " them ")
			require.True(t, result.OK, result.ErrorMessage)
			require.Equal(t, []string{`mutation cancelScheduledDeletion(userId: "v1:identity:user:them")`}, engine.writes)
			require.Equal(t, []auth.CallOrigin{auth.OriginInternal}, engine.origins)
			require.Len(t, audit.events, 1)
			event := audit.events[0]
			require.Equal(t, "user_deletion_cancelled_admin", event.Action)
			require.Equal(t, identity.AuditOutcomeSuccess, event.Outcome)
			require.Equal(t, "v1:identity:user:them", event.TargetId)
			require.Equal(t, "them@example.test", event.TargetEmail)
			require.Equal(t, askedFor, event.Detail["deletionScheduledAt"])
			require.Equal(t, result.AuditEventId, event.CorrelationId)
		})
	}
}

// Where there is nothing to call off, nothing is written, and the caller is told
// why in the word the event records. A read that failed says nothing about
// anybody: it is the node's failure, and no refusal.
func TestCancelUserDeletionWritesNothingWhereNoneIsPending(t *testing.T) {
	for _, tc := range []struct {
		name, userID string
		engine       personEngine
		code         int32
		reason       string
	}{
		{"nobody named", "  ", personEngine{}, CodeInvalidArgument, "missing_user_id"},
		{"nobody there", "them", personEngine{}, CodeNotFound, "user_not_found"},
		{"a person who could not be read", "them", personEngine{readErr: errTestEngine}, CodeInternal, errTestEngine.Error()},
		{"a person who asked for none", "them", personEngine{person: map[string]any{"role": "writer", "active": true}}, CodeFailedPrecondition, "no_deletion_pending"},
		{"a person who called theirs off", "them", personEngine{person: map[string]any{"role": "writer", "active": true, "deletionScheduledAt": ""}}, CodeFailedPrecondition, "no_deletion_pending"},
		{"a person who changes while it is decided", "them", personEngine{changed: true, person: map[string]any{"role": "writer", "active": true, "deletionScheduledAt": askedFor}}, CodeFailedPrecondition, "user_version_changed"},
		{"a person who is deleted", "them", personEngine{person: map[string]any{"role": "writer", "active": false, "deletionScheduledAt": askedFor}}, CodeFailedPrecondition, "no_deletion_pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := &capturingAudit{}
			service, err := New(&Service{Engine: &tc.engine, Audit: audit})
			require.NoError(t, err)
			result := service.CancelUserDeletion(ctxAs(auth.RoleOwner), tc.userID)
			require.False(t, result.OK)
			require.Equal(t, tc.code, result.Code, result.ErrorMessage)
			require.Empty(t, tc.engine.writes)
			require.Len(t, audit.events, 1)
			require.Equal(t, "user_deletion_cancelled_admin", audit.events[0].Action)
			require.Equal(t, tc.reason, audit.events[0].FailureReason)
			if tc.code == CodeInternal {
				require.Empty(t, result.Reason)
			} else {
				require.Equal(t, tc.reason, result.Reason)
			}
		})
	}
}
