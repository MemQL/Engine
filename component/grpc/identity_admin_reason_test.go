package memql

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/publicerror"
)

// personRows is a store of people, the first of whom the test is about. unwritable is
// what it answers a write with.
type personRows struct {
	rows       []map[string]any
	unwritable error
}

func (p personRows) Execute(_ context.Context, query string) (*memqlengine.ExecuteResult, error) {
	found := &memqlv1.GraphBundle{}
	switch {
	case strings.HasPrefix(query, "query userByIdIncludingInactive("):
		p.rows = p.rows[:1]
	case !strings.HasPrefix(query, "query usersByEmailIncludingInactive("):
		return &memqlengine.ExecuteResult{}, p.unwritable
	}
	for _, row := range p.rows {
		payload, err := structpb.NewStruct(row)
		if err != nil {
			return nil, err
		}
		found.Nodes = append(found.Nodes, &memqlv1.MemoryNode{Id: row["id"].(string), Payload: payload})
	}
	return &memqlengine.ExecuteResult{Bundle: found}, nil
}

// AN ADMINISTRATOR WHO IS REFUSED IS TOLD WHY IN ONE WORD.
//
// The sentence of a refusal goes to the node's log, and the caller reads the same fixed
// message for every one. The word beside it is the one that the audit event has, so a
// console can say what stands in the way. A failure of the node has no such word. What
// failed stands in the log alone.
func TestARefusedLiftingSaysWhyInOneWord(t *testing.T) {
	const them, caller = "v1:identity:user:them", "v1:identity:user:owner"
	suspended := func(change map[string]any) map[string]any {
		row := map[string]any{"id": them, "role": "writer", "primaryEmail": "them@example.test", "active": false, "suspendedAt": "2026-05-02T08:00:00Z"}
		maps.Copy(row, change)
		return row
	}
	for _, tc := range []struct {
		name   string
		by     string
		people personRows
		code   codes.Code
		reason string
	}{
		{"it is lifted", caller, personRows{rows: []map[string]any{suspended(nil)}}, codes.OK, ""},
		{"there is none", caller, personRows{rows: []map[string]any{suspended(map[string]any{"active": true, "suspendedAt": ""})}}, codes.FailedPrecondition, "not_suspended"},
		{"it is their own", them, personRows{rows: []map[string]any{suspended(nil)}}, codes.PermissionDenied, "own_suspension"},
		{"their account is to be deleted", caller, personRows{rows: []map[string]any{suspended(map[string]any{"deletionScheduledAt": "2026-05-01T08:00:00Z"})}}, codes.FailedPrecondition, "deletion_pending"},
		{"somebody else has their address", caller, personRows{rows: []map[string]any{suspended(nil),
			{"id": "v1:identity:user:another", "primaryEmail": "them@example.test", "active": true}}}, codes.FailedPrecondition, "address_in_use"},
		{"they change meanwhile", caller, personRows{rows: []map[string]any{suspended(nil)}, unwritable: memqlengine.ErrRowVersionChanged}, codes.FailedPrecondition, "user_version_changed"},
		{"the write fails", caller, personRows{rows: []map[string]any{suspended(nil)}, unwritable: errors.New("the disk is full")}, codes.Internal, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit, log, stream := &recordingIdentityAudit{}, &logLines{}, newCaptureStream(t)
			svc, err := adminops.New(&adminops.Service{Engine: tc.people, Audit: audit})
			require.NoError(t, err)
			session := &streamSession{service: &service{identityAdminHandler: svc, logger: log.logger()}, stream: stream, logger: log.logger(),
				access: &auth.AccessContext{UserId: tc.by, Role: auth.RoleOwner}, accessLoaded: true}
			msg := &memqlv1.IdentityAdminMsg{RequestId: "lift-1", Request: &memqlv1.IdentityAdminMsg_SetUserSuspended{
				SetUserSuspended: &memqlv1.SetUserSuspendedRequest{UserId: them}}}
			require.NoError(t, session.handleIdentityAdmin(&memqlv1.MemqlClientMessage{MessageId: "lift-1"}, msg))

			answer := stream.lastSent().GetIdentityAdminResult()
			require.NotNil(t, answer, "no answer was sent")
			assert.Equal(t, tc.code, codes.Code(answer.GetErrorCode()))
			assert.Equal(t, tc.reason, answer.GetErrorReason())
			require.Len(t, audit.events, 1)
			if tc.reason != "" {
				assert.Equal(t, tc.reason, audit.events[0].FailureReason)
			}
			if tc.code != codes.OK {
				assert.Equal(t, publicerror.Message, answer.GetErrorMessage())
				assert.Len(t, log.under(t, answer.GetErrorId()), 1)
			}
		})
	}
}
