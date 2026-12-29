package memql

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/publicerror"
)

// oneBadgeEngine knows one badge, the caller's, and cannot run the statement
// that begins with fails.
type oneBadgeEngine struct{ fails string }

func (e oneBadgeEngine) Execute(_ context.Context, q string) (*memqlengine.ExecuteResult, error) {
	switch {
	case strings.HasPrefix(q, e.fails):
		return nil, errors.New("the statement failed")
	case strings.HasPrefix(q, "query badgeById("):
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{
			Id: "v1:identity:identity:floor",
			Payload: &structpb.Struct{Fields: map[string]*structpb.Value{
				"userId": structpb.NewStringValue("v1:identity:user:wes"),
				"active": structpb.NewBoolValue(true),
			}},
		}}}}, nil
	}
	return &memqlengine.ExecuteResult{}, nil
}

// peopleEngine knows somebody else besides, and cannot say who owns the organization.
type peopleEngine struct{ oneBadgeEngine }

func (e peopleEngine) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(q, "query userById") {
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{
			Id: "v1:identity:user:ada",
			Payload: &structpb.Struct{Fields: map[string]*structpb.Value{
				"primaryEmail": structpb.NewStringValue("ada@example.test"),
				"role":         structpb.NewStringValue("viewer"),
				"active":       structpb.NewBoolValue(true),
			}},
		}}}}, nil
	}
	return e.oneBadgeEngine.Execute(ctx, q)
}

// A badge message that the node could not carry out says which half failed: what
// it had to read first, or the row itself. The code is all a client gets beside
// the reference.
func TestABadgeReplySaysWhatTheNodeCouldNotDo(t *testing.T) {
	authtest.BothWays(t, aBadgeReplySaysWhatTheNodeCouldNotDo)
}

func aBadgeReplySaysWhatTheNodeCouldNotDo(t *testing.T) {
	if auth.PlacesDecide() {
		authtest.EverybodyIs(t, auth.PlaceMember) // what they may do their role says, on the call
	}
	type reply interface {
		GetSuccess() bool
		GetErrorCode() string
		GetErrorMessage() string
		GetErrorId() string
	}
	register := func(s *streamSession, out *captureStream) (reply, error) {
		err := s.handleCreateBadge(&memqlv1.MemqlClientMessage{}, &memqlv1.CreateBadgeMsg{BadgeId: "3", Label: "floor badge 3"})
		return out.lastSent().GetCreateBadgeResult(), err
	}
	registerForAnother := func(s *streamSession, out *captureStream) (reply, error) {
		s.access.Role = auth.RoleAdmin
		if auth.PlacesDecide() {
			s.access.Role = auth.RoleManager
		}
		err := s.handleCreateBadge(&memqlv1.MemqlClientMessage{}, &memqlv1.CreateBadgeMsg{BadgeId: "3", Label: "floor badge 3", OwnerUserId: "ada"})
		return out.lastSent().GetCreateBadgeResult(), err
	}
	end := func(s *streamSession, out *captureStream) (reply, error) {
		err := s.handleRevokeBadge(&memqlv1.MemqlClientMessage{}, &memqlv1.RevokeBadgeMsg{IdentityId: "floor"})
		return out.lastSent().GetRevokeBadgeResult(), err
	}
	for _, tc := range []struct {
		name, fails, code string
		call              func(*streamSession, *captureStream) (reply, error)
	}{
		{"the badges could not be read, registering", "query badgeByKeyHash(", "lookup_failed", register},
		{"the row was not written, registering", "mutation createBadgeIdentity(", "persist_failed", register},
		{"who owns the organization could not be read, registering for somebody else", "nothing else", "lookup_failed", registerForAnother},
		{"the badge could not be read, ending", "query badgeById(", "lookup_failed", end},
		{"the row was not written, ending", "mutation revokeBadgeIdentity(", "persist_failed", end},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, err := adminops.New(&adminops.Service{Engine: peopleEngine{oneBadgeEngine{fails: tc.fails}}, Audit: discardIdentityAudit{}})
			require.NoError(t, err)
			logger, stream := slog.New(slog.DiscardHandler), newCaptureStream(t)
			session := &streamSession{service: &service{identityAdminHandler: svc, logger: logger}, stream: stream, logger: logger,
				access: &auth.AccessContext{UserId: "v1:identity:user:wes", Role: auth.RoleWriter}, accessLoaded: true}
			got, err := tc.call(session, stream)
			require.NoError(t, err)
			require.False(t, got.GetSuccess())
			require.Equal(t, tc.code, got.GetErrorCode())
			require.Equal(t, publicerror.Message, got.GetErrorMessage())
			require.NotEmpty(t, got.GetErrorId())
		})
	}
}
