package adminops

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// THE ENGINE ASKS ONCE MORE WHEN A WAY IN IS STORED, because its person may have become an
// owner meanwhile (component/memql's ContextWithWayInFence). These tests hold its answer fixed,
// and say what whoever asked is told. The same with a database and a handover at that moment is
// component/grpc/way_in_during_handover_db_test.go.

// refusesTo is an engine that answers one statement with an error. The person has a recovery key
// already, which a new one takes the place of.
type refusesTo struct {
	*rankGuardEngine
	statement string
	with      error
}

func (e refusesTo) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	switch {
	case strings.HasPrefix(q, "mutation "+e.statement+"("):
		return nil, fmt.Errorf("a store: %w", e.with)
	case strings.HasPrefix(q, "query activeRecoveryKeys("):
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{
			Id:      "v1:identity:identity:their-own",
			Payload: &structpb.Struct{Fields: map[string]*structpb.Value{"active": structpb.NewBoolValue(true)}},
		}}}}, nil
	}
	return e.rankGuardEngine.Execute(ctx, q)
}

// notRead is the engine's answer when it could not read who the owners are.
var notRead = &memqlengine.BuiltinRefusal{Status: CodeUnavailable, Code: memqlengine.CodeOwnerUnread, Sentence: "dial tcp 10.0.0.1:5432"}

func TestAWayInThatTheEngineDoesNotStoreIsNotHandedOut(t *testing.T) {
	for name, storedBy := range map[string]string{
		"issue_enrolment_link": "createEnrolmentToken", "rotate_recovery_key": "createRecoveryKeyIdentity", badgeForThem: "createBadgeIdentity",
	} {
		way := waysIn[slices.IndexFunc(waysIn, func(way struct {
			name   string
			action string
			call   func(*Service, context.Context) Result
		}) bool {
			return way.name == name
		})]
		for answer, is := range map[string]struct {
			with          error
			code          int32
			reason, tells string
			outcome       identity.AuditOutcome
		}{
			"they became an owner": {memqlengine.ErrBecameOwner, CodePermissionDenied, "became_owner",
				"identity admin: that person is an owner by now, and only the Instance Owner can do this for them", identity.AuditOutcomeBlocked},
			"nobody could say": {notRead, CodeUnavailable, "owner_unreadable",
				"identity admin: whether that person is an owner by now could not be read just now; try again", identity.AuditOutcomeFailure},
		} {
			t.Run(name+"/"+answer, func(t *testing.T) {
				svc, eng, audit := clientGuardService(t, clientAnswers{})
				svc.Engine = refusesTo{eng, storedBy, is.with}

				res := way.call(svc, ctxAs(auth.RoleAdmin))

				require.Equal(t, []any{is.code, is.reason, is.tells}, []any{res.Code, res.Reason, res.ErrorMessage})
				requireNothingIssued(t, res, eng.writes, audit, way.action, is.reason, is.outcome)
			})
		}
	}
}

// Of a recovery key more is written after it is stored. A handover in between ends the new one
// and leaves the person their own, so nothing more is written and nothing is shown. While
// nobody can say, the new one may be good, and whoever asked for it gets it once it is claimed.
func TestARecoveryKeyThatAHandoverEndedIsNotShown(t *testing.T) {
	for _, is := range []struct {
		statement string
		with      *memqlengine.BuiltinRefusal
		writes    int
		shown     bool
	}{
		{"claimRecoveryKey", memqlengine.ErrBecameOwner, 1, false},
		{"claimRecoveryKey", notRead, 1, false},
		{"deactivateRecoveryKey", memqlengine.ErrBecameOwner, 2, false},
		{"deactivateRecoveryKey", notRead, 2, true},
	} {
		t.Run(is.statement+"/"+is.with.Code, func(t *testing.T) {
			svc, eng, audit := clientGuardService(t, clientAnswers{})
			svc.Engine = refusesTo{eng, is.statement, is.with}

			res := svc.RotateRecoveryKey(ctxAs(auth.RoleAdmin), "v1:identity:user:target")

			require.Equal(t, []any{false, is.with.Status, is.with.Code}, []any{res.OK, res.Code, res.Reason}, res.ErrorMessage)
			require.Equal(t, is.shown, res.RecoveryKey != "")
			require.Len(t, eng.writes, is.writes)
			require.Len(t, audit.events, 1)
		})
	}
}
