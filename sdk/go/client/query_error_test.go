package client

// At the Go SDK: a node answers a failed query with its code, a code
// from a fixed vocabulary where one applies, the fixed message and the
// reference of the line on its log that says what went wrong. The SDK keeps all
// four: a *QueryError, which errors.As finds and whose text names the codes and
// the reference a person quotes to whoever runs the node.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

const (
	nodeMessage   = "Something went wrong. Contact an administrator with this reference."
	nodeReference = "ERR-00112233445566778899aabbccddeeff"
)

// answerWith runs call against a dispatcher whose node answers the one message
// call sends with reply, and returns call's error.
func answerWith(t *testing.T, reply func(sent *memqlv1.MemqlClientMessage) *memqlv1.MemqlServerMessage, call func(context.Context, *Dispatcher) error) error {
	t.Helper()
	stream := newMockStream()
	d := NewDispatcher(stream, nil)
	go d.Run()
	t.Cleanup(d.Stop)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- call(ctx, d) }()
	select {
	case sent := <-stream.sendCh:
		stream.recvCh <- reply(sent)
	case <-ctx.Done():
		t.Fatal("nothing was sent")
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		t.Fatal("the call did not finish")
		return nil
	}
}

func queryErrorReply(sent *memqlv1.MemqlClientMessage) *memqlv1.MemqlServerMessage {
	return &memqlv1.MemqlServerMessage{CorrelateTo: sent.GetMessageId(), Payload: &memqlv1.MemqlServerMessage_QueryError{QueryError: &memqlv1.QueryErrorMsg{
		Error: &memqlv1.QueryError{
			Code:     "PermissionDenied",
			Message:  nodeMessage,
			Metadata: map[string]string{"errorId": nodeReference, "code": "capability_not_held"},
		},
	}}}
}

func TestAQueryErrorKeepsItsCodesAndItsReference(t *testing.T) {
	calls := map[string]func(context.Context, *Dispatcher) error{
		"a named query": func(ctx context.Context, d *Dispatcher) error {
			_, err := NewQueryClient(d).GlobalVariable(ctx, GlobalVariableArgs{Name: "TEST_OPTIONAL_VARIABLE"})
			return err
		},
		"my access": func(ctx context.Context, d *Dispatcher) error {
			_, err := NewQueryClient(d).GetMyAccess(ctx)
			return err
		},
		"a page": func(ctx context.Context, d *Dispatcher) error {
			_, err := NewQueryClient(d).ExecutePaginated(ctx, "q", "")
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err := answerWith(t, queryErrorReply, call)
			var refused *QueryError
			require.True(t, errors.As(err, &refused), "%T %v is not a *QueryError", err, err)
			require.Equal(t, "PermissionDenied", refused.Code)
			require.Equal(t, "capability_not_held", refused.ProtocolCode)
			require.Equal(t, nodeReference, refused.Reference)
			require.Equal(t, nodeMessage, refused.Message)
			for _, part := range []string{"PermissionDenied", "capability_not_held", nodeReference, nodeMessage} {
				require.Contains(t, err.Error(), part)
			}
		})
	}
}

// A QueryError without a protocol code or a reference -- an older node -- still
// reads: its code and its message.
func TestAQueryErrorWithoutAReferenceStillReads(t *testing.T) {
	err := answerWith(t, func(sent *memqlv1.MemqlClientMessage) *memqlv1.MemqlServerMessage {
		return &memqlv1.MemqlServerMessage{CorrelateTo: sent.GetMessageId(), Payload: &memqlv1.MemqlServerMessage_QueryError{QueryError: &memqlv1.QueryErrorMsg{
			Error: &memqlv1.QueryError{Code: "InvalidArgument", Message: "query cannot be empty"},
		}}}
	}, func(ctx context.Context, d *Dispatcher) error {
		_, err := NewQueryClient(d).ExecutePaginated(ctx, "q", "")
		return err
	})
	var refused *QueryError
	require.True(t, errors.As(err, &refused))
	require.Equal(t, "InvalidArgument", refused.Code)
	require.Empty(t, refused.ProtocolCode)
	require.Empty(t, refused.Reference)
	require.NotContains(t, err.Error(), "reference")
	require.Contains(t, err.Error(), "query cannot be empty")
}

// A rotation the node refused names the reference of its log line.
func TestARefusedRotationNamesItsReference(t *testing.T) {
	err := answerWith(t, func(sent *memqlv1.MemqlClientMessage) *memqlv1.MemqlServerMessage {
		return &memqlv1.MemqlServerMessage{CorrelateTo: sent.GetMessageId(), Payload: &memqlv1.MemqlServerMessage_RotateAuthResult{
			RotateAuthResult: &memqlv1.RotateAuthResult{Ok: false, Error: "invalid_token", ErrorDescription: nodeMessage, ErrorId: nodeReference},
		}}
	}, func(ctx context.Context, d *Dispatcher) error {
		return d.RotateAuth(ctx, "a-token")
	})
	require.ErrorIs(t, err, ErrRotateAuthRejected)
	require.Contains(t, err.Error(), "invalid_token")
	require.True(t, strings.HasSuffix(err.Error(), "(reference "+nodeReference+")"), "%q", err.Error())
}

// A standing read the node refused keeps the reference of the node's line.
func TestAStandingRefusalKeepsTheNodesReference(t *testing.T) {
	node, _ := standingNode(t, http.StatusServiceUnavailable,
		`{"success":false,"errorCode":"session_check_unavailable","error":"`+nodeMessage+`","errorId":"`+nodeReference+`"}`)
	_, err := ReadStanding(context.Background(), nil, node.URL, "access-1")
	var refused *StandingError
	require.True(t, errors.As(err, &refused), "%v", err)
	require.Equal(t, "session_check_unavailable", refused.Code)
	require.Equal(t, nodeMessage, refused.Message)
	require.Equal(t, nodeReference, refused.Reference)
	require.Contains(t, err.Error(), nodeReference)
}
