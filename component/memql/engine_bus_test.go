package memql

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	"github.com/MemQL/Engine/component/bus"
	busv1 "github.com/MemQL/Engine/component/bus/gen"
	"github.com/MemQL/Engine/core/component"
	"github.com/stretchr/testify/require"
)

func TestExecuteFailureDoesNotLogPrivateQueryPrefix(t *testing.T) {
	var log bytes.Buffer
	e := &MemQLEngine{Component: &component.Component{Logger: slog.New(slog.NewTextHandler(&log, nil))}}
	msg := bus.NewMessage()
	msg.Payload = &busv1.InternalMessage_EngineExecute{EngineExecute: &busv1.EngineExecuteRequest{Query: `builtin privateInput(event: {text: "private-spoken-content"})`}}
	req := bus.NewRequest(msg)
	e.handleExecuteRequest(context.Background(), req, "test-correlation")
	require.NotContains(t, log.String(), "private-spoken-content")
	require.NotContains(t, log.String(), "privateInput")
	require.Contains(t, log.String(), "test-correlation")
	require.Contains(t, log.String(), "query_bytes=")
	require.Contains(t, log.String(), "error_type=")
	reply := <-req.ReplyTo
	require.False(t, reply.GetEngineExecuteResponse().Success)
}

func TestMarshalExecuteResult(t *testing.T) {
	// Test nil result
	val, err := marshalExecuteResult(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val == nil {
		t.Error("expected non-nil value for nil result")
	}
}
