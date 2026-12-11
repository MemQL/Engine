package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/MemQL/Engine/component/bus"
	busv1 "github.com/MemQL/Engine/component/bus/gen"
	"google.golang.org/protobuf/types/known/structpb"
)

// SetWiring configures the bus wiring for channel-based communication.
// When set, the engine starts a goroutine that reads from EngineRequests
// and dispatches to the appropriate handler.
func (e *MemQLEngine) SetWiring(w *bus.Wiring) {
	e.wiring = w
}

// runBus reads from the EngineRequests channel and dispatches requests
// to the appropriate engine method. Runs as a goroutine alongside the
// main lifecycle run loop.
func (e *MemQLEngine) runBus(ctx context.Context) {
	if e.wiring == nil {
		return
	}

	e.Logger.Info("engine bus handler started")
	defer e.Logger.Info("engine bus handler stopped")

	for {
		select {
		case <-ctx.Done():
			return
		case req, ok := <-e.wiring.EngineRequests.C:
			if !ok {
				return
			}
			e.handleBusRequest(ctx, req)
		}
	}
}

// handleBusRequest dispatches a single bus request to the appropriate handler.
func (e *MemQLEngine) handleBusRequest(ctx context.Context, req bus.Request) {
	if req.Msg == nil {
		return
	}

	// Use the correlation ID for request-scoped logging
	correlationId := req.Msg.CorrelationId

	switch req.Msg.Payload.(type) {
	case *busv1.InternalMessage_EngineExecute:
		e.handleExecuteRequest(ctx, req, correlationId)
	default:
		resp := bus.NewCorrelatedMessage(req.Msg)
		resp.Payload = &busv1.InternalMessage_EngineExecuteResponse{
			EngineExecuteResponse: &busv1.EngineExecuteResponse{
				Success: false,
				Error:   "unknown engine request type",
			},
		}
		req.Reply(resp)
	}
}

// handleExecuteRequest processes an EngineExecuteRequest.
func (e *MemQLEngine) handleExecuteRequest(ctx context.Context, req bus.Request, correlationId string) {
	execReq := req.Msg.GetEngineExecute()
	startTime := time.Now()

	result, err := e.Execute(ctx, execReq.Query)

	resp := bus.NewCorrelatedMessage(req.Msg)
	if err != nil {
		// Queries can contain credentials or ephemeral captions, and parser
		// errors can repeat those literals. Keep correlation and failure type
		// for diagnosis without copying private request content into logs.
		e.Logger.Error("bus execute failed",
			"correlation_id", correlationId,
			"query_bytes", len(execReq.Query),
			"error_type", fmt.Sprintf("%T", err),
		)
		resp.Payload = &busv1.InternalMessage_EngineExecuteResponse{
			EngineExecuteResponse: &busv1.EngineExecuteResponse{
				Success: false,
				Error:   err.Error(),
				TookMs:  time.Since(startTime).Milliseconds(),
			},
		}
		req.Reply(resp)
		return
	}

	// Serialize the result to protobuf Value
	resultValue, err := marshalExecuteResult(result)
	if err != nil {
		e.Logger.Error("bus execute result marshal failed",
			"correlation_id", correlationId,
			"error", err,
		)
		resp.Payload = &busv1.InternalMessage_EngineExecuteResponse{
			EngineExecuteResponse: &busv1.EngineExecuteResponse{
				Success: false,
				Error:   "failed to marshal result: " + err.Error(),
				TookMs:  time.Since(startTime).Milliseconds(),
			},
		}
		req.Reply(resp)
		return
	}

	resp.Payload = &busv1.InternalMessage_EngineExecuteResponse{
		EngineExecuteResponse: &busv1.EngineExecuteResponse{
			Success: true,
			Result:  resultValue,
			TookMs:  time.Since(startTime).Milliseconds(),
		},
	}
	req.Reply(resp)
}

// marshalExecuteResult converts an ExecuteResult to a protobuf Value.
func marshalExecuteResult(result *ExecuteResult) (*structpb.Value, error) {
	if result == nil {
		return structpb.NewNullValue(), nil
	}

	// Convert result to a JSON-friendly map and then to structpb.Value
	resultMap := make(map[string]any)

	if result.Bundle != nil {
		resultMap["bundle"] = result.Bundle
	}
	if result.Meta != nil {
		resultMap["meta"] = map[string]any{
			"count":   result.Meta.Count,
			"tookMs":  result.Meta.TookMs,
			"version": result.Meta.Version,
		}
	}

	// Use JSON as intermediary for complex struct conversion
	jsonBytes, err := json.Marshal(resultMap)
	if err != nil {
		return nil, err
	}

	var generic any
	if err := json.Unmarshal(jsonBytes, &generic); err != nil {
		return nil, err
	}

	return structpb.NewValue(generic)
}
