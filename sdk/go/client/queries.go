package client

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"google.golang.org/protobuf/encoding/protojson"
)

// QueryError is a request the node answered with an error. What went wrong is
// on the node's own log, on the line under Reference; the answer says what kind
// of failure it was and how to find that line.
type QueryError struct {
	// Code is the gRPC code's name, such as PermissionDenied or
	// InvalidArgument.
	Code string
	// ProtocolCode is the failure's code from a fixed vocabulary, such as
	// capability_not_held, SYNTAX_ERROR or REQUEST_TOO_LARGE; empty when none
	// applies.
	ProtocolCode string
	// Reference is the node's reference for the failure: ERR- and 32 hex
	// digits. A person quotes it to whoever runs the node. Empty from a node
	// that gives none.
	Reference string
	// Message is what the node said: its fixed public message.
	Message string

	// op is what the SDK was doing, which the error's text starts with.
	op string
}

func (e *QueryError) Error() string {
	var b strings.Builder
	b.WriteString(e.op)
	b.WriteString(": ")
	b.WriteString(e.Code)
	if e.ProtocolCode != "" {
		b.WriteString(" ")
		b.WriteString(e.ProtocolCode)
	}
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	if e.Reference != "" {
		b.WriteString(" (reference ")
		b.WriteString(e.Reference)
		b.WriteString(")")
	}
	return b.String()
}

// queryErrorFrom is the *QueryError for a QueryError the node sent, op naming
// what the SDK was doing.
func queryErrorFrom(op string, msg *memqlv1.QueryErrorMsg) *QueryError {
	wire := msg.GetError()
	return &QueryError{
		Code:         wire.GetCode(),
		ProtocolCode: wire.GetMetadata()["code"],
		Reference:    wire.GetMetadata()["errorId"],
		Message:      wire.GetMessage(),
		op:           op,
	}
}

// QueryClient provides convenience methods for MemQL query operations over gRPC.
type QueryClient struct {
	dispatcher *Dispatcher
}

// NewQueryClient creates a client that executes MemQL queries via the dispatcher.
func NewQueryClient(dispatcher *Dispatcher) *QueryClient {
	return &QueryClient{dispatcher: dispatcher}
}

// executeRaw runs a MemQL query string and returns the protojson-decoded
// result. UNEXPORTED on purpose: consumers must go through the generated
// typed methods. The named-primitive contract forbids inlining raw DSL
// strings in client code. Raw concept queries reach past the
// contract and break when the engine evolves its internal projection
// shapes (see memql-cockpit#49).
//
// Internal use only -- the generated typed methods dispatch through
// executeNamed (support.go) which wraps this in a *Result envelope.
func (qc *QueryClient) executeRaw(ctx context.Context, query string) (any, error) {
	msg := &memqlv1.MemqlClientMessage{
		Payload: &memqlv1.MemqlClientMessage_ExecuteQuery{
			ExecuteQuery: &memqlv1.ExecuteQueryMsg{
				Query: query,
			},
		},
	}

	resp, err := qc.dispatcher.SendAndWait(ctx, msg)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}

	// Check for error response.
	if qErr := resp.GetQueryError(); qErr != nil {
		return nil, queryErrorFrom("query error", qErr)
	}

	// Extract result.
	result := resp.GetQueryResult()
	if result == nil {
		return nil, nil
	}

	// Convert protobuf Result to a Go map.
	if result.GetResult() != nil {
		jsonBytes, err := protojson.Marshal(result.GetResult())
		if err != nil {
			return nil, fmt.Errorf("marshal result: %w", err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(jsonBytes, &parsed); err != nil {
			return nil, fmt.Errorf("parse result JSON: %w", err)
		}
		// Protojson omits empty repeated fields. A verified Result with no
		// nodes or data would otherwise look like a flat row ({} or only
		// metadata) to Rows(). Preserve its zero-row meaning here, where the
		// protobuf envelope is known; data:[{}] and ordinary flat rows remain
		// real rows, and metadata stays available through Raw().
		wire := result.GetResult()
		if len(wire.GetData()) == 0 && len(wire.GetBundle().GetNodes()) == 0 {
			parsed["data"] = []any{}
		}
		return parsed, nil
	}

	return nil, nil
}

// ListConcepts fetches the concept registry from the connected node.
// Returns SDK-owned Concept values; the wire-level memqlv1.ConceptInfo
// stays inside the SDK.
func (qc *QueryClient) ListConcepts(ctx context.Context) ([]Concept, error) {
	msg := &memqlv1.MemqlClientMessage{
		Payload: &memqlv1.MemqlClientMessage_ConceptsList{
			ConceptsList: &memqlv1.ConceptsListMsg{},
		},
	}

	resp, err := qc.dispatcher.SendAndWait(ctx, msg)
	if err != nil {
		return nil, fmt.Errorf("list concepts: %w", err)
	}

	result := resp.GetConceptsListResult()
	if result == nil {
		return nil, nil
	}

	return conceptsFromProto(result.GetConcepts()), nil
}

// GetMyAccess fetches the caller's own access record: their role and the
// accounts they reach. Backs the Cockpit Settings tab's "My Access"
// section.
//
// The server derives the result from the AccessContext attached to the
// stream; the caller never gets another user's access through this RPC.
//
// Returns an SDK-owned AccessSummary; the wire-level
// memqlv1.MyAccessResult stays inside the SDK.
func (qc *QueryClient) GetMyAccess(ctx context.Context) (*AccessSummary, error) {
	msg := &memqlv1.MemqlClientMessage{
		Payload: &memqlv1.MemqlClientMessage_MyAccess{
			MyAccess: &memqlv1.MyAccessMsg{},
		},
	}

	resp, err := qc.dispatcher.SendAndWait(ctx, msg)
	if err != nil {
		return nil, fmt.Errorf("my access: %w", err)
	}

	if qErr := resp.GetQueryError(); qErr != nil {
		return nil, queryErrorFrom("my access", qErr)
	}

	return accessSummaryFromProto(resp.GetMyAccessResult()), nil
}
