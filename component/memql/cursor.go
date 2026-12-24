package memql

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// Keyset (cursor) pagination — the engine's runtime continuation primitive.
//
// Authors keep declaring `sort` + `paginate <pageSize>`; the engine emits a
// `nextCursor` on a full page and accepts an inbound cursor to continue. The
// cursor is opaque to clients: a base64url-encoded JSON envelope carrying the
// keyset position of the last row on the previous page plus
// a short hash of the query's sort signature. A cursor minted under one `sort`
// replayed against a different ordering is rejected with a typed error
// (ErrCursorSortMismatch) rather than silently returning a wrong page.
//
// This is a RUNTIME mechanism, not authored DSL: there is no new grammar. The
// inbound cursor rides the gRPC ExecuteQueryMsg.cursor field (and the WS
// bridge that tunnels to it), is threaded onto the context by the handler, and
// the engine lifts it onto plan.After before execution.
//
// WHOSE IT IS. A cursor is for the one statement that it comes with, and the
// position in it for the one scan that finds that statement's rows. What is read on
// the way to them is another read, and what a builtin, a logic or a rule finds there
// can decide who may do what: it begins at the front (contextOfStatement,
// contextOfAnotherRead). Whoever wants a list of their own read on sets the cursor
// for that one call.

// ErrCursorMalformed is returned when an inbound cursor cannot be decoded.
var ErrCursorMalformed = errors.New("pagination cursor is malformed")

// ErrCursorSortMismatch is returned when an inbound cursor was minted under a
// different sort ordering than the query it is being replayed against. The
// keyset position is only meaningful under the ordering it was produced for, so
// continuing would silently skip or duplicate rows; we reject instead.
var ErrCursorSortMismatch = errors.New("pagination cursor does not match the query sort order")

// cursorVersion tags the intrinsic envelope. Schema-bound text payload sorts
// use the value-key codec in payload_cursor.go (version 2).
const cursorVersion = 1

// cursorPayload is the decoded shape of an opaque pagination cursor. It carries
// the keyset position of the last row returned on the prior page plus a sort
// signature guard. Field names are short because the JSON is base64url-encoded
// into an opaque token; they are never seen by clients.
type cursorPayload struct {
	V         int    `json:"v"` // codec version
	CreatedAt int64  `json:"t"` // last row createdAt, unix nanoseconds (UTC)
	ID        string `json:"i"` // last row id (tie-breaker)
	Sig       string `json:"s"` // sort-signature guard (hex, truncated sha256)
}

// keysetPosition is the resolved, validated continuation point handed to the
// executor. It is request-scoped and rides the context alongside the cursor.
type keysetPosition struct {
	createdAt time.Time
	id        string
	values    []*string
}

// sortSignatureHash returns the short guard hash stored in a cursor for the
// given sort signature. Truncated sha256 is plenty to detect an ordering change
// (this guards correctness, not authenticity).
func sortSignatureHash(signature string) string {
	sum := sha256.Sum256([]byte(signature))
	return hex.EncodeToString(sum[:8])
}

// encodeCursor produces the opaque continuation token for the last row of a
// full page, bound to the query's sort signature.
func encodeCursor(last memorynodes.MemoryNode, sortSignature string) (string, error) {
	id := strings.TrimSpace(last.ID)
	if id == "" {
		return "", fmt.Errorf("cannot encode cursor: last row has no id")
	}
	payload := cursorPayload{
		V:         cursorVersion,
		CreatedAt: last.CreatedAt.UTC().UnixNano(),
		ID:        id,
		Sig:       sortSignatureHash(sortSignature),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode cursor: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// decodeCursor parses an inbound opaque cursor and validates it against the
// query's sort signature. A mismatch yields ErrCursorSortMismatch; an
// undecodable token yields ErrCursorMalformed.
func decodeCursor(token, sortSignature string) (keysetPosition, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return keysetPosition{}, ErrCursorMalformed
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return keysetPosition{}, fmt.Errorf("%w: %v", ErrCursorMalformed, err)
	}
	var payload cursorPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return keysetPosition{}, fmt.Errorf("%w: %v", ErrCursorMalformed, err)
	}
	if payload.V != cursorVersion {
		return keysetPosition{}, fmt.Errorf("%w: unsupported cursor version %d", ErrCursorMalformed, payload.V)
	}
	if strings.TrimSpace(payload.ID) == "" {
		return keysetPosition{}, fmt.Errorf("%w: cursor missing id", ErrCursorMalformed)
	}
	if payload.Sig != sortSignatureHash(sortSignature) {
		return keysetPosition{}, ErrCursorSortMismatch
	}
	return keysetPosition{
		createdAt: time.Unix(0, payload.CreatedAt).UTC(),
		id:        strings.TrimSpace(payload.ID),
	}, nil
}

// --- request-scoped plumbing ---------------------------------------------

type inboundCursorKey struct{}
type keysetPositionKey struct{}

// ContextWithCursor threads an opaque inbound pagination cursor onto the context
// of the one statement that is executed under it. The engine takes it off again and
// lifts it onto that statement's plan.After, so no call made on the way inherits it.
// An empty cursor asks for the first page.
func ContextWithCursor(ctx context.Context, cursor string) context.Context {
	return context.WithValue(ctx, inboundCursorKey{}, strings.TrimSpace(cursor))
}

// cursorFromContext returns the inbound cursor of the statement about to run.
func cursorFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(inboundCursorKey{}).(string); ok {
		return v
	}
	return ""
}

// contextOfStatement is the context that a statement runs under, and the cursor that
// came with it. A statement can be made on the way of another, by a builtin or by a
// logic. What that one was asked for is about its own rows and not about these: where
// they go on, how they are ordered, how many there are.
func contextOfStatement(ctx context.Context) (context.Context, string) {
	cursor := cursorFromContext(ctx)
	if cursor != "" {
		ctx = ContextWithCursor(ctx, "")
	}
	if ctx.Value(countCompletenessKey{}) != nil {
		ctx = context.WithValue(ctx, countCompletenessKey{}, nil)
	}
	return contextOfAnotherRead(ctx), cursor
}

// contextOfAnotherRead is the context of a read whose rows are not the statement's: it
// has no place among those, and their order says nothing about it.
func contextOfAnotherRead(ctx context.Context) context.Context {
	if asksWhoMade(ctx) {
		ctx = context.WithValue(ctx, asksWhoMadeKey{}, nil)
	}
	return contextWithoutKeyset(ctx)
}

// contextWithKeyset stashes the resolved keyset position so the deep executor
// path (executeCombinedFilterQuery) can push the keyset predicate into SQL
// without threading a new parameter through every intermediate call. It is the
// context of the read of the statement's root, and of nothing else.
func contextWithKeyset(ctx context.Context, pos keysetPosition) context.Context {
	return context.WithValue(ctx, keysetPositionKey{}, pos)
}

// contextWithoutKeyset is the context of a read that begins at the front.
func contextWithoutKeyset(ctx context.Context) context.Context {
	if _, placed := keysetFromContext(ctx); !placed {
		return ctx
	}
	return context.WithValue(ctx, keysetPositionKey{}, nil)
}

// keysetFromContext returns the resolved keyset position, if any.
func keysetFromContext(ctx context.Context) (keysetPosition, bool) {
	if ctx == nil {
		return keysetPosition{}, false
	}
	pos, ok := ctx.Value(keysetPositionKey{}).(keysetPosition)
	return pos, ok
}

// keysetWhere returns the SQL predicate + args that continue a keyset scan from
// pos under the engine's universal (createdAt, id) tie-break ordering.
//
// compileSortFields always appends `createdAt DESC, id ASC` as deterministic
// tie-breakers, so the continuation predicate against the last row is:
//
//	(createdAt < ?) OR (createdAt = ? AND id > ?)
//
// for the default/desc ordering. When the leading declared sort is `createdAt
// asc`, the comparison flips to `>`. Schema-bound text payload sorts use
// payloadKeysetWhere instead; unsupported full-scan sorts emit no cursor.
func keysetWhere(pos keysetPosition, createdAtDesc bool) (string, []any) {
	if createdAtDesc {
		return `("createdAt" < ? OR ("createdAt" = ? AND id > ?))`,
			[]any{pos.createdAt, pos.createdAt, pos.id}
	}
	return `("createdAt" > ? OR ("createdAt" = ? AND id > ?))`,
		[]any{pos.createdAt, pos.createdAt, pos.id}
}

// keysetEligibleSort reports whether the compiled sort can use the SQL keyset
// push-down: either the intrinsic (createdAt, id) codec or a schema-bound
// text payload codec. Unbound and unsupported payload sorts retain the
// existing full in-memory scan and cannot emit a continuation.
//
// It also returns whether the leading createdAt ordering is descending, which
// keysetWhere needs to pick the comparison direction.
func keysetEligibleSort(sorter *compiledSort) (eligible bool, createdAtDesc bool) {
	if sorter == nil {
		// nil sorter => default createdAt DESC, id ASC.
		return true, true
	}
	if sorter.payloadKeyset {
		return true, false
	}
	if sorter.needsFullScan() {
		return false, false
	}
	// The intrinsic codec has only timestamp and id values. Any other key must
	// have enabled the value-key codec above; accepting it just because a
	// timestamp leads the order would silently skip equal-timestamp rows.
	for _, field := range sorter.fields {
		if field.kind != sortFieldCreatedAt && field.kind != sortFieldId {
			return false, false
		}
	}
	// Find the effective leading createdAt direction. The compiled fields end
	// with the appended createdAt-desc / id-asc fallbacks; an author-declared
	// `sort createdAt asc` lands ahead of them.
	for _, f := range sorter.fields {
		if f.kind == sortFieldCreatedAt {
			return true, f.direction != SortDirectionAsc
		}
		// A leading non-createdAt intrinsic sort (e.g. createdBy) is not a pure
		// (createdAt, id) keyset; reject to avoid an incorrect predicate.
		if f.kind != sortFieldId {
			return false, false
		}
	}
	return true, true
}

// goesOnFromACursor reports whether a cursor leads from a page of this read to the
// next. The order has to take one, and one scan of the table has to have found the
// rows, since that scan alone goes on from a cursor (executeCombinedFilterQuery).
// ids() hands on the rows of its condition, which it reads the newest first, whatever
// order the statement asks for.
func (e *MemQLEngine) goesOnFromACursor(root ExpressionNode, sorter *compiledSort) bool {
	eligible, newestFirst := keysetEligibleSort(sorter)
	if ids, ok := root.(*RelationshipExpression); ok && ids.Function == RelIds && newestFirst {
		root = ids.Target
	}
	return eligible && e.readByOneScan(root)
}

// readByOneScan reports whether one scan of the table finds the rows of a condition.
// What a relation leads to and what a builtin hands back are read by themselves, and
// a condition that one of them is a part of is read in halves
// (evaluateExpressionSetWithContext).
func (e *MemQLEngine) readByOneScan(expr ExpressionNode) bool {
	switch node := expr.(type) {
	case *RelationshipExpression, *BuiltinFunctionExpression:
		return false
	case *LogicalExpression:
		return e.readByOneScan(node.Left) && e.readByOneScan(node.Right)
	case *SpecReferenceExpression:
		return e.readByOneScan(e.specBody(node.Name))
	default:
		return true
	}
}
