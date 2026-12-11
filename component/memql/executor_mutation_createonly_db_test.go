package memql

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// executor_mutation_createonly_db_test.go is the real-engine guard for
// @createOnly: a stageOutboundRequest re-fire must not reset the delivery
// lifecycle of a row the outbound worker already owns.
//
// A caller of stageOutboundRequest derives requestId deterministically (a
// hash over a key of its own) when it wants staging idempotency, so a re-fire
// re-targets the SAME v1:platform:outboundRequest row. The mutation writes
// status="pending" + attempts=0 in its insert block, and without @createOnly
// the engine read-merge would let those overwrite the stored values on a
// re-stage -- so a re-fire while the triggering row is still at the same stage
// would reset an already-sent (or in-flight) row back to pending and the
// worker would redeliver.
//
// @createOnly("status", "attempts") drops those fields from the delta on the
// read-merge path, so a re-stage preserves the worker-owned lifecycle while
// still refreshing the deliverable content.
//
// This boots a REAL engine against a REAL Postgres (the same New + Init path a
// node runs at boot), so it exercises the actual DSL-loaded mutation + the
// executeWrite read-merge, not a hand-built payload. Postgres-gated: skips
// when no DB is reachable, exactly like executor_mutation_readmerge_db_test.go.

func TestCreateOnly_ReStageDoesNotResetWorkerOwnedStatus(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	// Staging runs from an automation, under its trusted server origin.
	ctx = auth.ContextWithInternalOrigin(ctx)

	const conceptName = "v1:platform:outboundRequest"
	reqId := "co-" + uniqueSuffix("restage")

	// 1. An automation stages the outbound request (birth): status seeds to
	//    pending, attempts to 0.
	canonicalId := runMutation(t, ctx, eng, "stageOutboundRequest", map[string]any{
		"requestId":   reqId,
		"medium":      "webhook",
		"target":      "https://hook.example/restage",
		"body":        "body-v1",
		"dedupeKey":   "co:label:" + reqId,
		"requestedBy": "test:createonly",
	})

	staged := latestPayload(t, ctx, db, conceptName, canonicalId)
	require.Equal(t, "pending", staged["status"], "fresh stage seeds status=pending")
	require.Equal(t, float64(0), staged["attempts"], "fresh stage seeds attempts=0")

	// 2. The outbound worker claims and delivers it: status -> sent,
	//    attempts -> 1, sentAt stamped. (Its own update{} mutation, which
	//    legitimately writes status -- @createOnly is mutation-scoped to
	//    stageOutboundRequest, so this path is unaffected.)
	runMutation(t, ctx, eng, "updateOutboundRequestStatus", map[string]any{
		"requestId": reqId,
		"status":    "sent",
		"attempts":  1,
		"sentAt":    "2026-01-02T03:04:05Z",
		"lastError": "",
	})

	delivered := latestPayload(t, ctx, db, conceptName, canonicalId)
	require.Equal(t, "sent", delivered["status"])
	require.Equal(t, float64(1), delivered["attempts"])

	// 3. The automation re-fires (an updated trigger fires on ANY field
	//    change) and re-stages the SAME requestId with refreshed content.
	//    WITHOUT @createOnly this resets status->pending and the worker
	//    redelivers. WITH @createOnly the worker-owned lifecycle is preserved
	//    and only the content is refreshed.
	runMutation(t, ctx, eng, "stageOutboundRequest", map[string]any{
		"requestId":   reqId,
		"medium":      "webhook",
		"target":      "https://hook.example/restage",
		"body":        "body-v2",
		"dedupeKey":   "co:label:" + reqId,
		"requestedBy": "test:createonly",
	})

	afterRestage := latestPayload(t, ctx, db, conceptName, canonicalId)
	require.Equal(t, "sent", afterRestage["status"],
		"a re-stage must NOT reset an already-sent row to pending (@createOnly status)")
	require.Equal(t, float64(1), afterRestage["attempts"],
		"a re-stage must NOT reset attempts (@createOnly attempts)")
	require.Equal(t, "2026-01-02T03:04:05Z", afterRestage["sentAt"],
		"sentAt (worker-owned, never written by stageOutboundRequest) survives the read-merge")
	require.Equal(t, "body-v2", afterRestage["body"],
		"non-createOnly content still refreshes on re-stage (not a blind create-if-absent)")
}

// TestCreateOnly_InboundReStageKeepsTheProductsHandlingState:
// stageInboundRequest's @createOnly names the fields its insert writes that a
// later write of the same delivery must not replace: the status, the
// receiver's own stamps, and the body. It does not name processedAt or
// lastError: its insert never writes them, the read-merge keeps them on a
// re-stage with or without the annotation, and the load refuses an annotation
// that names a field the insert never writes (write_annotation_unwritten_field).
// This is the real-Postgres proof that leaving them out loses nothing: a
// redelivery of the same event re-stages onto the same row and keeps the
// product's whole handling state -- status, processedAt and lastError -- while
// the accepted fields that are not create-only refresh.
//
// THE BODY IS ONE OF THE KEPT ONES. A receiver names a delivery by its signed
// payload, so the same row carries the same body by definition, and the one
// row where a later write would differ is one whose body a privacy erasure
// blanked: writing it back would restore what was erased.
func TestCreateOnly_InboundReStageKeepsTheProductsHandlingState(t *testing.T) {
	eng, db, ctx := sharedReadMergeEngine(t)
	// stageInboundRequest is @serverOnly: the receiver stages under internal
	// origin, and so does this proof of its re-stage.
	ctx = auth.ContextWithInternalOrigin(ctx)

	const conceptName = "v1:platform:inboundRequest"
	reqId := "in-" + uniqueSuffix("restage")
	stage := func(body, contentType string) string {
		return runMutation(t, ctx, eng, "stageInboundRequest", map[string]any{
			"requestId":         reqId,
			"source":            "acme",
			"medium":            "webhook",
			"body":              body,
			"contentType":       contentType,
			"dedupeKey":         "in:" + reqId,
			"signatureVerified": true,
			"receivedAt":        "2026-01-02T03:04:05Z",
		})
	}

	canonicalId := stage(`{"a":1}`, "application/json")
	require.Equal(t, "received", latestPayload(t, ctx, db, conceptName, canonicalId)["status"], "a fresh stage is received")

	// The product works the row and records how it went.
	runMutation(t, ctx, eng, "updateInboundRequestStatus", map[string]any{
		"requestId":   reqId,
		"status":      "failed",
		"lastError":   "downstream refused",
		"processedAt": "2026-01-02T04:00:00Z",
	})

	// The sender redelivers the same event. No receiver would hand this row a
	// different body (the row is named by the payload); it is given one here to
	// show which of the accepted fields a later write replaces.
	stage(`{"a":1,"redelivered":true}`, "application/json; charset=utf-8")

	row := latestPayload(t, ctx, db, conceptName, canonicalId)
	require.Equal(t, "failed", row["status"], "@createOnly keeps the product's status")
	require.Equal(t, "downstream refused", row["lastError"], "the read-merge keeps a field the insert never writes")
	require.Equal(t, "2026-01-02T04:00:00Z", row["processedAt"], "the read-merge keeps a field the insert never writes")
	require.Equal(t, `{"a":1}`, row["body"], "@createOnly keeps the body the delivery was staged with")
	require.Equal(t, "application/json; charset=utf-8", row["contentType"], "the accepted fields that are not create-only refresh")
}
