package memql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/language/ast"
	"github.com/MemQL/Engine/core/common"
)

func (e *MemQLEngine) executeMutation(ctx context.Context, mutation MutationNode) (*ExecuteResult, error) {
	var result *ExecuteResult
	var err error
	switch mutation.Kind {
	case ast.MutationKindUpdate:
		result, err = e.executeUpdate(ctx, mutation)
	case ast.MutationKindInsert, "":
		result, err = e.executeInsert(ctx, mutation)
	default:
		return nil, fmt.Errorf("unknown mutation kind %q", mutation.Kind)
	}
	if err != nil {
		return result, err
	}
	return e.asToldToItsWriter(ctx, mutation, result)
}

// writeMeta carries the read-merge bookkeeping executeWrite gathers for
// its callers -- specifically the data executeUpdate needs to publish the
// graph.node.updated transition event without re-reading the row.
type writeMeta struct {
	// priorExisted is true when a row already existed at the target id,
	// i.e. the write was an update (read-merge) rather than a create.
	priorExisted bool
	// priorStatus is the prior row's `status` field (empty when absent),
	// surfaced as the event's `oldStatus` so transition-only automations
	// can gate on a real state change.
	//
	// SECOND CONSUMER: the lifecycle guards read it too. They judge a
	// TRANSITION rather than a destination -- "archived from what" is the
	// whole rule -- and a guard reading only the merged payload could not see
	// the prior value at all. It also carries the append-only property of a
	// row whose terminal status is final: terminal means the PRIOR status was
	// terminal, so a delta that also rewrites status cannot launder that away.
	priorStatus string
	// finalPayloadJSON is the merged-and-written payload, marshalled for
	// the transition event's flattened-field shape.
	finalPayloadJSON string
	// conceptName is the canonical concept the row was written under.
	conceptName string
	// priorPredefined is the prior row's `predefined` flag (false when
	// absent), captured before the delta overwrites it so the RBAC
	// base-role immutability guard can reject a write that targets an
	// already-predefined role even if the caller tries to flip the flag
	// to false in the same delta.
	priorPredefined bool
	// priorUserRole is the prior row's v1:identity:user `role` (empty when
	// absent), captured before the delta overwrites it so the last-owner
	// deletion guard judges a PARTIAL update correctly.
	// `deleteUserHard` writes `active: false` and nothing else, so without
	// this the guard would see no role at all and pass every deletion.
	priorUserRole string
	// priorUserStands is the role that the prior row gives its person
	// (auth.StoredRoleInAnyState), for whoever compares the writer with them.
	priorUserStands auth.Role
	// priorUserAddress is the prior row's `primaryEmail`, captured for the same
	// reason: whether somebody else has an address is asked when a write puts it
	// on a person, and not at each edit of their row (server_written.go).
	priorUserAddress string
	// asksForDeletion is whether the write puts a request for the deletion of
	// their account on a person's row. It is read before the merge, after
	// which every edit of the row carries a stored request along.
	asksForDeletion bool
}

// eventVersionTime is a graph write event's `createdAt`: the time of the
// version the event announces, exactly as the row keeps it.
//
// A row's versions are told apart by createdAt -- the store is append-only and
// the latest version is the one with the greatest -- so a client folding
// events onto rows it read compares this against the createdAt a read
// returned. The bus delivers each event in its own goroutine, so events do not
// arrive in the order they were written, and a read can be answered after an
// event it is newer than: the comparison is how an older version is kept from
// rolling a newer one back. It holds only if both name the same instant, so
// this is the column's value, not the clock's: the column keeps microseconds
// and the write's clock may carry nanoseconds the insert truncated away. A
// time formatted to the second could not order two versions written in the
// same second.
func eventVersionTime(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
}

// executeUpdate runs the update() form: read the latest existing row by
// id, splat the partial payload on top, validate the merged result
// against the concept schema, persist the merged row, and additionally
// publish graph.node.updated so transition subscribers can distinguish a
// state change from a birth.
//
// The read-merge itself lives in executeWrite (the single write
// chokepoint shared with executeInsert), so update() and a
// partial insert() onto an existing id behave identically: omitted fields
// inherit from the persisted row. update()'s only extra contract is that
// the row MUST already exist (requirePrior=true); a missing row is an
// error pointing the caller at insert().
//
// On success, the new row appended to the time-series carries the merged
// payload; queries by id return it as the latest version.
func (e *MemQLEngine) executeUpdate(ctx context.Context, mutation MutationNode) (*ExecuteResult, error) {
	if e.concepts == nil {
		return nil, fmt.Errorf("concept registry is not initialized")
	}

	if strings.TrimSpace(mutation.Concept) == "" {
		return nil, fmt.Errorf("update() mutation must specify a concept")
	}
	if strings.TrimSpace(mutation.ID) == "" {
		return nil, fmt.Errorf("update() requires an explicit id; use insert() to create new rows")
	}
	if strings.TrimSpace(mutation.PayloadRaw) == "" {
		return nil, fmt.Errorf("update() mutation payload is required")
	}

	result, meta, err := e.writeHeld(ctx, mutation, true)
	if err != nil {
		return result, err
	}

	// MemQL is append-only: every successful write materialises as a new
	// row that fires graph.node.created via executeWrite. Most subscribers
	// want one or the other -- some automations fire on the FIRST insert
	// (kind + initial status), other handlers want only the state-transition
	// deltas (the same concept already exists; a subsequent write means
	// "moved to running / succeeded / failed"). Mixing both onto
	// graph.node.created would force subscribers to gate via a status filter
	// and hope the same status never recurs.
	//
	// So the update() path also publishes graph.node.updated.
	// Subscribers tracking transitions listen on .updated and skip the
	// noise of every initial creation; subscribers tracking births still
	// listen on .created. Both events carry the same payload so callers
	// can pick whichever signal fits their model.
	if result != nil && result.Bundle != nil && len(result.Bundle.Nodes) > 0 {
		updatedNode := result.Bundle.Nodes[0]
		// No `partition` dimension rides the event payload: storage does
		// not scope on partition, and the publish topic is concept-keyed.
		eventPayload := map[string]any{
			"id":       updatedNode.Id,
			"nodeId":   updatedNode.Id,
			"nodeType": updatedNode.Type,
		}
		// Flatten payload fields onto the event for direct filter access --
		// mirrors the executeWrite publish shape so subscribers can use the
		// same pattern across .created and .updated.
		var payloadMap map[string]any
		read := json.Unmarshal([]byte(meta.finalPayloadJSON), &payloadMap) == nil
		flattenOnto(eventPayload, payloadMap, meta.conceptName)
		if read {
			eventPayload["payload"] = payloadMap
		}
		// Surface the prior status as `oldStatus` (top-level, after the
		// flatten so the new payload can't clobber it). Only when present, to
		// keep the event additive for concepts without a status field. Lets
		// .updated subscribers detect a real state transition vs a no-op rewrite.
		if meta.priorStatus != "" {
			eventPayload["oldStatus"] = meta.priorStatus
		}
		// The version this write landed, by its own time -- the same field and
		// the same instant as the .created event of this write carries.
		// Without it a client could not tell this event from an
		// older one that arrived after it.
		if updatedNode.GetCreatedAt() != nil {
			eventPayload["createdAt"] = eventVersionTime(updatedNode.GetCreatedAt().AsTime())
		}
		// Stamp the acting identity on the envelope (and
		// mirror it into the payload for parity with the .created shape).
		updateActor, _ := mutationActor(ctx)
		if updateActor != "" {
			eventPayload["actor"] = updateActor
		}
		e.publishGraphWriteEvent(
			ctx,
			events.BuildTopicWithConcept(events.TopicGraphNodeUpdated, meta.conceptName),
			events.KindNodeUpdated,
			eventPayload,
			updateActor,
		)
		// The update() path's underlying executeWrite
		// already emitted a cache.invalidate for the row's concept (every
		// write materialises a new row and fires graph.node.created), so a
		// second emit here would be redundant -- the eviction already
		// fired. We keep update() free of an extra invalidate; the create
		// path is the single emit point per write.
	}
	return result, nil
}

// loadPriorPayload reads the latest stored version of (concept, id) and
// returns its decoded payload. exists is false (with a nil map, nil error)
// when no row is present -- the create case. Partition is not a filter
// dimension, so a bare id lookup is correct.
//
// The read itself is loadPriorRow's, which executeWrite calls directly because
// it needs the version's time as well. Everything below is about that one read,
// whichever of the two names reaches it.
//
// THIS READ IS NOT FILTERED BY ANY READ RULE, AND MUST NEVER BE.
//
// What filtering it would cost: a hidden prior row comes back as no row, so
// exists comes back false, so executeWrite's read-merge has
// nothing to merge onto and the UPDATE degrades into a CREATE. Every field the
// caller did not restate -- which for a partial update is nearly all of them --
// is written away. That is SILENT DATA LOSS on a write the user believes is a
// partial update: no error, no warning, a successful mutation, and a row that
// has forgotten most of itself.
//
// A read rule withholds rows from CALLERS asking what exists. This is the
// ENGINE asking what it is about to overwrite. Hiding a row from the mechanism
// that preserves it does not hide the row, it destroys it.
func (e *MemQLEngine) loadPriorPayload(ctx context.Context, conceptMeta *memorynodes.Concept, id string) (payload map[string]any, exists bool, err error) {
	payload, _, exists, err = e.loadPriorRow(ctx, conceptMeta, id)
	return payload, exists, err
}

// loadPriorRow is loadPriorPayload's read, answering also the time the version
// it found was written (createdAt, zero when no row exists).
//
// The rule for rows with no account judges a stored row by the age of its
// newest version, as a read of it does (unplacedWriteAllowed). That version is
// the one this read returns, so its time comes from the same row rather than
// from a second read, which could find a version written in between.
func (e *MemQLEngine) loadPriorRow(ctx context.Context, conceptMeta *memorynodes.Concept, id string) (payload map[string]any, createdAt time.Time, exists bool, err error) {
	store := newBunStore(e.database())
	priorNodes, err := conceptMeta.Query(ctx, store, memorynodes.QueryParams{
		IDs:   []string{id},
		Limit: 1,
	})
	if err != nil {
		return nil, time.Time{}, false, fmt.Errorf("read latest row for concept %q id %q: %w", conceptMeta.Name, id, err)
	}
	if len(priorNodes) == 0 {
		return nil, time.Time{}, false, nil
	}
	priorJSON, err := priorNodes[0].Payload.MarshalJSON()
	if err != nil {
		return nil, time.Time{}, false, fmt.Errorf("marshal prior payload for concept %q id %q: %w", conceptMeta.Name, id, err)
	}
	decoded := make(map[string]any)
	if err := json.Unmarshal(priorJSON, &decoded); err != nil {
		return nil, time.Time{}, false, fmt.Errorf("decode prior payload for concept %q id %q: %w", conceptMeta.Name, id, err)
	}
	return decoded, priorNodes[0].CreatedAt, true, nil
}

// mergePayloadFields splats the partial update payload onto the prior
// payload (top-level replace -- the default update() contract), except
// for the fields named in mergeFields: when BOTH the prior and partial
// values for such a field are JSON objects, the partial object's keys
// merge into the prior object (recursively) instead of replacing it
// wholesale, so sibling keys survive a single-key write.
//
// mergeFields is opt-in per named mutation via @mergeFields("a", "b")
// (see mutationMergeFields in mutation_templates.go). The default
// remains top-level replacement -- the contract every existing
// mutation was written against (some mutations deliberately restate
// every nested field under it). The opt-in exists because a mutation
// that writes a single key into User.preferences would otherwise wipe
// every sibling preference (theme, timezone, archiveRetentionDays, ...)
// on each write.
//
// When a merge-listed field's prior or partial value is not an object
// (absent, null, scalar, array), the field falls back to plain
// replacement -- mirroring the default and avoiding type surprises.
// appendPayloadFields rewrites the partial update payload so that, for each
// field named in appendFields, the partial array's elements are APPENDED to
// the prior (stored) array rather than replacing it. It runs BEFORE
// mergePayloadFields, mutating partial[field] in place to the combined array;
// the subsequent top-level-replace merge then writes that combined array.
//
// appendFields is opt-in per named mutation via @appendFields("a", "b") (see
// mutationAppendFields in mutation_templates.go). The default update() contract
// remains top-level replacement, so an array field NOT listed still replaces
// wholesale. This is the engine-level append primitive that lets a single
// pure mutation accumulate list elements (attach one id to
// request.attachmentIds) without a read-merge-append logic wrapper -- the
// logic-purity-clean form. Not deduped: appending an
// already-present element yields a duplicate, as a read-merge-append
// would.
//
// A non-array prior value (absent / null / scalar) is treated as an empty
// array, so the FIRST append on a row with no array yet starts fresh. A
// non-array partial value is wrapped as a single element.
func appendPayloadFields(prior, partial map[string]any, appendFields []string) {
	for _, f := range appendFields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		newVal, present := partial[f]
		if !present {
			// Field not written in this call -- nothing to append; the
			// stored array survives untouched via the omitted-field inherit.
			continue
		}
		combined := append([]any{}, toAppendSlice(prior[f])...)
		combined = append(combined, toAppendSlice(newVal)...)
		partial[f] = combined
	}
}

// membershipDirection is what @addToSet and @removeFromSet differ by, and the
// only thing they differ by.
type membershipDirection int

const (
	membershipAdd membershipDirection = iota
	membershipRemove
)

// setMembershipFields applies a SET MEMBERSHIP change to the named array-typed
// payload fields.
//
// # What this is for
//
// `update { field: value }` read-merges, and `@appendFields` adds to an array
// without clobbering it, but neither removes from one or expresses membership
// at all -- so without this an owner-editable set has exactly one expressible
// form: the caller reads the current list, changes one member, and writes the
// whole list back. That is correct for a single owner editing from one console
// and it carries a race nothing in the DSL declares: two windows toggling two
// different members at the same instant clobber, and the loser is never told.
//
// # Why it is not @appendFields plus a mirror image
//
// Append is documented as NOT deduped, which is right for a list (attaching
// the same file twice is two attachments) and wrong for a set. A membership
// toggle built on it yields ["web", "web"] after a double click, and a single
// removal then leaves the name still present -- the app reads "still disabled"
// and the person has clicked enable. So the pair is deduped on the way in,
// which is what makes `add` and `remove` inverses of each other.
//
// # The rules, each with a reason
//
//   - Order is preserved. Existing members keep their positions and new ones
//     land at the end, so a set rendered as a list does not reshuffle under a
//     reader on an unrelated edit.
//   - Removing a member that is not there is a NO-OP, not an error. Two
//     callers removing the same member both succeed, which is what makes the
//     mutation idempotent and a retry safe.
//   - A field ABSENT from the write is untouched, exactly as with append: the
//     stored array survives through the read-merge's omitted-field inherit.
//   - A value that is not an array, stored or written, is one element, and
//     an absent one is none (toAppendSlice). Both match @appendFields, so
//     the two annotations do not disagree about what an array is.
//   - Members are compared by their RENDERED form, so "1" and 1 are one
//     member. A set whose members are strings is the only shape this has a
//     caller for, and treating a JSON number and its string spelling as
//     different members would make a set silently keep both.
func setMembershipFields(prior, partial map[string]any, fields []string, dir membershipDirection) {
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		written, present := partial[f]
		if !present {
			continue
		}
		stored := toAppendSlice(prior[f])
		changing := toAppendSlice(written)

		if dir == membershipRemove {
			drop := make(map[string]struct{}, len(changing))
			for _, m := range changing {
				drop[memberKey(m)] = struct{}{}
			}
			kept := make([]any, 0, len(stored))
			for _, m := range stored {
				if _, gone := drop[memberKey(m)]; gone {
					continue
				}
				kept = append(kept, m)
			}
			partial[f] = kept
			continue
		}

		// Walked in sequence rather than concatenated, and sized from ONE
		// slice rather than from the sum of two. The sum is a length derived
		// from a decoded payload and is flagged as an allocation-size overflow
		// (go/allocation-size-overflow); a concatenation would also be a
		// whole extra copy of the stored set to iterate it once.
		out := make([]any, 0, len(stored))
		seen := make(map[string]struct{}, len(stored))
		for _, group := range [][]any{stored, changing} {
			for _, m := range group {
				k := memberKey(m)
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
				out = append(out, m)
			}
		}
		partial[f] = out
	}
}

// memberKey is set identity: the member's rendered form.
//
// A stored array arrives through a JSON round-trip, so a number is a float64
// and its string spelling is a string; comparing the Go values would make
// those two different members of one set and keep both. Rendering is what a
// caller means by "the same member" for the only member type this has a user
// for, which is a name.
func memberKey(v any) string { return fmt.Sprintf("%v", v) }

// toAppendSlice normalises an array-ish payload value to []any for appending.
// nil / absent -> empty; []any and []string pass through; any other scalar is
// wrapped as a single element (so @appendFields tolerates a scalar partial).
func toAppendSlice(v any) []any {
	switch arr := v.(type) {
	case nil:
		return nil
	case []any:
		return arr
	case []string:
		out := make([]any, len(arr))
		for i, s := range arr {
			out[i] = s
		}
		return out
	default:
		return []any{v}
	}
}

// dropCreateOnlyFields removes each @createOnly-named field from the partial
// (delta) payload. It runs only on the read-merge path (an existing prior
// row), BEFORE appendPayloadFields/mergePayloadFields, so the stored value
// for those fields survives the merge untouched -- the create-only contract.
// On a genuine create there is no prior row and this is never
// called, so the delta's create-only fields (e.g. status="pending",
// attempts=0) are written as-is. A nil/empty createOnlyFields (every
// unannotated mutation) is a no-op.
func dropCreateOnlyFields(partial map[string]any, createOnlyFields []string) {
	for _, f := range createOnlyFields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		delete(partial, f)
	}
}

// dropNoUnsetFields removes each @noUnset-named field from the partial (delta)
// payload when the incoming value is EMPTY and the stored value is not, so the
// stored value survives the merge. Runs only on the read-merge path (an
// existing prior row), BEFORE appendPayloadFields/mergePayloadFields.
//
// Why this is not covered by read-merge itself. Read-merge
// inherits a stored value only for fields ABSENT from the delta. A mutation
// body written as `bootstrappedAt: args.bootstrappedAt ?? ""` materialises an
// omitted arg into an explicit empty string -- present in the delta, and so the
// winner of the merge. A caller who never mentioned the field would thereby
// blank it, un-bootstrapping a live cluster and re-opening the unauthenticated
// ownership wizard. @noUnset makes set -> unset an inexpressible write.
//
// Only the set -> unset direction is refused. Setting a field that is currently
// empty, and replacing one non-empty value with another, both still apply --
// otherwise the legitimate later stamp (the magic-link verifier writing
// bootstrappedAt) could never land. A nil/empty noUnsetFields (every
// unannotated mutation) is a no-op.
func dropNoUnsetFields(prior, partial map[string]any, noUnsetFields []string) {
	for _, f := range noUnsetFields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		incoming, present := partial[f]
		if !present || !isEmptyPayloadValue(incoming) {
			continue
		}
		if stored, ok := prior[f]; ok && !isEmptyPayloadValue(stored) {
			delete(partial, f)
		}
	}
}

// isEmptyPayloadValue reports whether a payload value counts as "unset" for
// @noUnset. Deliberately narrow: nil, an empty/whitespace string, and an empty
// collection. A numeric or boolean zero is a legitimate value, not an unset --
// treating false or 0 as "empty" would make @noUnset silently un-writable for
// those types.
func isEmptyPayloadValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	default:
		return false
	}
}

func mergePayloadFields(prior, partial map[string]any, mergeFields []string) {
	mergeSet := make(map[string]struct{}, len(mergeFields))
	for _, f := range mergeFields {
		mergeSet[strings.TrimSpace(f)] = struct{}{}
	}
	for k, v := range partial {
		if _, merge := mergeSet[k]; merge {
			priorObj, priorIsObj := prior[k].(map[string]any)
			partialObj, partialIsObj := v.(map[string]any)
			if priorIsObj && partialIsObj {
				prior[k] = deepMergeObjects(priorObj, partialObj)
				continue
			}
		}
		prior[k] = v
	}
}

// scrubPIIFields overwrites every named field in the payload with its
// type's zero value, leaving non-PII fields untouched. Used by the
// @scrubPii hard-delete path: the field set comes from the
// bound concept's @pii annotations (Concept.PIIFields()), so the scrub
// is exhaustive by construction -- a newly-annotated PII field is
// cleared automatically with no change to this code or the mutation.
//
// The zero value matches the field's current JSON type so the scrubbed
// row still satisfies the concept schema (an empty string for a
// string-typed @required field stays present and valid; a numeric field
// goes to 0; a bool to false). A field absent from the payload (never
// populated) needs no scrub and is skipped -- it is already clear.
// Nested-object PII fields are cleared to an empty object; the common
// case (name, email, phone, free-text role) is a top-level string.
func scrubPIIFields(payload map[string]any, piiFields []string) {
	for _, field := range piiFields {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		existing, present := payload[field]
		if !present {
			// Field was never set on this row; nothing to clear.
			continue
		}
		payload[field] = zeroValueFor(existing)
	}
}

// zeroValueFor returns the type-appropriate zero value for a payload
// field's current value, so scrubbing preserves the JSON type and keeps
// the merged row schema-valid.
func zeroValueFor(v any) any {
	switch v.(type) {
	case string:
		return ""
	case bool:
		return false
	case float64, int, int64:
		return 0
	case []any:
		return []any{}
	case map[string]any:
		return map[string]any{}
	case nil:
		return ""
	default:
		// Unknown shape: blank it to a string rather than leave PII in
		// place. Any string-typed schema field accepts this; the
		// fail-safe is to scrub, never to retain.
		return ""
	}
}

// deepMergeObjects returns a new object carrying every key of prior
// overlaid with every key of partial. On key collision the partial
// value wins, except when both sides are objects, which merge
// recursively. Inputs are not mutated.
func deepMergeObjects(prior, partial map[string]any) map[string]any {
	out := make(map[string]any)
	maps.Copy(out, prior)
	for k, v := range partial {
		if priorObj, ok := out[k].(map[string]any); ok {
			if partialObj, ok := v.(map[string]any); ok {
				out[k] = deepMergeObjects(priorObj, partialObj)
				continue
			}
		}
		out[k] = v
	}
	return out
}

func noRowToUpdate(concept, id string) error {
	return fmt.Errorf("update(): no existing row for concept %q id %q (use insert() to create)", concept, id)
}

// executeInsert is the create-or-upsert entry point: it delegates to the
// shared executeWrite chokepoint with requirePrior=false, so a write whose
// id has no prior row creates it, while a write onto an existing id
// read-merges. The writeMeta is discarded -- only executeUpdate
// needs it for the transition event.
func (e *MemQLEngine) executeInsert(ctx context.Context, mutation MutationNode) (*ExecuteResult, error) {
	result, _, err := e.writeHeld(ctx, mutation, false)
	return result, err
}

// keyRereadFor is how long a write of a key goes on that others keep coming before.
const keyRereadFor = 10 * time.Second

// usesOfAKey are the mutations that say when a key was last used.
var usesOfAKey = map[string]bool{
	"identity.bumpPATLastUsedAt":  true,
	"identity.touchBadgeLastUsed": true,
}

// writeHeld is executeWrite for a write that may find its row changed since it was read. A key
// (v1:identity:identity) is written by whoever uses it, all the time, and by whoever ends it or
// names it. Each of those changes the key as it is, so when somebody came before, it is read
// again and written then. A use of the key that somebody came before is dropped, with
// ErrRowVersionChanged: the next one says the same. And a caller who holds the write to a
// version they read (ContextWithRowVersionFence) decides for themselves.
//
// What lasts is held to the row of whoever makes it as well (lasting_hold.go), and that one is
// read again in the same way.
func (e *MemQLEngine) writeHeld(ctx context.Context, mutation MutationNode, requirePrior bool) (*ExecuteResult, writeMeta, error) {
	id := strings.TrimSpace(mutation.ID)
	if !strings.HasPrefix(id, conceptIdentityIdentity+":") {
		id = conceptIdentityIdentity + ":" + id
	}
	maker := makerOfWhatLasts(ctx, mutation)
	again := map[string]bool{
		id:    !usesOfAKey[mutation.Construct] && !HasRowVersionFence(ctx, conceptIdentityIdentity, id),
		maker: !HasRowVersionFence(ctx, conceptIdentityUser, maker),
		// A name for the organization takes nothing back that was changed meanwhile.
		selfAccountId: mutation.Construct == changesAnAccount && !HasRowVersionFence(ctx, conceptAccount, selfAccountId),
	}
	for until := time.Now().Add(keyRereadFor); ; {
		held := ctx
		if maker != "" {
			var err error
			if held, err = e.heldToMaker(ctx, maker, mutation); err != nil {
				return nil, writeMeta{}, err
			}
		}
		result, meta, err := e.executeWrite(held, mutation, requirePrior)
		var lost *rowVersionLost
		if !errors.As(err, &lost) || !again[lost.id] || ctx.Err() != nil || time.Now().After(until) {
			return result, meta, err
		}
	}
}

// executeWrite is the single mutation write path for BOTH insert() and
// update(). It performs the engine-level read-merge that makes partial
// payloads safe across the entire update/delete/revoke/transition class:
// when the target id already names a stored row, the supplied
// payload is treated as a DELTA and shallow-merged on top of the persisted
// payload before validation, so omitted fields are preserved rather than
// wiped or rejected as "missing required property". When no prior row
// exists the supplied payload is the full create payload, validated as-is.
//
// This keeps the read-merge in one place rather than in each mutation
// (where every update/revoke/delete mutation would have to be authored as
// update{} or re-state every required field), so a mutation authored as
// insert{} that is semantically an update -- e.g. revokeDelegation --
// preserves siblings automatically, without a DSL change.
//
// requirePrior gates the update() contract: when true (the update() path)
// a missing prior row is an error pointing the caller at insert(); when
// false (the insert() path) a missing prior row is a normal create.
func (e *MemQLEngine) executeWrite(ctx context.Context, mutation MutationNode, requirePrior bool) (_ *ExecuteResult, meta writeMeta, err error) {
	defer func() { err = namingThePerson(meta.conceptName, mutation.ID, err) }()
	if e.concepts == nil {
		return nil, meta, fmt.Errorf("concept registry is not initialized")
	}

	conceptName := strings.TrimSpace(mutation.Concept)
	if conceptName == "" {
		return nil, meta, fmt.Errorf("mutation must specify a concept")
	}
	// A WRITE GUARD DOES NOT WRITE. It is given its context to read with, and
	// a write made with it would run inside the write the guard is judging.
	// See write_guard.go.
	if inWriteGuard(ctx) {
		return nil, meta, fmt.Errorf("%s: a write guard may read but not write", conceptName)
	}

	// THERE IS NO ANONYMOUS WRITE, EVER.
	//
	// Placed first -- before the concept is even resolved -- because
	// unlike the retired and mirror checks below this is a property of
	// the CALLER, not of the concept, so nothing about the target can
	// change the answer.
	//
	// It has to be here rather than in the row-authz write guard, and
	// that is the whole reason for a separate check. That guard returns
	// nil for the public tier ("a public tier is a statement that the
	// rows are not owned, so there is no owner to compare a writer
	// against") and for an undeclared concept -- both correct for the
	// callers it was written for, and both an open door for a stranger.
	// `public` is a READ tier: it says who may SEE a row and nothing
	// whatever about who may create one.
	//
	// executeWrite is the single write chokepoint, so one
	// check covers mutations, raw inserts and Go handlers. The bridge's
	// surface pin refuses the payloads that would
	// reach a write in the first place; this is the second of the two
	// independent gates, because this is the one direction where a
	// mistake cannot be taken back.
	if auth.IsAnonymousActor(ctx) {
		return nil, meta, fmt.Errorf(
			"row-authz: write to %s refused -- this call carries no identity, and there is no "+
				"anonymous write in MemQL. @rowAuthz(public) is a READ tier: it declares who may "+
				"see a row, never who may create one",
			conceptName)
	}

	conceptMeta, err := e.concepts.Get(conceptName)
	if err != nil {
		return nil, meta, fmt.Errorf("concept %q not found: %w", conceptName, err)
	}
	meta.conceptName = conceptMeta.Name
	// The app's guard for this concept, if it registered one. What it is
	// shown is captured on the way: the fields as supplied, before the
	// read-merge folds them into the stored row, and the stored row, before
	// the merge writes over it. See write_guard.go.
	guard := writeGuardFor(conceptMeta.Name)
	var guardSupplied, guardPrior map[string]any

	if err := RefuseOffKind(ctx, conceptMeta.Name); err != nil {
		return nil, meta, err
	}
	// A concept can reserve its writes for validated server capabilities, and
	// name who else writes it (server_written.go). Check before reading the
	// stored row, covering raw and named writes alike. This is independent of
	// the caller's role and the concept's read tier.
	names, err := namesTheOrganization(ctx, conceptMeta.Name, mutation)
	if err == nil && !names {
		err = refuseSecondOrganization(ctx, conceptMeta.Name, strings.TrimSpace(mutation.ID) != "")
	}
	if err != nil {
		return nil, meta, err
	}
	if err := refuseServerWrittenKind(ctx, conceptMeta, mutation); err != nil {
		return nil, meta, err
	}
	if err := refuseAuthorityWrite(ctx, conceptMeta, mutation); err != nil {
		return nil, meta, err
	}

	rawPayload := strings.TrimSpace(mutation.PayloadRaw)
	if rawPayload == "" {
		return nil, meta, fmt.Errorf("mutation payload is required")
	}

	payload := make(map[string]any)
	if err := json.Unmarshal([]byte(rawPayload), &payload); err != nil {
		return nil, meta, fmt.Errorf("invalid payload JSON for mutation: %w", err)
	}

	// The roles that createUser names are of whoever is new, and not of their row
	// (let_in_by_hand.go).
	var rolesOfWhoIsNew []string
	if mutation.Construct == addsByHand {
		rolesOfWhoIsNew = accessStrings(payload["roleIds"])
		delete(payload, "roleIds")
	}

	// Reserved-field check at mutation time. The concept-load validator
	// already rejects reserved field names in concept definitions, but
	// the payload on a mutation call bypasses that check. Without this
	// guard, a caller could write insert("v1:foo", payload={partition: "_system"})
	// and silently clobber engine-level storage fields. Fail closed.
	// Runs on the supplied delta (a persisted prior row can't carry a
	// reserved field, so merging can't introduce one). See
	// component/database/memory-nodes/constants.go for the full reserved
	// list.
	for key := range payload {
		if memorynodes.IsReservedPayloadField(key) {
			return nil, meta, fmt.Errorf(
				"mutation payload for concept %q declares reserved field %q; "+
					"rename the field (for example partition -> partitionName) "+
					"or use the dedicated engine mechanism for that attribute",
				conceptMeta.Name, key)
		}
	}

	// ENGINE-LEVEL READ-MERGE. When the target id already
	// names a stored row, load it and shallow-merge the supplied delta on
	// top so omitted fields inherit from the persisted payload. This is the
	// uniform default for every "write to an existing row" -- update,
	// delete (status flip), revoke (active=false), transition -- regardless
	// of whether the mutation was authored as update{} or insert{}. A
	// genuine create (no prior row, or an auto-generated id) skips the read
	// and validates the supplied payload in full.
	//
	// mergeFields opts named object fields into a recursive deep-merge;
	// the default is top-level replacement, so a restated
	// nested object still replaces wholesale and only OMITTED top-level
	// fields are inherited.
	// WHAT THIS WRITE'S DELTA SAID ABOUT THE ACCOUNT, captured here for the same
	// reason: after the read-merge a stored `accountId` and a restated one are
	// one map entry, and the account stamp refuses a raw write that names a
	// different account than the stored one. See account_stamp.go.
	accountDeltaBefore := captureAccountDelta(payload)
	if guard != nil {
		guardSupplied = cloneMap(payload)
	}
	// THE STORED OWNER of the row this write lands on, captured before the
	// read-merge: afterwards the stored owner and a freshly stamped
	// `ownerUserId: actor.userId` are one map entry. Three restores below read it -- the organization boundary's,
	// that of a badge and of a program, and the non-principal undo's -- so it is captured once.
	// The zero value is a create.
	var ownerBefore rowOwnerBefore
	var organizationRestore bool
	// The stored row, for the organization boundary, which judges
	// the row the before-write hooks PRODUCED rather than the caller's delta: a
	// hook may set a guarded field the delta never named. Copied because the
	// read-merge below writes the delta into priorPayload itself.
	var organizationPrior map[string]any
	// Nor does a refusal say what the stored row holds, to a writer who is not shown it.
	defer func() {
		if err != nil && organizationPrior != nil && e.hiddenFromItsWriter(ctx, conceptMeta.Name, mutation.ID, organizationPrior) {
			err = memorynodes.WithoutTheValue(err)
		}
	}()
	// What the stored row holds and this write does not name (undeclared_fields.go).
	var unnamed map[string]any

	id := strings.TrimSpace(mutation.ID)
	// Identity's narrow admin edits serialize with the profile writers, so a
	// concurrent update cannot silently lose either edit. So does every write
	// of a key: a use of it that had read it while it was good would make one
	// good again that ended in between (writeHeld). A caller that installed
	// row-version fences (rowVersionFences) is fenced on every concept. So is a Manager's
	// new name for the organization, which takes back nothing that its record says by then.
	if (names || len(rowVersionFences(ctx)) > 0 || conceptMeta.Name == "v1:identity:user" || conceptMeta.Name == conceptIdentityIdentity) && id != "" {
		var err error
		ctx, err = e.fenceWriteTarget(ctx, conceptMeta.Name, id)
		if err != nil {
			return nil, meta, err
		}
	}
	if id != "" {
		priorPayload, priorCreatedAt, existed, err := e.loadPriorRow(ctx, conceptMeta, id)
		if err != nil {
			return nil, meta, err
		}
		if existed && someoneElsesPersonal(ctx, conceptMeta.Name, priorPayload) {
			// Whoever goes by place is answered as for an update of a row that is not there.
			if err := guardRowAuthzWrite(ctx, conceptMeta.Name, id, nil, false, true); err != nil {
				return nil, meta, err
			}
			return nil, meta, noRowToUpdate(conceptName, id)
		}
		meta.priorExisted = existed
		if !existed && !requirePrior {
			if err := refuseSecondOrganization(ctx, conceptMeta.Name, false); err != nil {
				return nil, meta, err
			}
		}
		if existed && !requirePrior {
			if err := refuseInsertOverStored(ctx, conceptMeta, mutation, id); err != nil {
				return nil, meta, err
			}
		}
		if guard != nil && existed {
			guardPrior = cloneMap(priorPayload)
		}
		// ROW-AUTHZ ON THE WRITE PATH. When the target
		// concept declares a tier, the caller must satisfy it against
		// the row being written -- update, soft-delete/status-flip, or a
		// raw insert() aimed at an id that already has a row all arrive
		// here, and none of them can express the check in the DSL.
		//
		// Placed HERE for two reasons, both load-bearing:
		//
		//  1. BEFORE the merge below. mergePayloadFields overwrites
		//     priorPayload in place with the caller's delta, and every
		//     owned-tier mutation in the tree re-stamps
		//     `ownerUserId: actor.userId`. A guard reading the merged
		//     payload would compare the attacker against the attacker.
		//  2. Before any write, so a refusal cannot be partial.
		//  3. With the rank memo installed, so the guard's rank-strict
		//     branch resolves the ladder once for this write rather than
		//     per candidate -- and resolves it from the SAME function the
		//     read path uses, which is what keeps "may read" and "may
		//     write" two rules over one resolution.
		ctx = contextWithRankScopeMemo(ctx, e)
		// And the account grant's, which the write guard needs for the same
		// reason: a member may WRITE a tied row when
		// their role holds the verb, and the guard resolves that from the
		// same function the read path uses.
		ctx = contextWithAccountScopeMemo(ctx, e)
		if !existed || !names && !lentForTheInstance(ctx, conceptMeta, mutation) {
			if err := guardRowAuthzWrite(ctx, conceptMeta.Name, id, priorPayload, existed, requirePrior); err != nil {
				return nil, meta, err
			}
		}
		if existed {
			if err := refuseVariableOfTheOwner(ctx, conceptMeta.Name, priorPayload); err != nil {
				return nil, meta, err
			}
			// A ROW WITH NO ACCOUNT THE ASSIGNMENT JOB HAS JUDGED is changed only
			// by those a read shows it to: its owner, the primary owner and the
			// cluster acting for itself (unplaced_rows_write.go). Here, before
			// the merge, for the guard's reason: after it a delta naming the
			// writer as owner, or naming an account, would pass the rule it is
			// changing. Neither of the guard's escapes lifts it.
			if err := e.unplacedWriteAllowed(ctx, conceptMeta.Name, id, priorPayload, priorCreatedAt); err != nil {
				return nil, meta, err
			}
			organizationPrior = maps.Clone(priorPayload)
			if err := e.validateOrganizationTransfer(ctx, conceptMeta.Name, id, priorPayload, payload); err != nil {
				return nil, meta, err
			}
		}

		if existed {
			ownerBefore = captureRowOwnerBefore(conceptMeta.Name, priorPayload)
			// Organization collaboration changes the editor, not the original
			// owning principal. Restore after every actor stamp below;
			// accounts themselves use their governed claim writer and
			// untied rows keep their existing contract.
			organizationRestore = ownerBefore.field != "" && organizationOwnedConcept(conceptMeta.Name) &&
				strings.TrimSpace(stringFromAny(priorPayload["accountId"])) != ""
			// Capture the PRIOR status before the delta overwrites it
			// so executeUpdate can surface it as oldStatus.
			meta.priorStatus, _ = priorPayload["status"].(string)
			// Capture the PRIOR predefined flag before the delta
			// overwrites it so the RBAC base-role
			// immutability guard can reject an edit that targets an
			// already-predefined role even if the delta flips the flag.
			meta.priorPredefined = boolFromAny(priorPayload["predefined"])
			// Capture the PRIOR user role before the delta overwrites it
			// so the last-owner deletion guard can tell an owner
			// from anybody else on a partial `active: false` update.
			meta.priorUserRole = stringFromAny(priorPayload["role"])
			meta.priorUserStands = auth.StoredRoleInAnyState(priorPayload)
			meta.priorUserAddress = stringFromAny(priorPayload["primaryEmail"])
			// And whether it asks for a deletion, for the same guard.
			meta.asksForDeletion = conceptMeta.Name == conceptIdentityUser && asksForDeletion(priorPayload, payload)
			// @createOnly fields are written on create only: drop
			// them from the delta BEFORE the merge so the stored value wins.
			// A deterministic-id re-stage of a row another writer owns after
			// creation (e.g. stageOutboundRequest onto a row its sender
			// already moved to sent) then preserves that lifecycle state
			// instead of resetting it. Empty for every unannotated mutation,
			// so this is a no-op on the whole existing tree.
			dropCreateOnlyFields(payload, mutation.CreateOnlyFields)
			// @noUnset fields are one-way: drop a named field
			// from the delta when it arrived EMPTY over a stored non-empty
			// value, so the stored value wins. Read-merge alone cannot do
			// this -- it only inherits fields the delta omits, and a body
			// written `f: args.f ?? ""` puts an explicit empty string in the
			// delta. Empty for every unannotated mutation.
			dropNoUnsetFields(priorPayload, payload, mutation.NoUnsetFields)
			appendPayloadFields(priorPayload, payload, mutation.AppendFields)
			// @addToSet / @removeFromSet: the written elements are a
			// MEMBERSHIP change against the stored array rather than a value
			// to put in its place. After append, because both
			// rewrite the delta's key and a field claimed by two of them is
			// refused at load rather than decided by this order.
			setMembershipFields(priorPayload, payload, mutation.AddToSet, membershipAdd)
			setMembershipFields(priorPayload, payload, mutation.RemoveFromSet, membershipRemove)
			unnamed = unnamedFields(priorPayload, payload, mutation)
			mergePayloadFields(priorPayload, payload, mutation.MergeFields)
			payload = priorPayload
		}
	}
	if requirePrior && !meta.priorExisted {
		if id == "" {
			return nil, meta, fmt.Errorf("update() requires an explicit id; use insert() to create new rows")
		}
		return nil, meta, noRowToUpdate(conceptName, id)
	}
	// THE CREATE HALF OF THE CLUSTER-OWNER TIER (create_rank_floor.go).
	// Here rather than beside the write guard above because a create may
	// carry no id at all, and that path never enters the prior-row block; at
	// this point priorExisted is final for both.
	if !meta.priorExisted && !lentForTheInstance(ctx, conceptMeta, mutation) {
		if err := refuseClusterOwnerTierCreate(ctx, conceptMeta.Name); err != nil {
			return nil, meta, err
		}
	}
	if err := refuseVariableOfTheOwner(ctx, conceptMeta.Name, payload); err != nil {
		return nil, meta, err
	}

	if !names {
		if err := e.validateOrganizationOwnership(ctx, conceptName, payload, meta.priorExisted); err != nil {
			return nil, meta, err
		}
	}
	if err := e.applyBeforeWrite(ctx, conceptName, id, meta.priorExisted, payload); err != nil {
		return nil, meta, err
	}

	// ROW-AUTHZ OWNER STAMP for writes that bypass the mutation
	// template. The other half of the row-authz write guard above: that
	// one refuses a write onto a row the caller does not own, and a CREATE
	// has no such row -- so its problem is STAMPING rather than guarding. A raw `insert(` short-circuits the
	// planner before any template is rendered, so `args`/`accept`/`stamp`
	// never ran and the payload would otherwise be written as supplied,
	// declared owner and all.
	//
	// Placed HERE for two reasons, both load-bearing:
	//
	//  1. AFTER the read-merge above. That block REPLACES the payload map
	//     wholesale with the merged prior row (`payload = priorPayload`),
	//     so a stamp applied earlier would be discarded on any write that
	//     lands on an existing id.
	//  2. Before validation and the store, so what the declaration says
	//     is what gets validated and what gets persisted.
	//
	// Driven by the concept's `@rowAuthz(owner="F")` declaration rather
	// than by the per-concept list below: the declaration already names
	// exactly the field to stamp, so a concept is covered the moment it
	// declares a tier. See rowauthz_insert_stamp.go.
	if err := stampRowAuthzOwner(ctx, conceptMeta.Name, payload, mutation.FromTemplate); err != nil {
		return nil, meta, err
	}

	// A NON-PRINCIPAL CANNOT OWN A ROW, for every concept that declares an
	// owner field, keyed on the actor's Synthetic flag rather than on the
	// shape of an id string. On a write to an existing row it restores the
	// stored owner rather than blanking it: a system actor's write never
	// changes who owns a row that already exists.
	//
	// Placed HERE: before canonicalizeRelationshipFields, while the stamped
	// value is still the bare actor id the comparison expects -- and after
	// the read-merge, which is what put the stamp over the stored owner.
	undoNonPrincipalOwnerStamp(ctx, conceptMeta.Name, payload, ownerBefore)
	if organizationRestore || keepsWhoseItIs(ctx) {
		ownerBefore.restore(payload)
	}

	// THE ACCOUNT STAMP. A concept declared `@belongsTo(account)` records
	// which account each row belongs to, and the engine fills that in here
	// rather than every mutation having to: from the row's parent, else from
	// the account the call acts in. It leaves a concept whose own writers state the account
	// (`@belongsTo(account, stated)`, which is every organization-owned concept
	// validateOrganizationOwnership judged above) exactly as it found it.
	//
	// Placed HERE for the reasons the owner stamp is: after the read-merge, so
	// it sees the stored account and is not discarded by it, and before
	// canonicalizeRelationshipFields, because it writes the bare id and a
	// concept that declares a relationship on the field gets the canonical
	// spelling from that step. See account_stamp.go.
	if err := e.stampAccount(ctx, conceptMeta, payload, organizationPrior, accountDeltaBefore, mutation.FromTemplate); err != nil {
		return nil, meta, err
	}
	// THE CLIENT BOUNDARY'S PLACEMENT: a person the boundary judges stores
	// a row only under accounts they are in, at Member or above, and a Viewer
	// of the primary account none there but what is theirs alone. Directly
	// after the account stamp, because the stamp is the last step that
	// decides which account a row records (it files a `via` child under its
	// parent's account); judged before it, a child the stamp filed under a
	// client's account would go unasked. Before validation and the store, so
	// a refused row is never written. organizationPrior is the stored row,
	// nil on a create: an edit in place is not a placement. See
	// validateContentPlacement.
	if err := e.validateContentPlacement(ctx, conceptMeta.Name, payload, organizationPrior); err != nil {
		return nil, meta, err
	}

	// Annotation-driven PII scrub. A mutation tagged
	// @scrubPii (the hard-delete / data-deletion path) clears EVERY field
	// the bound concept declares with @pii, derived from the schema at
	// execution time rather than a hand-maintained field list. Runs AFTER
	// the read-merge so the scrub is authoritative: even if the persisted
	// row (or the supplied delta) carried a PII value, it is zeroed here.
	// Adding a new @pii field to the concept makes it scrubbed
	// automatically -- the list cannot drift out of sync.
	if mutation.ScrubPii {
		scrubPIIFields(payload, conceptMeta.PIIFields())
		payload = conceptMeta.WithoutUndeclared(payload)
	}

	// Auto-canonicalize @relationship payload fields. Every concept's
	// outgoing relationships (foreign-key fields like
	// participant.userId -> v1:identity:user) get rewritten to canonical
	// `<targetConcept>:<bareSlug>` form before the payload
	// reaches the validators or the storage layer.
	//
	// Why insert-time, not on read: `payload.userId == arg(...)` and
	// `id == arg(...)` lookups operate on the stored bytes. Two callers
	// inserting the same logical reference under different shapes
	// ("user-abc" vs canonical) would otherwise produce two distinct
	// stored values that don't match each other under `==`. Collapsing
	// to canonical at insert eliminates the class entirely without
	// touching every query site.
	//
	// Here and not only in mutation_templates.go (the named-mutation
	// path): raw insert("v1:...", payload={...}) -- the second write
	// surface, reachable by ANY authenticated caller and used both by
	// server-side Go that builds an insert query string directly (the
	// automation step recorder) and by clients sending a raw query --
	// would otherwise land bare-slug values that the canonicalize-RHS
	// query path could not match. Doing it here covers both paths
	// uniformly; the named-mutation pre-call stays as a no-op idempotent
	// belt-and-suspenders.
	//
	// (This path is not a "system-actor write": the `insert(`
	// short-circuit fires before origin or role is consulted, which is
	// why the owner stamp above exists at all.)
	if err := e.canonicalizeRelationshipFields(ctx, conceptMeta.Name, payload); err != nil {
		if organizationPrior != nil && e.hiddenFromItsWriter(ctx, conceptMeta.Name, mutation.ID, organizationPrior) {
			err = e.misnamedByItsWriter(ctx, conceptMeta.Name, rawPayload)
		}
		return nil, meta, fmt.Errorf("canonicalize relationship fields: %w", err)
	}

	conceptDefs := e.relationshipDefinitionsForConcept(conceptMeta.Name)

	if mutation.ParentRef != nil {
		parentId := strings.TrimSpace(*mutation.ParentRef)
		if parentId == "" {
			return nil, meta, fmt.Errorf("parent hint must not be empty")
		}

		parentDefs := filterRelationshipDefinitions(conceptDefs, relationshipTypeParent, []string{relationshipDirectionOutgoing}, nil)
		if len(parentDefs) == 0 {
			return nil, meta, fmt.Errorf("no relationship definition for parent on concept %q", conceptMeta.Name)
		}
		if len(parentDefs) > 1 {
			return nil, meta, fmt.Errorf("multiple parent relationship definitions for concept %q; unable to apply parent hint", conceptMeta.Name)
		}
		if err := setPayloadValue(payload, parentDefs[0].Field, parentId); err != nil {
			return nil, meta, fmt.Errorf("apply parent relationship hint: %w", err)
		}
	}

	if mutation.AliasOfRef != nil {
		aliasId := strings.TrimSpace(*mutation.AliasOfRef)
		if aliasId == "" {
			return nil, meta, fmt.Errorf("aliasOf hint must not be empty")
		}

		aliasDefs := filterRelationshipDefinitions(conceptDefs, relationshipTypeAlias, nil, nil)
		if len(aliasDefs) == 0 {
			aliasDefs = filterRelationshipDefinitions(conceptDefs, relationshipTypeEquals, nil, nil)
		}

		if len(aliasDefs) == 0 {
			return nil, meta, fmt.Errorf("no relationship definition for alias on concept %q", conceptMeta.Name)
		}
		if len(aliasDefs) > 1 {
			return nil, meta, fmt.Errorf("multiple alias relationship definitions for concept %q; unable to apply aliasOf hint", conceptMeta.Name)
		}
		if err := setPayloadValue(payload, aliasDefs[0].Field, aliasId); err != nil {
			return nil, meta, fmt.Errorf("apply alias relationship hint: %w", err)
		}
	}

	actor, err := mutationActor(ctx)
	if err != nil {
		return nil, meta, err
	}
	// RBAC base-role immutability guard: a predefined
	// v1:rbac:role is authored in the DSL (the rbac seeds) and may
	// only be (re)materialized by a system actor. Any non-system-actor
	// write to a predefined role -- redefine, re-rank, rename, deactivate
	// -- is rejected, blocking escalation-by-redefinition. The prior-row
	// predefined flag (captured in the read-merge above) gates the case
	// where the delta tries to flip predefined to false. See
	// rbac_role_immutable_validation.go.
	if conceptMeta.Name == conceptRbacRole {
		if err := e.validateRbacBaseRoleImmutable(ctx, payload, meta.priorPredefined, actor); err != nil {
			return nil, meta, err
		}
		// RBAC custom-role rank-bound guard: a non-system actor
		// creating/editing a DATA-defined custom role (predefined=false) may
		// only set a rank STRICTLY BELOW their own -- a creator can't mint a
		// peer/superior role (escalation). Lets custom roles slot BETWEEN
		// existing ranks while bounding them by the creator's rank. See
		// rbac_custom_role_rankbound.go.
		if err := e.validateRbacCustomRoleRankBound(ctx, payload, meta.priorPredefined, actor); err != nil {
			return nil, meta, err
		}
	}
	// A grant names a person or a group (rbac_grants.go).
	if conceptMeta.Name == conceptRbacGrant {
		if err := refuseGrantToNobody(payload); err != nil {
			return nil, meta, err
		}
	}
	// Identity credential-row actor-scope guard: a
	// v1:identity:identity row of a machine-credential identityType may
	// only be written by a system actor -- its
	// dedicated mint handler / CLI / bootstrap path. Blocks a user
	// actor from forging a credential row over the raw query
	// mutation surface (per-row authz can't see the args.userId-bound
	// owner). See identity_credential_actor_validation.go.
	//
	// The raw surface is reachable by a USER actor, which is why it needs
	// guarding at all. What this guard
	// adds beyond the generic owner stamp is orthogonal to ownership --
	// WHICH KIND of credential row may be minted, a question no
	// `@rowAuthz` declaration answers.
	if conceptMeta.Name == conceptIdentityIdentity {
		if err := e.validateIdentityCredentialActorScope(ctx, payload, actor); err != nil {
			return nil, meta, err
		}
	}
	// Last-owner deletion guard: a write that would leave the
	// cluster with NO active owner is refused. accountDeletionSweep calls
	// deleteUserHard for every user whose cooldown elapsed, whoever they are, and
	// nothing else counts owners -- so without this the last one could be
	// swept away, after which nothing could promote a replacement (promoting
	// an owner requires an owner) and any recovery key bound to them would
	// become permanently unredeemable.
	//
	// Deliberately NOT actor-gated, unlike its neighbours above: the sweep is a
	// system actor, and the sweep is the caller this exists to stop. It refuses
	// the request for such a deletion too, so the owner is told when they ask.
	// See last_owner_deletion_validation.go.
	if conceptMeta.Name == conceptIdentityUser {
		if err := e.validateLastOwnerNotDeleted(ctx, payload, mutation.ID, meta); err != nil {
			return nil, meta, err
		}
		if err := refuseRoleBeyondCaller(ctx, mutation.ID, payload, meta); err != nil {
			return nil, meta, err
		}
		// Where places decide, everybody new is stored as a viewer: an older title
		// gives nothing. They are a member from then on. The role owner stays, which the
		// store takes from the first owner alone (account_authority_store.go).
		if auth.PlacesDecide() && !meta.priorExisted && stringFromAny(payload["role"]) != string(auth.RoleOwner) {
			payload["role"], payload["place"] = auth.ArrivalRole(""), string(auth.PlaceMember)
		}
		if err := e.refuseAddressOfSomebody(ctx, mutation.ID, payload, meta); err != nil {
			return nil, meta, err
		}
	}

	// Whoever came in by an invitation's link manages nobody and makes nothing that
	// outlasts their session until they have shown their address, and is let in only
	// so many times. After the guards above, so that each still says its own. See
	// address_not_shown.go.
	if err := e.refuseUntilAddressIsShown(ctx, conceptMeta.Name, id, organizationPrior, payload, meta); err != nil {
		return nil, meta, err
	}
	if err := e.limitWaysIn(ctx, conceptMeta.Name, organizationPrior, payload); err != nil {
		return nil, meta, err
	}

	// The self account is not archivable. Guards the STATUS
	// FLIP on the merged payload rather than the mutation name, so a
	// second writer cannot rediscover this in production. See
	// accounts_self_archive_guard.go.
	if conceptMeta.Name == conceptAccountsAccount {
		if err := e.validateSelfAccountNotArchived(ctx, mutation.ID, payload); err != nil {
			return nil, meta, err
		}
		if err := normalizeAccountCreationDomains(payload); err != nil {
			return nil, meta, err
		}
	}
	// Nor does the owner of a personal row make it somebody else's, by whatever the write or a
	// hook of it names. A new one of the Engine's own kinds is made by whoever it is of.
	if (meta.priorExisted || onesOwnKinds[conceptMeta.Name]) && someoneElsesPersonal(ctx, conceptMeta.Name, payload) {
		return nil, meta, fmt.Errorf("row-authz: a row of %s is its owner's alone and stays theirs", conceptMeta.Name)
	}
	// Whoever a client adds has their roles from the first moment, where places decide.
	adds, err := e.addsSomebody(ctx, conceptMeta.Name, id, rolesOfWhoIsNew, payload, meta)
	if err != nil {
		return nil, meta, err
	}
	// THE APP'S GUARD, after every stamp and rule of the engine's own, so it
	// judges the row exactly as it will be stored, and before the store, so a
	// write it refuses is neither stored nor published. The same call serves
	// a direct insert() and a named mutation. See write_guard.go.
	if guard != nil {
		if err := e.runWriteGuard(ctx, guard, conceptMeta, mutation, actor, guardPrior, guardSupplied, payload); err != nil {
			return nil, meta, err
		}
	}

	createParams := memorynodes.CreateParams{
		Actor:   actor,
		ID:      strings.TrimSpace(mutation.ID),
		Payload: payload,
		Stored:  unnamed,
	}

	// Collect contextual metadata from the request context.
	if e.metadataCollector != nil {
		createParams.Metadata = e.metadataCollector.Collect(ctx)
	}

	if mutation.CreatedAt != nil {
		ts := mutation.CreatedAt.UTC()
		createParams.Clock = func() time.Time { return ts }
	}

	// A fenced mutation stays newer than its target's observed version even
	// when the replacement process's clock is behind its predecessor's.
	fenceWriteClock(ctx, conceptMeta.Name, id, &createParams)

	// A write carrying a fence (fencedWrite), or one that owes an account
	// change record, runs in one transaction: the fence check, the row and
	// the record commit together or not at all. Other writes keep the
	// single-statement path below.
	var result memorynodes.Node
	// A WRITE THAT CHANGES A ROW'S RECORDED ACCOUNT owes its followers a change
	// record (and, for a person's re-tag, a ledger line), written in the write's
	// own transaction so the change and the record commit together. The record
	// is also the request: the assignment job folds it into full passes of the
	// follower kinds itself, and this write touches no progress row
	// (account_follow.go, accountChangeFor). That is a re-tag of a row that
	// carries the list of accounts and a kind's own mutation; the governed move
	// writes its own (account_move.go).
	follow := accountChangeFor(e, conceptMeta, organizationPrior, payload, accountDeltaBefore.namedList, actingPerson(ctx))
	if fencedWrite(ctx) || follow != nil || adds != nil {
		txErr := e.runInWriteTx(ctx, func(txStore memorynodes.Store) error {
			create := func(ctx context.Context) (createErr error) {
				result, createErr = conceptMeta.Create(ctx, txStore, createParams)
				return createErr
			}
			if adds != nil {
				if addErr := adds.store(ctx, txStore, create); addErr != nil {
					return addErr
				}
			} else if createErr := create(ctx); createErr != nil {
				return createErr
			}
			if follow != nil {
				return follow.apply(ctx, txStore, result.ID)
			}
			return nil
		})
		if txErr != nil {
			return nil, meta, txErr
		}
	} else {
		store := newBunStore(e.database())
		created, createErr := conceptMeta.Create(ctx, store, createParams)
		if createErr != nil {
			return nil, meta, createErr
		}
		result = created
	}

	created := memorynodes.MemoryNode{
		ID:        result.ID,
		Concept:   result.Concept,
		Type:      result.Type,
		CreatedAt: result.CreatedAt,
		CreatedBy: result.CreatedBy,
		Schema:    result.Schema,
		Payload:   result.Payload,
	}

	apiNode, err := toAPIMemoryNode(&created)
	if err != nil {
		return nil, meta, err
	}

	// Emit node created event
	// Flatten node payload fields into event for easier filter access
	// This allows filters to use "participantType==\"human\"" instead of "payload.participantType==\"human\""
	eventPayload := map[string]any{
		"id":       result.ID,
		"nodeId":   result.ID, // Alias for backward compatibility
		"actor":    actor,
		"nodeType": result.Type,
	}
	// Unmarshal and flatten node payload fields for direct filter access
	var payloadMap map[string]any
	if len(result.Payload) > 0 {
		_ = json.Unmarshal(result.Payload, &payloadMap)
	}
	flattenOnto(eventPayload, payloadMap, conceptMeta.Name)
	// Keep full payload for reference (nested access still works)
	eventPayload["payload"] = payloadMap
	// The version's own time (see eventVersionTime). After the flatten,
	// like firstVersion below, so no payload field can stand in for it.
	eventPayload["createdAt"] = eventVersionTime(result.CreatedAt)
	// firstVersion: did THIS write materialise the row's first version?
	// Every write publishes graph.node.created (append-only), so the
	// topic cannot say "a row was created" -- this can, and costs nothing:
	// it is the prior-version read above (loadPriorRow), and a write
	// with no explicit id is a new row by construction. Set after the
	// flatten, like oldStatus on .updated, so a payload field of the same
	// name cannot shadow it. Two writes RACING on a new id both read "no
	// prior" and both say true; a consumer that must act once per row
	// closes that with a claim.
	eventPayload["firstVersion"] = !meta.priorExisted

	// What was kept of this concept goes BEFORE the write is announced:
	// whoever hears of it asks at once, and must not be answered from before
	// it, by a kept "there is no such row" least of all.
	//
	// That emits the dedicated cache-invalidation event
	// on its own broadcast channel. ONLY the result-cache evictor
	// subscribes, and a single cache.invalidate.* routing rule forwards
	// it to every node -- so cross-node eviction needs no per-concept
	// graph forwarding (which would risk double-firing automations on
	// sibling replicas). Same commit point as the graph-write publish.
	//
	// SYNCHRONOUS LOCALLY. InvalidateCacheForConcept evicts exactly this
	// concept's dependent entries inline, before this function returns, and
	// then publishes for the siblings. The inline half is load-bearing:
	// Publish delivers to subscribers in separate goroutines, so relying on
	// the local subscriber alone would race a client's read-your-writes.
	e.InvalidateCacheForConcept(conceptMeta.Name)
	e.publishGraphWriteEvent(
		ctx,
		events.BuildTopicWithConcept(events.TopicGraphNodeCreated, conceptMeta.Name),
		events.KindNodeCreated,
		eventPayload,
		actor,
	)

	if adds != nil {
		e.announceAccountAccessWrites(ctx, adds.by, adds.written)
	}

	// THE CREATOR OF A CLIENT ACCOUNT the primary owner stood in for gets a
	// Developer place in it (account_stand_in.go). After the row is stored
	// and announced, so the place follows an account that exists; only on
	// the account's first version, since an update never moves the owner.
	// placeCreatorAfterCreate reads the stored row to learn whether the store
	// stood somebody in, and never fails this write.
	if conceptMeta.Name == conceptAccountsAccount && !meta.priorExisted {
		e.placeCreatorAfterCreate(ctx, result.ID, payload)
	}

	bundle := &memqlv1.GraphBundle{
		Nodes:   []*memqlv1.MemoryNode{apiNode},
		RootIds: []string{apiNode.Id},
	}

	// Capture the final written payload for executeUpdate's transition
	// event (avoids a re-read). result.Payload is the validated, stored
	// payload after merge + server-side stamps.
	if len(result.Payload) > 0 {
		meta.finalPayloadJSON = string(result.Payload)
	}

	// Tell a caller watching for writes that one committed. The single
	// write path is the single report.
	common.NotifyWrite(ctx, conceptMeta.Name, apiNode.Id)

	return newExecuteResult(bundle), meta, nil
}

// flattenOnto puts the fields of a row, each by its own name, onto the event of a write
// to it, and says of which kind the row is. A field goes before a word of the event that
// is called the same, but not before that one: whoever is told of the event is judged by
// the rule of the kind that it names.
func flattenOnto(event, fields map[string]any, kind string) {
	maps.Copy(event, fields)
	event["concept"] = kind
}

// namingThePerson puts whose row it was behind the error of a write to a
// person's row, whatever failed. A sweep changes many people and goes on past
// the one it cannot, so the error on the log line is all that says who was left
// (accountDeletionSweep), and neither a rule of the store nor a full disk names
// anybody.
func namingThePerson(conceptName, id string, err error) error {
	if err == nil || conceptName != conceptIdentityUser || strings.TrimSpace(id) == "" {
		return err
	}
	person := conceptIdentityUser + ":" + BareShortId(id)
	if strings.Contains(err.Error(), person) {
		return err
	}
	return fmt.Errorf("%w (%s)", err, person)
}

// incomingLookupTarget is the row target for an INCOMING relationship lookup
// -- "which rows point AT these ids".
//
// Deriving it from `len(values)`, the count of SOURCE ids, is right for a
// lookup by id: each id resolves to at most one row, so the two counts
// coincide. It is wrong here by construction. The answer to "which rows
// name this parent" is not bounded by how many parents were asked about --
// one parent with ten children would resolve to exactly ONE, because
// len(values) is 1, and the other nine would never be scanned. No error and no
// short-read signal: a traversal that answers "this row has one child" about
// a row with ten.
//
// The correct bound is the QUERY's, and the caller already carries it: every
// relationship resolver threads the traversal's `limit` down from
// evaluateRelationshipExpression, which receives the query's effective limit
// (clamped to MaxResults at executor.go's entry, or MaxResults itself for the
// graph-expansion callers). So the target IS that limit, and an absent one
// (<= 0) is left for executeFilterQuery to fill from MaxWindow -- the engine's
// own bound on an unbounded read, which is the only honest answer when the
// query states none.
//
// This composes with executeFilterQuery's own collapse rather than
// duplicating it: its SQL enumerates the result set, so its LIMIT bounds
// distinct ids instead of raw versions -- a correct scan. This is the number
// that scan is bounded TO, and a correct scan bounded to an incorrect target
// is still wrong.
func incomingLookupTarget(limit int) int {
	if limit < 0 {
		return 0
	}
	return limit
}

// fetchNodesByIds answers an OUTGOING relationship question: the rows that these
// ids name, the newest of them where there are more than limit. A row counts when
// the reader is shown it, and for an earlier time when they are shown it as it
// stands now as well (shownAsItStands). An id whose row they are not shown is left
// out like an id that names none.
func (e *MemQLEngine) fetchNodesByIds(ctx context.Context, ids []string, timestamp *time.Time, allowed map[string]map[string]struct{}, limit int) ([]memorynodes.MemoryNode, error) {
	unique := uniqueStrings(ids)
	found := make([]memorynodes.MemoryNode, 0, len(unique))
	for some := range slices.Chunk(unique, max(e.config.MaxWindow, 1)) {
		latest, err := e.loadLatestNodes(ctx, some, timestamp)
		if err != nil {
			return nil, err
		}
		shownNow, err := e.shownAsItStands(ctx, some, timestamp)
		if err != nil {
			return nil, err
		}
		for _, id := range some {
			node, ok := latest[id]
			if !ok {
				if timestamp == nil && e.Component != nil && e.Logger != nil {
					e.Logger.Log(ctx, missingReferenceLevel(missingReferenceKind(id, allowed[id])),
						"memql reference missing; skipping node", "id", id, "concept_allowlist", allowed[id])
				}
				continue
			}
			conceptMeta, err := e.conceptForNode(node)
			if err != nil || !readerIsShown(ctx, node) || !shownNow(id) {
				continue
			}
			if !namesTheKind(allowed[id], conceptMeta.Name) {
				return nil, fmt.Errorf("node %q resolved to concept %q which is not allowed for this relationship", id, conceptMeta.Name)
			}
			found = append(found, asTold(ctx, node))
		}
	}
	return newestOf(found, limit)
}

// namesTheKind reports whether a relationship allows a row of the kind. No kinds
// at all allow any.
func namesTheKind(allowed map[string]struct{}, kind string) bool {
	for name := range allowed {
		if strings.EqualFold(kind, strings.TrimSpace(name)) {
			return true
		}
	}
	return len(allowed) == 0
}

// newestOf is each of these rows once, the newest first, and no more than limit
// of them.
func newestOf(nodes []memorynodes.MemoryNode, limit int) ([]memorynodes.MemoryNode, error) {
	sorted, err := mapToSortedSlice(nodesToMap(nodes), nil)
	return trimNodeResults(sorted, limit), err
}

// fetchNodesByJSONFieldValues answers an INCOMING relationship question:
// which rows of `conceptName` carry one of `values` at `fieldPath`, whether
// that field holds a single id or an ARRAY of them. It backs childOf, the
// incoming branches of owns / references / createdBy, and the alias/equals
// canonical lookup -- every one of which is many-rows-per-value, so the target
// comes from incomingLookupTarget and never from len(values).
func (e *MemQLEngine) fetchNodesByJSONFieldValues(ctx context.Context, conceptName string, fieldPath []string, values []string, timestamp *time.Time, limit int) ([]memorynodes.MemoryNode, error) {
	unique := uniqueStrings(values)
	if len(unique) == 0 {
		return nil, nil
	}

	pathExpr, err := buildJSONPathExpression(fieldPath)
	if err != nil {
		return nil, err
	}
	jsonbExpr, err := buildJSONBPathExpression(fieldPath)
	if err != nil {
		return nil, err
	}

	// A relationship field holds EITHER one id or an array of them, and the
	// same declaration is read from both ends: `owns` over memberIds resolves
	// element-wise going out, so it has to match element-wise coming back.
	//
	// The scalar comparison alone cannot do that. `#>>` renders an array as
	// its JSON TEXT -- `["v1:x:cadet:a","v1:x:cadet:b"]` -- which can never
	// equal a single member id, so on its own every INCOMING lookup against
	// an array-valued field would answer "nobody", with no error and no
	// warning, while the outgoing half of the very same declaration worked.
	//
	// Two branches rather than containment alone: jsonb_exists_any also
	// matches an OBJECT's top-level keys and does not match a numeric scalar,
	// so gating it on jsonb_typeof leaves the scalar path a plain scalar
	// comparison. This is a RELATIONSHIP lookup and deliberately element-wise;
	// the payload `in` operator does not compile to this shape (`in` is typed
	// equality against each list element, so a payload array never "overlaps"
	// a list there).
	expr := fmt.Sprintf(
		"(concept = ? AND ((jsonb_typeof(%s) = 'array' AND jsonb_exists_any(%s, ?::text[])) OR (%s IN (?))))",
		jsonbExpr, jsonbExpr, pathExpr,
	)
	conceptName = strings.TrimSpace(conceptName)
	args := []any{conceptName, pq.Array(unique), bun.In(unique)}

	return e.executeFilterQuery(ctx, []string{conceptName}, compiledExpression{sql: expr, args: args}, timestamp, incomingLookupTarget(limit), nil)
}

// fetchNodesByNodeFieldValues is fetchNodesByJSONFieldValues over a table
// COLUMN rather than a payload path -- `createdBy` is the only one
// mapNodeFieldToColumn admits. It backs resolveCreatedBy's incoming branch
// ("which rows did this identity create"), which is one-source-to-many by
// definition, so it takes the same target derivation.
func (e *MemQLEngine) fetchNodesByNodeFieldValues(ctx context.Context, conceptName string, field string, values []string, timestamp *time.Time, limit int) ([]memorynodes.MemoryNode, error) {
	unique := uniqueStrings(values)
	if len(unique) == 0 {
		return nil, nil
	}

	column, err := mapNodeFieldToColumn(field)
	if err != nil {
		return nil, err
	}

	expr := fmt.Sprintf("(concept = ? AND %s IN (?))", column)
	conceptName = strings.TrimSpace(conceptName)
	args := []any{conceptName, bun.In(unique)}

	return e.executeFilterQuery(ctx, []string{conceptName}, compiledExpression{sql: expr, args: args}, timestamp, incomingLookupTarget(limit), nil)
}

// loadLatestNodes reads the latest version of each id, at or before timestamp
// when one is given.
//
// It filters on `id IN (?)` and an optional `createdAt <= ?` and nothing else:
// no concept, no filter, no authz. latestMatchingNodes then decides by what comes
// back, and in a read of the present INSTALLS it as the result row, overwriting
// the version the scan selected. So a predicate that lives only in the scan's
// WHERE clause says nothing about the version this returns. Its callers that
// answer somebody, latestMatchingNodes, fetchNodesByIds and shownAsItStands, each
// ask the row gate of that one. seedRowIsCurrent asks nobody's: it shows the row to
// nobody.
func (e *MemQLEngine) loadLatestNodes(ctx context.Context, ids []string, timestamp *time.Time) (map[string]memorynodes.MemoryNode, error) {
	db := e.database()
	if db == nil {
		return nil, fmt.Errorf("memory engine database not configured")
	}

	unique := uniqueStrings(ids)
	if len(unique) == 0 {
		return map[string]memorynodes.MemoryNode{}, nil
	}

	if ctx == nil {
		ctx = context.Background()
	}

	if len(unique) == 1 {
		// Keep key and payload reads in one database snapshot. The stored
		// reader reuses the key plan and prunes payload chunks at plan time.
		// Batch admission retains its existing bounded lateral probes below.
		var rows []memorynodes.MemoryNode
		if err := db.NewRaw(`SELECT * FROM public.memql_latest_node(?::text, ?::timestamptz)`, unique[0], timestamp).Scan(ctx, &rows); err != nil {
			return nil, err
		}
		return nodesToMap(rows), nil
	}

	// Collapse covering-index keys first. Selecting every historical payload
	// here would undo the read-path optimization as soon as candidates are
	// rechecked against their true latest version.
	keys := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).ModelTableExpr(`"MemoryNodes" AS mn`).
		Column("id", "createdAt").DistinctOn("id").
		OrderExpr(`id ASC, "createdAt" DESC`).Where("id IN (?)", bun.In(unique))
	if timestamp != nil {
		keys = keys.Where(`"createdAt" <= ?`, timestamp.UTC())
	}
	var latest []memorynodes.MemoryNode
	query := db.NewSelect().Model(&latest).
		ModelTableExpr("(?) AS latest_keys", keys).
		Join(`JOIN LATERAL (SELECT * FROM "MemoryNodes" AS observed WHERE id=latest_keys.id AND "createdAt"=latest_keys."createdAt" LIMIT 1) AS mn ON true`)

	if err := query.Scan(ctx); err != nil {
		return nil, err
	}

	result := make(map[string]memorynodes.MemoryNode, len(latest))
	for _, node := range latest {
		id := strings.TrimSpace(node.ID)
		if id == "" {
			continue
		}
		result[id] = node
	}

	return result, nil
}

// checkNodeExists reports whether any version of (concept, id) is stored. Its
// caller is previewInsert, which derives a CONTENT-ADDRESSED id from the
// normalized payload and reports back whether that id is already taken.
//
// NOT FILTERED BY ANY READ RULE, AND MUST NEVER BE, for the same reason
// loadPriorPayload is not. A filter here makes this answer "free" about an id
// a hidden row already occupies; the caller, told the id is unused, inserts --
// and the append-only store puts that write on top of the hidden row as a new
// version of it. The row it was told did not exist is the row it silently
// overwrote.
//
// This is the collision probe. A collision probe that cannot see half the rows
// is not a narrower probe, it is a wrong answer.
func (e *MemQLEngine) checkNodeExists(ctx context.Context, conceptName, id string) bool {
	if e.db == nil {
		return false
	}

	count, err := e.db.NewSelect().
		Model((*memorynodes.MemoryNode)(nil)).
		Where("concept = ? AND id = ?", conceptName, id).
		Limit(1).
		Count(ctx)

	return err == nil && count > 0
}
