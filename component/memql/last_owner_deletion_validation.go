package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/uptrace/bun"
)

// last_owner_deletion_validation.go -- no write may leave the cluster
// without an owner.
//
// # THE RISK
//
// `accountDeletionSweep` runs daily and calls `deleteUserHard` for every user
// whose 30-day cooldown has elapsed, whoever they are. If the last owner were
// among them and nothing counted owners on the deletion path,
// the cluster would wake up with no owner at all -- and no owner means no
// route back to owner, because promoting somebody requires an owner.
//
// THE GUARDS THAT EXIST DO NOT COVER THIS, and it is worth saying which ones,
// because from a distance they look like they would. `CanDeleteUser`
// (component/auth/rbac.go) refuses an owner deleting THEMSELVES, and
// `GovernPrincipal` (component/auth/rbac_governance.go) refuses an owner
// DEMOTING themselves. Both are self-action guards on the HTTP surface, both
// compare the actor against the target, and neither counts how many owners
// remain. The sweep is a cron under a system actor with no human in it at all,
// so neither is even on its path.
//
// # WHY IT IS LOAD-BEARING FOR THE RECOVERY KEY
//
// A recovery key is bound to one owner. Deleting that owner leaves a key that
// can never be redeemed -- the break-glass gate resolves a user that is
// soft-deleted and PII-scrubbed. So the recovery key would be silently
// voidable by an unrelated cron, which is the worst kind of broken: nothing
// fails, nothing logs, and the key stops working on a schedule.
//
// # WHY THE GUARD LIVES HERE
//
// At the row write, like validateIdentityCredentialActorScope. That placement
// covers the sweep AND a raw `mutation deleteUserHard(...)` over ExecuteQuery,
// which a DSL-side filter could not: the mutation takes the target id as a
// caller argument.
//
// # WHAT IT REFUSES, PRECISELY
//
// A write that would leave the cluster with ZERO active owners. That is
// narrower than "refuse deleting an owner": deleting one of two owners is
// fine, and deleting a non-owner is not this guard's business. It is also
// narrower than "refuse any deactivation" -- it fires only when the row being
// deactivated is an owner and is the last one.
//
// It deliberately does NOT consult the actor. A system-actor carve-out is what
// several sibling guards have, and it would defeat this one entirely: the
// sweep IS a system actor, and the sweep is the caller this exists to stop.
//
// # AND THE REQUEST THAT COMES BEFORE IT
//
// A person asks for the deletion of their own account a cooldown ahead of it
// (scheduleMyAccountDeletion). Taken from the last owner, that request would
// promise what the sweep then refuses every night, so it is refused as well, in
// a sentence that says what to do first. A request already on the row changes
// nothing about its other edits: only a write that puts one there is refused.
// Where roles decide, somebody who owns a client account is refused both as
// well, by the store (account_authority_store.go). Where places decide they are
// not, because nobody could hand it on.

const conceptIdentityUser = "v1:identity:user"

// ErrLastOwnerDeletion is returned when a write would remove the final owner.
var ErrLastOwnerDeletion = errors.New("refusing to deactivate the cluster's last owner")

// CodeLastOwner is what the last owner is told when they ask for the deletion of
// their account. A client keys its own words on it.
const CodeLastOwner = "last_owner"

// asksForDeletion reports whether a write to a person's row puts a request for
// the deletion of their account on it: a first one, or a later one over it. The
// write is what it changes, or the row as it leaves it.
func asksForDeletion(stored, written map[string]any) bool {
	at := strings.TrimSpace(stringFromAny(written["deletionScheduledAt"]))
	return at != "" && at != strings.TrimSpace(stringFromAny(stored["deletionScheduledAt"]))
}

// validateLastOwnerNotDeleted refuses a write that would leave no active owner,
// now or once the sweep carries out the request it makes.
//
// Contract:
//   - payload does not deactivate (no `active`, or `active` true) and the write
//     asks for no deletion: pass. This guard is about deletion, not about every
//     user write.
//   - the row is not an owner's: pass.
//   - another active owner remains: pass.
//   - it is the last active owner: refuse.
//
// meta holds the role read off the prior row during the read-merge, so a
// partial update that deactivates without re-passing `role` is still judged
// correctly. `deleteUserHard` is exactly that shape -- it writes `active:
// false` and nothing else.
func (e *MemQLEngine) validateLastOwnerNotDeleted(ctx context.Context, payload map[string]any, rowID string, meta writeMeta) error {
	// A non-bool `active` is a schema problem the validator will report. It is
	// not this guard's to diagnose.
	active, stated := payload["active"].(bool)
	deactivates := stated && !active
	if !deactivates && !meta.asksForDeletion {
		return nil
	}

	role := strings.ToLower(strings.TrimSpace(stringFromAny(payload["role"])))
	if role == "" {
		role = strings.ToLower(strings.TrimSpace(meta.priorUserRole))
	}
	if role != "owner" {
		return nil
	}

	remaining, err := e.countOtherActiveOwners(ctx, rowID)
	if err != nil {
		// FAIL CLOSED. A guard whose only job is "do not make the cluster
		// unrecoverable" must never read "I could not tell" as "go ahead" --
		// that would leave the cluster ownerless by a different route. A refused
		// deletion is retried by the next day's sweep at no cost; an
		// un-refused one is not undoable.
		return fmt.Errorf("%w: could not count the cluster's remaining owners, so the write is "+
			"refused rather than risked: %v", ErrLastOwnerDeletion, err)
	}
	if remaining > 0 {
		return nil
	}
	if !deactivates {
		return &BuiltinRefusal{
			Status: 9, // FailedPrecondition
			Code:   CodeLastOwner,
			Sentence: rowID + " is the only active owner, so this account cannot be deleted and the request is not taken. " +
				"Hand the ownership to somebody else first",
		}
	}

	return fmt.Errorf(
		"%w: %s is the only active owner, and deactivating them would leave the cluster with none. "+
			"Nothing could then promote a replacement, because promoting an owner requires an owner -- "+
			"and any recovery key bound to this user becomes permanently unredeemable, since the "+
			"break-glass gate resolves a row that is soft-deleted and PII-scrubbed. "+
			"Promote another user to owner first, then retry. See "+
			"component/memql/last_owner_deletion_validation.go.",
		ErrLastOwnerDeletion, rowID,
	)
}

// countOtherActiveOwners counts active owner rows OTHER than excludeID.
//
// Two steps, because rows are versioned: "has ever been an owner" and "is an
// owner now" are different questions and only the LATEST version of each id
// answers the second.
func (e *MemQLEngine) countOtherActiveOwners(ctx context.Context, excludeID string) (int, error) {
	db := e.database()
	if db == nil {
		return 0, fmt.Errorf("memory engine database not configured")
	}

	var candidates []string
	err := db.NewSelect().
		Model((*memorynodes.MemoryNode)(nil)).
		Column("id").
		Where("concept = ?", conceptIdentityUser).
		Where("payload->>'role' = ?", "owner").
		Distinct().
		Scan(ctx, &candidates)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, fmt.Errorf("scan owner candidates: %w", err)
	}
	if len(candidates) == 0 {
		return 0, nil
	}

	var nodes []memorynodes.MemoryNode
	err = db.NewSelect().
		Model(&nodes).
		Where("concept = ?", conceptIdentityUser).
		Where("id IN (?)", bun.In(candidates)).
		OrderExpr(`"createdAt" DESC`).
		Scan(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, fmt.Errorf("scan owner rows: %w", err)
	}

	// Compare BOTH id spellings. Stored ids are canonical
	// (`v1:identity:user:<shortId>`) and the mutation's own id is canonical at
	// this call site -- but a bare id reaching here would make this exclusion
	// silently miss, count the very row being deactivated as "another owner",
	// and PERMIT the deletion. That is failing open on the one guard whose
	// whole job is to fail closed, so the tolerance is cheap insurance rather
	// than defensive noise.
	exclude := strings.TrimSpace(excludeID)
	excludeCanonical := exclude
	if exclude != "" && !strings.HasPrefix(exclude, conceptIdentityUser+":") {
		excludeCanonical = conceptIdentityUser + ":" + exclude
	}
	excludeBare := strings.TrimPrefix(exclude, conceptIdentityUser+":")

	seen := make(map[string]struct{}, len(candidates))
	count := 0
	for i := range nodes {
		n := nodes[i]
		id := strings.TrimSpace(n.ID)
		if id == "" {
			continue
		}
		if id == exclude || id == excludeCanonical || strings.TrimPrefix(id, conceptIdentityUser+":") == excludeBare {
			continue
		}
		if _, done := seen[id]; done {
			continue // an older version of an id already decided
		}
		seen[id] = struct{}{}
		if latestRowIsActiveOwner(n) {
			count++
		}
	}
	return count, nil
}

func latestRowIsActiveOwner(n memorynodes.MemoryNode) bool {
	var payload map[string]any
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		// An unreadable row cannot be counted AS an owner. The caller's
		// fail-closed branch covers a query that errors outright; a single
		// malformed payload is not that, and counting it would be inventing an
		// owner that may not exist.
		return false
	}
	if role := strings.ToLower(strings.TrimSpace(string(auth.StoredRole(payload)))); role != "owner" {
		// The LATEST version may have been demoted away from owner, which is
		// exactly why the id-level scan alone is not an answer.
		return false
	}
	// `active` defaults true on the concept, so an absent value is active.
	if raw, present := payload["active"]; present {
		return boolFromAny(raw)
	}
	return true
}
