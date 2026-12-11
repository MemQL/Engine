package memql

// A NON-PRINCIPAL CANNOT OWN A ROW, AND A SYSTEM ACTOR'S WRITE
// NEVER CHANGES WHO OWNS AN EXISTING ROW.
//
// A write made by a non-principal -- a system actor, or trusted server-side
// Go running as one -- that stamps its own synthetic id into a declared owner
// field has that stamp undone, and produces a cluster-owned row instead.
//
// WHY. The rank rules resolve the OWNER'S RANK, and a synthetic id resolves
// to no principal and therefore to no rank, so a system-owned row would be a
// row whose visibility nothing can reason about. The cluster's own rows are
// unowned.
//
// IT ONLY EVER UNDOES THE ACTOR'S OWN ID. There is no path here that names a
// THIRD party, which is the property the owner gate is actually about; an
// operator writing a user's row arrives with that user's id in the payload,
// it is not the caller's own, and nothing is touched.
//
// WHAT THE UNDO PUTS BACK DEPENDS ON WHETHER THE ROW EXISTED.
//
//   - A CREATE has no owner to keep, so the stamp becomes present-and-empty:
//     "the caller owns it or nobody does".
//   - A WRITE TO AN EXISTING ROW keeps the owner the row was STORED with,
//     exactly -- a present value, a present-and-empty one, or no key at all.
//     Blanking there would be a transfer of ownership nobody asked for: every
//     owned-tier mutation re-stamps `ownerUserId: actor.userId`, an
//     automation runs as a synthetic actor at internal origin, and the
//     read-merge has already written the stamp over the stored owner. So the
//     stored owner is captured before the read-merge (captureRowOwnerBefore,
//     in executeWrite).
//   - A stored owner that IS the actor's own id is a row this rule repairs,
//     so it is blanked rather than restored.
//
// THE DISCRIMINATOR IS AccessContext.Synthetic, AND NOT Unranked -- the two
// are different properties and this rule needs the narrower one.
//
// Unranked says "the rank rules do not govern this actor"; Synthetic says
// "this actor can never be a row's owner". Borrowed authority
// (ContextWithUserActor) is the first and not the second: its RoleWriter is a
// stand-in, but its UserId is a real person's and rows it creates are theirs.
// Keying this on Unranked would blank `ownerUserId` on every row written
// through borrowed authority, leaving them owned by nobody.
//
// AND IT IS NOT AN ID PREFIX EITHER. A `system:` prefix exists so a log line
// is legible; it is not a protocol, and inferring an authorization decision
// from a string shape is how a value somebody can influence becomes a
// permission. The flag is set by the three SYNTHETIC constructors and by
// nothing a request can reach. (`ContextWithUserActor` IS request-reachable,
// which is exactly why the discriminator is Synthetic and not Unranked.)

import (
	"context"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// rowOwnerBefore is the owner field of the row a write lands on, as it was
// STORED. It is captured before the read-merge, after which a stored owner and
// a freshly stamped one are the same map entry. The zero value is a create: no
// row existed, so there is no owner to keep.
type rowOwnerBefore struct {
	field   string // the concept's declared owner field; "" for a create
	value   any
	present bool
}

// captureRowOwnerBefore reads the declared owner field off a stored row. It is
// the one capture both restores in executeWrite use -- the organization
// boundary's and the undo below -- so the two cannot disagree about what the
// row was stored with.
func captureRowOwnerBefore(conceptName string, stored map[string]any) rowOwnerBefore {
	decl := rowAuthzDeclFor(conceptName)
	if decl == nil || decl.Owner == "" {
		return rowOwnerBefore{}
	}
	value, present := stored[decl.Owner]
	return rowOwnerBefore{field: decl.Owner, value: value, present: present}
}

// restore puts the stored owner back exactly: its value, present-and-empty
// included, or no key at all when the row had none.
func (b rowOwnerBefore) restore(payload map[string]any) {
	if b.field == "" {
		return
	}
	if b.present {
		payload[b.field] = b.value
	} else {
		delete(payload, b.field)
	}
}

// undoNonPrincipalOwnerStamp undoes a declared owner field that a
// non-principal actor just stamped with its own synthetic id: on a create it
// blanks it, and on a write to an existing row (before names that row's stored
// owner) it restores what the row was stored with.
//
// Runs BESIDE stampRowAuthzOwner in executeWrite, which is to say BEFORE
// canonicalizeRelationshipFields -- load-bearing: the stamped value is still
// the BARE actor id at this point, and the comparison below expects that. After
// canonicalisation it would be `v1:identity:user:<id>` and the match would stop
// firing.
func undoNonPrincipalOwnerStamp(ctx context.Context, conceptName string, payload map[string]any, before rowOwnerBefore) {
	if payload == nil {
		return
	}
	ac, _ := auth.AccessFromContext(ctx)
	if ac == nil || !ac.Synthetic {
		return
	}
	decl := rowAuthzDeclFor(conceptName)
	if decl == nil || decl.Tier != langparser.RowAuthzOwned {
		return
	}
	field := strings.TrimSpace(decl.Owner)
	if field == "" || field == langparser.RowAuthzSelfOwnedField {
		// A tier naming no field, or the self-owned form whose "field" is
		// the row's own id -- there is no owner column to blank, and
		// deleting the id would be a different and much worse operation.
		return
	}
	stamped := strings.TrimSpace(stringFromAny(payload[field]))
	if stamped == "" {
		// Already cluster-owned. Nothing to undo, and deleting an absent
		// key would turn "present and empty" into "absent" -- which the
		// rank branch reads differently on purpose (an absent owner is
		// denied outright; a present-and-empty one is a deliberate
		// statement of cluster ownership).
		return
	}
	actor := strings.TrimSpace(ac.UserId)
	if !sameRowAuthzOwner(stamped, actor) {
		// Somebody else's id. A system actor provisioning a row FOR a user
		// is the case, and that row is genuinely theirs -- leaving it is
		// the whole reason this compares rather than blanking outright.
		return
	}
	// THE ROW EXISTED: it keeps the owner it was stored with.
	// Unless that owner IS this actor -- a row an earlier write of the same
	// actor left synthetic-owned, which the blank below repairs.
	if before.field == decl.Owner && !sameRowAuthzOwner(strings.TrimSpace(stringFromAny(before.value)), actor) {
		before.restore(payload)
		return
	}
	// A CREATE. Present-and-EMPTY rather than absent, deliberately. Both spell
	// "cluster-owned" to sameRowAuthzOwner, which refuses an empty owner
	// either way, but only the present form is a statement: the rank
	// branch admits a present-and-empty owner at the concept's declared
	// `unowned` floor and denies an absent one, because a row that never
	// said who owns it is not the same as a row that said "nobody".
	payload[field] = ""
}
