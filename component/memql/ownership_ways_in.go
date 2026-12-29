package memql

import (
	"context"
	"fmt"
	"slices"
	"time"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
	"github.com/uptrace/bun"
)

// endWaysInOthersMade ends each way to sign in as a person that somebody else made for
// them and that still works: a link that adds a passkey, a badge, a recovery key. They have
// just taken an owner role over or become the Manager, and whoever holds one of these would
// be the same. reason says for the log which.
//
// The row says who made it. One that does not name the person themselves is taken for
// somebody else's, the program's own recovery key among them. The sign-in node refuses each
// as it refuses one that the people page ended, and the log gets the entry of the people
// page's act, with who made it.
//
// A passkey stays: its row names the person, also when somebody else's link added it, so
// nothing here tells theirs from another. person is their row from before the change.
//
// Every use of a badge or a recovery key writes its row as it was read, and holds the row's
// versions for that (row_version_fence.go). So these are read again once the versions are held
// here. A use at the same moment is stored before, and kept in what ends, or it is refused.
// A link needs none of it: whatever is written on one closes it.
//
// The lock of all authority is held already, and comes before the ones of these rows, as when
// an address is shown (address_shown.go). Whoever writes a key never waits for it.
func (w *accountAccessWriter) endWaysInOthersMade(ctx context.Context, user string, person map[string]any, reason string, now time.Time) error {
	for _, concept := range []string{conceptIdentityEnrolmentToken, conceptIdentityIdentity} {
		ways, err := w.waysInOthersMade(ctx, concept, user, now)
		if err == nil && concept == conceptIdentityIdentity && len(ways) > 0 {
			ids := make([]string, len(ways))
			for i, way := range ways {
				ids[i] = way.id
			}
			slices.Sort(ids)
			if err = lockVersionsOfRows(ctx, w.tx, ids); err == nil {
				ways, err = w.waysInOthersMade(ctx, concept, user, now)
			}
		}
		if err != nil {
			return err
		}
		for _, way := range ways {
			if err := w.appendRow(ctx, concept, way.id, way.ended); err != nil {
				return fmt.Errorf("ownership: ending %s that somebody else made (%s): %w", way.kind, way.id, err)
			}
			if err := w.appendRow(ctx, conceptIdentityAuditEvent, id.NewShortId(), map[string]any{
				"occurredAt": now.Format(time.RFC3339Nano), "category": way.category, "action": way.action, "outcome": "success",
				"actorUserId": conceptIdentityUser + ":" + user, "actorEmail": person["primaryEmail"], "actorRole": person["role"],
				"targetType": "user", "targetId": user, "targetEmail": person["primaryEmail"], "correlationId": w.correlationId,
				"detail": map[string]any{way.named: concept + ":" + BareShortId(way.id), "madeBy": way.madeBy, "reason": reason},
			}); err != nil {
				return fmt.Errorf("ownership: recording the end of a way in: %w", err)
			}
		}
	}
	return nil
}

// wayInOfOthers is a row that somebody else made and that still signs somebody in as the
// person: its whole id as it is stored, what it says once it is over, what the audit log says,
// and which kind it is, for the log of the node.
type wayInOfOthers struct {
	id                              string
	ended                           map[string]any
	madeBy, category, action, named string
	kind                            string
}

// waysInOthersMade finds them among the person's rows of one kind.
func (w *accountAccessWriter) waysInOthersMade(ctx context.Context, concept, user string, now time.Time) ([]wayInOfOthers, error) {
	// The filter runs before the newest version is taken, as for a membership: a
	// row keeps the person whom it signs in.
	var rows []memorynodes.MemoryNode
	if err := w.tx.NewSelect().Model(&rows).DistinctOn("id").Where("concept = ?", concept).
		Where("payload->>'userId' IN (?)", bun.In([]string{user, conceptIdentityUser + ":" + user})).
		OrderExpr(`id ASC, "createdAt" DESC`).Scan(ctx); err != nil {
		return nil, err
	}
	var ways []wayInOfOthers
	for _, row := range rows {
		p := accountRowPayload(row)
		way := wayInOfOthers{id: row.ID, ended: p}
		if concept == conceptIdentityEnrolmentToken {
			if !openEnrolmentLink(p, now) {
				continue
			}
			way.madeBy, way.category, way.action, way.named = stringFromAny(p["issuedBy"]), "admin", "enrolment_link_revoked", "enrolmentTokenId"
			way.kind = "a link for a passkey"
			p["revokedAt"] = now.Format(time.RFC3339Nano)
		} else {
			// One that does not say whether it is active works.
			if active, said := p["active"]; said && !boolFromAny(active) {
				continue
			}
			holds, _ := p["credentials"].(map[string]any)
			switch p["identityType"] {
			case "badge":
				way.madeBy, way.category, way.action, way.named = stringFromAny(holds["registeredBy"]), "identity", "badge_revoked", "identityId"
				way.kind = "a badge"
			case "recovery_key":
				way.madeBy, way.category, way.action, way.named = stringFromAny(holds["mintedBy"]), "admin", "recovery_key_revoked", "recoveryKeyId"
				way.kind = "a recovery key"
			default:
				continue
			}
			p["active"] = false
		}
		if BareShortId(way.madeBy) != user {
			ways = append(ways, way)
		}
	}
	return ways, nil
}

// openEnrolmentLink reports whether a link still adds a passkey, going by its row. It is
// what the sign-in node goes by (Row.State, component/identity/enrolment), where a time
// that is not there or cannot be read counts as none.
func openEnrolmentLink(p map[string]any, now time.Time) bool {
	at := func(field string) time.Time {
		t, _ := time.Parse(time.RFC3339Nano, stringFromAny(p[field]))
		return t
	}
	expires := at("expiresAt")
	return at("consumedAt").IsZero() && at("revokedAt").IsZero() && (expires.IsZero() || !now.After(expires))
}
