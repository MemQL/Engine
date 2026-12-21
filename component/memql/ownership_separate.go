package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
	"github.com/uptrace/bun"
)

// An instance claimed before the two owner roles existed has one owner, who
// cannot hand its organization to anybody. The installer separates the roles
// once, and can undo it while one person still holds both. Neither is for a
// signed-in person: no request reaches them.

// SeparateOwnership gives the one person who owns the instance and its
// organization the two roles, separately. record runs last in the same
// transaction, so what it records and the roles are kept together or not at
// all.
func (e *MemQLEngine) SeparateOwnership(ctx context.Context, record func(context.Context, *sql.Tx) error) error {
	return e.installOwnership(ctx, "ownership_separate", record)
}

// UndoSeparateOwnership makes the two roles one again and leaves the
// organization's row as SeparateOwnership found it. record is as there.
func (e *MemQLEngine) UndoSeparateOwnership(ctx context.Context, record func(context.Context, *sql.Tx) error) error {
	return e.installOwnership(ctx, "ownership_undo", record)
}

func (e *MemQLEngine) installOwnership(ctx context.Context, action string, record func(context.Context, *sql.Tx) error) error {
	separate := action == "ownership_separate"
	var written []memorynodes.Node
	err := e.database().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		s, err := loadAccountAccess(ctx, tx, "self")
		if err != nil {
			return err
		}
		owner := s.instanceOwner()
		switch {
		case separate && s.split():
			return errors.New("the two owner roles are already separate")
		case !separate && !s.split():
			return errors.New("the two owner roles are not separate")
		case owner == "":
			return errors.New("there has to be exactly one active Instance Owner")
		case s.owner() != owner:
			return errors.New("one person has to own both the instance and its organization")
		}

		ctx, w := e.newAccountAccessWriter(ctx, tx, s, "", accountAuthorityMutation{primaryOwner: owner, ownership: true}, "ownership")
		account := accountRowPayload(s.account)
		account["ownerUserId"], account["accessRevision"] = conceptIdentityUser+":"+owner, id.NewShortId()
		if separate {
			if err := w.placeOwner(ctx, owner); err != nil {
				return err
			}
			account["separateOwnership"] = true
			_, err = tx.ExecContext(ctx, "INSERT INTO identity_ownership(account_id,state) VALUES ('self','{}')")
		} else {
			var state ownerSettings
			var raw []byte
			if err := tx.QueryRowContext(ctx, "DELETE FROM identity_ownership WHERE account_id='self' RETURNING state").Scan(&raw); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &state); err != nil {
				return err
			}
			if state.Pending.Scope != "" && time.Now().Before(state.Pending.Expires) {
				return errors.New("an owner invitation is open: cancel it first")
			}
			delete(account, "separateOwnership")
		}
		if err != nil {
			return err
		}
		if err := w.appendRow(ctx, conceptAccount, "self", account); err != nil {
			return err
		}
		if err := w.appendRow(ctx, conceptIdentityAuditEvent, id.NewShortId(), map[string]any{
			"occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "category": "admin", "action": action,
			"targetType": "account", "targetId": "self", "outcome": "success",
			"detail": map[string]any{"actor": "installer", "instance": owner, "organization": owner},
		}); err != nil {
			return err
		}
		written = w.written
		return record(ctx, tx.Tx)
	})
	if err == nil {
		e.announceAccountAccessWrites(ctx, "", written)
	}
	return err
}
