package memql

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/MemQL/Engine/component/auth"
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
// organization's row as SeparateOwnership found it. record is as there. Where they are one
// and the page was opened by OpenOwnershipPage, it closes that.
func (e *MemQLEngine) UndoSeparateOwnership(ctx context.Context, record func(context.Context, *sql.Tx) error) error {
	err := e.installOwnership(ctx, "ownership_undo", record)
	if errors.Is(err, errRolesTogether) {
		if closed := e.installOwnershipPage(ctx, "ownership_close", record, nil); !errors.Is(closed, errPageNotOpen) {
			return closed
		}
	}
	return err
}

var (
	errRolesApart    = errors.New("the two owner roles are separate")
	errRolesTogether = errors.New("the two owner roles are not separate")
	errPageNotOpen   = errors.New("the ownership page is not open")
)

// takeOwnershipRows deletes the settings of the ownership page, those from where places decide and
// those from where roles do, and answers whether there were any. While an invitation is open in
// either it is an error.
func takeOwnershipRows(ctx context.Context, tx bun.Tx) (found bool, err error) {
	rows, err := tx.QueryContext(ctx, "DELETE FROM identity_ownership WHERE account_id IN ('self','instance') RETURNING state")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return false, err
		}
		var state ownerSettings
		if err := json.Unmarshal(raw, &state); err != nil {
			return false, err
		}
		if state.Pending.Scope != "" && time.Now().Before(state.Pending.Expires) {
			return false, errors.New("an owner invitation is open: cancel it first")
		}
		found = true
	}
	return found, rows.Err()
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
		case separate && s.rolesAreApart():
			return errors.New("the two owner roles are already separate")
		case !separate && !s.rolesAreApart():
			return errRolesTogether
		case owner == "":
			return errors.New("there has to be exactly one active Instance Owner")
		case s.namedOwner() != owner:
			return errors.New("one person has to own both the instance and its organization")
		}

		ctx, w := e.newAccountAccessWriter(ctx, tx, s, "", accountAuthorityMutation{primaryOwner: owner, ownership: true}, "ownership")
		w.by = "installer"
		roles := map[string]auth.AccountRole{}
		account := accountRowPayload(s.account)
		account["ownerUserId"], account["accessRevision"] = conceptIdentityUser+":"+owner, id.NewShortId()
		if separate {
			if err := w.placeOwner(ctx, owner); err != nil {
				return err
			}
			for user := range s.users {
				as, err := s.asIfActive(user)
				if err != nil {
					return err
				}
				roles[user] = as.role(user)
			}
			account["separateOwnership"] = true
			// An invitation to everything is over once the roles are apart.
			_, err = tx.ExecContext(ctx, "UPDATE identity_ownership SET state=state-'Pending' WHERE account_id='instance'")
			if err == nil {
				_, err = tx.ExecContext(ctx, "INSERT INTO identity_ownership(account_id,state) VALUES ('self','{}')")
			}
		} else {
			if _, err := takeOwnershipRows(ctx, tx); err != nil {
				return err
			}
			if s.managesWithoutInstanceRole() {
				return errors.New("somebody is an Admin or Developer of the organization and not of the instance: make them Member or Viewer first")
			}
			delete(account, "separateOwnership")
		}
		if err != nil {
			return err
		}
		if err := w.appendRow(ctx, conceptAccount, "self", account); err != nil {
			return err
		}
		if err := w.keepRoles(ctx, owner, roles); err != nil {
			return err
		}
		if err := w.recordInstaller(ctx, action, owner); err != nil {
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

// recordInstaller writes the entry of what the installer did into the log.
func (w *accountAccessWriter) recordInstaller(ctx context.Context, action, owner string) error {
	return w.appendRow(ctx, conceptIdentityAuditEvent, id.NewShortId(), map[string]any{
		"occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "category": "admin", "action": action,
		"targetType": "account", "targetId": "self", "outcome": "success", "correlationId": w.correlationId,
		"detail": map[string]any{"actor": w.by, "instance": owner, "organization": owner},
	})
}

// keepRoles gives back the roles people held in the organization by their
// instance role alone. Separated, such a role counts only with the approval of
// somebody in the organization, here its owner's. Whoever is suspended keeps
// theirs like everybody, and has it when they are active again.
func (w *accountAccessWriter) keepRoles(ctx context.Context, owner string, roles map[string]auth.AccountRole) error {
	installer := w.actor
	w.actor = owner
	defer func() { w.actor = installer }()
	for user, role := range roles {
		as, err := w.s.asIfActive(user)
		if err != nil {
			return err
		}
		if as.role(user) == role {
			continue
		}
		if err := w.writeMember(ctx, "acct-self", user, role, false, nil, "added"); err != nil {
			return err
		}
	}
	return nil
}

// managesWithoutInstanceRole is somebody who manages the organization's people
// by a role in it alone. Where the owner roles are one, everybody is there what
// their instance role is, and that role would end unsaid. It goes by the rows as
// they are stored, also where places decide, because the way back leads to roles.
func (s *accountAccessState) managesWithoutInstanceRole() bool {
	for user, row := range s.users {
		person := accountRowPayload(row)
		_, operator := auth.OlderRole(auth.Role(stringFromAny(person["role"])))
		if user == s.namedOwner() || operator || !activeAuthorityUser(person) {
			continue
		}
		// Such a role counts only when somebody in the organization approved it.
		member, _ := s.member(user)
		if auth.AccountRoleRank(approvedPrimaryRole(accountRowPayload(member), user)) >= auth.AccountRoleRank(auth.AccountAdmin) {
			return true
		}
	}
	return false
}

// OpenOwnershipPage opens the ownership page of an instance that was claimed without one, where
// places decide. It has one Owner already, so nothing changes about who owns what. record is
// as in SeparateOwnership. The undo of an earlier version leaves the page open and takes back
// what record recorded: then recordMissing records it again, and answers whether it was missing.
func (e *MemQLEngine) OpenOwnershipPage(ctx context.Context, record func(context.Context, *sql.Tx) error, recordMissing func(context.Context, *sql.Tx) (bool, error)) error {
	return e.installOwnershipPage(ctx, "ownership_open", record, recordMissing)
}

// CloseOwnershipPage takes that back. Where the two owner roles are still apart in the store it
// makes them one again (UndoSeparateOwnership).
func (e *MemQLEngine) CloseOwnershipPage(ctx context.Context, record func(context.Context, *sql.Tx) error) error {
	err := e.installOwnershipPage(ctx, "ownership_close", record, nil)
	if errors.Is(err, errRolesApart) {
		return e.installOwnership(ctx, "ownership_undo", record)
	}
	return err
}

func (e *MemQLEngine) installOwnershipPage(ctx context.Context, action string, record func(context.Context, *sql.Tx) error, recordMissing func(context.Context, *sql.Tx) (bool, error)) error {
	open := action == "ownership_open"
	var written []memorynodes.Node
	err := e.database().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		s, err := loadAccountAccess(ctx, tx, "self")
		if err != nil {
			return err
		}
		if !open && s.rolesAreApart() {
			return errRolesApart
		}
		owner := s.instanceOwner()
		if owner == "" {
			return errors.New("there has to be exactly one active Owner")
		}
		if open {
			state, err := json.Marshal(ownerSettings{Revision: id.NewShortId()})
			if err != nil {
				return err
			}
			added, err := tx.ExecContext(ctx, "INSERT INTO identity_ownership(account_id,state) VALUES (?,?::jsonb) ON CONFLICT DO NOTHING", s.ownershipRow(), string(state))
			if err != nil {
				return err
			}
			n, err := added.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				missing, err := recordMissing(ctx, tx.Tx)
				if err != nil || !missing {
					return cmp.Or(err, errors.New("the ownership page is already open"))
				}
				record = func(context.Context, *sql.Tx) error { return nil }
			}
		} else if was, err := takeOwnershipRows(ctx, tx); err != nil || !was {
			return cmp.Or(err, errPageNotOpen)
		}
		ctx, w := e.newAccountAccessWriter(ctx, tx, s, "", accountAuthorityMutation{}, "ownership")
		w.by = "installer"
		if err := w.recordInstaller(ctx, action, owner); err != nil {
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
