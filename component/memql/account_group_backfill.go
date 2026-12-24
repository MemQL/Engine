package memql

// THE ACCOUNTS' GROUPS, AT A NODE'S START.
//
// Every active account gets its group, and the groups of every archived one end.
// Automations cover an account as it is created, renamed and archived
// (dsl/accounts/automations.memql); this covers the ones already there, the self
// account included.
//
// # Why it is here and not an automation
//
// An automation fires on an EVENT. There is no event for an account that
// already exists, and none again for one that was written while no node was
// there to hear it, so without this a registry could hold accounts whose people
// can reach nothing, and archived ones whose groups go on, with every screen
// looking correct. The boot sweep is the only thing that closes that.
//
// # Idempotency is the builtins', not this loop's
//
// `groupEnsureForAccount` writes at acct-<accountShortId> and returns without
// writing when an active group is already there, and `groupArchiveForAccount`
// writes nothing where no group is active, so running this on every boot of
// every replica costs a few reads per account and writes nothing. That property
// belongs to the builtins rather than to any of their callers -- which is what
// makes it true for the automations and the sweep alike.
//
// # Best-effort, per row
//
// A failure on one account does not end the sweep: one malformed row must not
// stop every other account from getting its group, and a boot that refuses to
// finish because a client's name is odd is a worse failure than a missing
// group. What failed is tried again (SeedMaterializer.tryAgain).

import (
	"context"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// AccountGroupBackfillReport is what one sweep did.
type AccountGroupBackfillReport struct {
	// Scanned is the number of active accounts the sweep saw.
	Scanned int
	// Created is the number that gained a group, and Ended how many groups
	// of archived accounts were still active. Both are zero on every boot
	// after the first, which is the expected steady state rather than a
	// problem.
	Created, Ended int
	// Errors is one entry per account that failed, and never aborts the
	// pass.
	Errors []string
	// left is what failed, to be tried again.
	left []undone
}

// sweepAccounts is reconcileAccountGroups as a part of the start-up sweep.
func (m *SeedMaterializer) sweepAccounts(ctx context.Context) []undone {
	report, err := m.reconcileAccountGroups(ctx)
	if err != nil {
		return []undone{{"the accounts' groups", err, m.sweepAccounts}}
	}
	if report.Created+report.Ended > 0 && m.engine.Component != nil && m.engine.Logger != nil {
		m.engine.Logger.Info("seed materializer: account group backfill",
			"scanned", report.Scanned, "created", report.Created, "ended", report.Ended)
	}
	return report.left
}

// reconcileAccountGroups gives every active account its group, and ends the groups
// of every archived one.
func (m *SeedMaterializer) reconcileAccountGroups(ctx context.Context) (AccountGroupBackfillReport, error) {
	var report AccountGroupBackfillReport
	if m == nil || m.engine == nil {
		return report, fmt.Errorf("seed materializer: no engine")
	}
	// @serverOnly, so the origin stamp is what makes it run at all -- and
	// the system actor is what gives it an identity to run under. The two
	// are separate questions and both have to be answered here.
	asSweep := func(ctx context.Context) context.Context {
		return auth.ContextWithInternalOrigin(systemActorContext(ctx))
	}
	sweepCtx := asSweep(ctx)
	ids, err := m.everyId(sweepCtx, "accountsForGroupSweep")
	if err != nil {
		return report, err
	}
	archived, err := m.everyId(sweepCtx, "archivedAccountsForGroupSweep")
	if err != nil {
		return report, err
	}
	report.Scanned = len(ids)

	for _, accountId := range ids {
		created := false
		report.left = append(report.left, attempt(ctx, "group of "+accountId, func(ctx context.Context) (err error) {
			created, err = m.ensureGroupForAccount(asSweep(ctx), accountId)
			return err
		})...)
		if created {
			report.Created++
		}
	}
	for _, accountId := range archived {
		ended := 0
		report.left = append(report.left, attempt(ctx, "groups of "+accountId, func(ctx context.Context) (err error) {
			ended, err = m.endGroupsOfAccount(asSweep(ctx), accountId)
			return err
		})...)
		report.Ended += ended
	}
	users, err := m.listUserIds(sweepCtx)
	if err != nil {
		return report, err
	}
	for _, userID := range users {
		report.left = append(report.left, attempt(ctx, "operator "+userID, func(ctx context.Context) error {
			_, err := m.engine.Execute(asSweep(ctx), fmt.Sprintf(`builtin groupEnsureOperatorMembership(userId: %s)`, langparser.QuoteString(userID)))
			return err
		})...)
	}
	for _, failed := range report.left {
		report.Errors = append(report.Errors, fmt.Sprintf("%s: %v", failed.what, failed.why))
	}
	return report, nil
}

// ensureGroupForAccount calls the builtin and reads back whether it wrote.
//
// THROUGH THE BUILTIN, not by writing the row here. The automation, this sweep
// and any later caller must agree about what an account's group is named, what
// it is called and when it is skipped -- and three copies of that would
// disagree exactly when somebody changed one of them.
func (m *SeedMaterializer) ensureGroupForAccount(ctx context.Context, accountId string) (bool, error) {
	call := fmt.Sprintf(`builtin groupEnsureForAccount(accountId: %s)`, langparser.QuoteString(accountId))
	result, err := m.engine.Execute(ctx, call)
	if err != nil {
		return false, err
	}
	for _, row := range MaterializeRows(result) {
		if created, ok := row["created"].(bool); ok {
			return created, nil
		}
	}
	// A reply that does not say is reported as "not created" rather than
	// guessed at: the count is a report, and a report that inflates itself
	// on an unrecognised reply is worse than one that undercounts.
	return false, nil
}

// endGroupsOfAccount calls the builtin and reads back how many groups it ended.
//
// The builtin asks for the account's status itself, and an account that is active
// again since the sweep read its list has nothing to end: that is no failure, and
// nothing to try again.
func (m *SeedMaterializer) endGroupsOfAccount(ctx context.Context, accountId string) (ended int, err error) {
	result, err := m.engine.Execute(ctx, fmt.Sprintf(`builtin groupArchiveForAccount(accountId: %s)`, langparser.QuoteString(accountId)))
	if err != nil {
		if strings.Contains(err.Error(), "group_account_active") {
			return 0, nil
		}
		return 0, err
	}
	for _, row := range MaterializeRows(result) {
		if n, ok := row["groupsArchived"].(float64); ok {
			ended += int(n)
		}
	}
	return ended, nil
}
