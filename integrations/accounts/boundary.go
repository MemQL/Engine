package accounts

// boundary.go -- whose account a bulk tool may open.
//
// The inventory and the move calls read an account whole: every kind of row,
// straight from storage, with no per-row admission. The part
// (`execute app:accounts/...`) opens the tool; it says nothing about WHICH
// account. So every handler here that is handed an account asks the engine
// whether the caller may handle that account's rows in bulk
// (memql.MemQLEngine.AccountBulkAccess) right after it has parsed the id and
// before it reads anything. The engine's rule is the account's own word: its
// Owner and its Developers, for the primary account whoever holds the part,
// and with an owner of its own whoever has more than a Viewer's place there,
// the cluster acting for itself, and an organization operator the boundary
// does not judge (the operator credential among them, which stays outside the
// boundary). A primary person's own session is judged and takes the account's
// word like anybody else.
//
// A REFUSAL AND A MISSING THING READ THE SAME. An account the caller may not
// open answers errAccountAccess whether or not it exists. Telling them apart
// would tell a person outside a client account which accounts exist. The
// primary account is always there, and is refused in words of its own.
//
// ROWS IN NO ACCOUNT COUNT AS THE PRIMARY ACCOUNT'S, so whoever lists them
// (accountRows with an empty account) or decides that one stays so
// (accountConflictLeaveOut) is asked about that one. accountUnplaced says how
// many there are and which of them wait for a decision, and is the part's
// alone. A conflict's candidates and detail name accounts, and a person the
// boundary judges is told only the ones in their allowed set (conflictView).
//
// Tests: boundary_db_test.go, conflict_view_db_test.go, and
// component/memql/account_move_boundary_db_test.go for the rule and the move's
// own second ask.

import (
	"context"
	"errors"
	"strings"

	"github.com/MemQL/Engine/component/memql"
)

// errAccountAccess is the one refusal a bulk tool gives for an account the
// caller may not open, and for one that does not exist; errPrimaryAccess is the
// primary account's, which a Member may open.
var (
	errAccountAccess = errors.New("account_access_refused: this needs you in that account as its owner or a developer")
	errPrimaryAccess = errors.New("account_access_refused: this needs a role in the organization that is higher than a viewer's")
)

// refusedAccess is the refusal for this account, by its bare id; none is the
// rows in no account.
func refusedAccess(account string) error {
	if account == "" || account == primaryAccount {
		return errPrimaryAccess
	}
	return errAccountAccess
}

// allowed reports whether the caller may handle account's rows in bulk, by the
// engine's rule (memql.MemQLEngine.AccountBulkAccess) through the hook the
// plug-in wires (plugin.go). An integration built without the engine has no
// hook and refuses every account, the primary one included: a tool that cannot
// ask the rule must not answer as if it had been told yes.
func (i *Integration) allowed(ctx context.Context, account string) bool {
	return i != nil && i.accountAccess != nil && i.accountAccess(ctx, account)
}

// allowedUnplaced is allowed for the rows in no account.
func (i *Integration) allowedUnplaced(ctx context.Context) bool {
	return i.allowed(ctx, primaryAccount)
}

// conflictView is what the conflict rows one request reads may say about
// accounts. A conflict carries candidates, the accounts its row could belong
// to, and a detail the job may word from them, naming those accounts. Read
// whole, a conflict would tell a primary person outside a client account its
// id and what its rows are bound to, which AccountBulkAccess refuses them every
// other way.
type conflictView struct {
	// narrowed: the caller is told only the accounts in shown. False for a
	// caller the client boundary does not judge, who reads every conflict as
	// it is stored, as before.
	narrowed bool
	// shown is a judged person's allowed set, by bare id.
	shown map[string]bool
}

// conflictViewFor asks the engine once for the request
// (memql.MemQLEngine.ConflictAccountsShown). An integration built without the
// engine has no hook and names no account, for allowed's reason: a tool that
// cannot ask the rule must not answer as if it had been told every account is
// the caller's to hear about.
func (i *Integration) conflictViewFor(ctx context.Context) conflictView {
	if i == nil || i.conflictAccounts == nil {
		return conflictView{narrowed: true}
	}
	shown, narrowed := i.conflictAccounts(ctx)
	return conflictView{narrowed: narrowed, shown: shown}
}

// show is one conflict as the caller may read it: the candidates in their
// allowed set, and the detail only while every candidate is one of them. A
// detail beside a candidate they may not be told of is left empty, and so is
// one with no candidate to check it against (a conflict recorded before
// candidates were, whose detail may still name accounts): a client then words
// the conflict from its code. The rule does not read the code, so a kind added
// later is held to it too, an account-free detail included, which is dropped
// like any other once its candidate is hidden.
func (v conflictView) show(detail string, candidates []string) (string, []string) {
	if !v.narrowed {
		return detail, candidates
	}
	kept := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if v.shown[memql.BareShortId(strings.TrimSpace(candidate))] {
			kept = append(kept, candidate)
		}
	}
	if len(candidates) == 0 || len(kept) < len(candidates) {
		detail = ""
	}
	return detail, kept
}

// movableAccounts is every account the caller may handle in bulk among the
// cluster's accounts (listAccounts: every account row, and the primary account
// before its row exists), for accountMoves, which lists a move only when both
// of its accounts are among them or the move placed a row that had none.
func (i *Integration) movableAccounts(ctx context.Context, q memql.AccountQuerier) ([]string, error) {
	accounts, err := listAccounts(ctx, q)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(accounts))
	for _, a := range accounts {
		if i.allowed(ctx, a) {
			out = append(out, a)
		}
	}
	return out, nil
}
