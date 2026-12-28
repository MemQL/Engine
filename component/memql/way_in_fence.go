package memql

import (
	"context"
	"errors"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
)

// ErrBecameOwner refuses what the fence of a way in keeps from being stored.
var ErrBecameOwner = &BuiltinRefusal{
	Status:   7, // PermissionDenied
	Code:     "became_owner",
	Sentence: "that person is an owner by now, and only the Instance Owner can do this for them",
}

// CodeOwnerUnread is the code of the answer where nobody could say who the owners are. Nobody
// was refused, so whoever asks tries again.
const CodeOwnerUnread = "owner_unreadable"

// wayInFence is who makes a way to sign in as somebody else, and as whom.
type wayInFence struct{ madeBy, person string }
type wayInFenceKey struct{}

// ContextWithWayInFence is for storing what lets madeBy, or whoever they give it to, sign in as
// person: a link that adds a passkey, a badge, a recovery key. The mutation is stored only if
// person holds neither of the two owner roles, or if madeBy is the Instance Owner.
//
// Whether madeBy may make one is decided before it is stored, and person may take an owner role
// over in between. A handover ends what others made for whoever takes it over
// (endWaysInOthersMade), and it finds what is stored by then. So the mutation takes the lock of
// all authority before it reads who the owners are, and holds it until it is stored. It waits
// for a handover that is under way, and goes by what is there after it. One that begins later
// finds the way in, and ends it. Nothing is stored that may not be there, not for a moment.
//
// Like the fence of a row it restricts a write and grants nothing (row_version_fence.go). It is
// not for what somebody makes for themselves. Nor is it for the operator's key, which has no row
// to go by: whoever has no row is no owner here.
func ContextWithWayInFence(ctx context.Context, madeBy, person string) context.Context {
	return context.WithValue(ctx, wayInFenceKey{}, wayInFence{madeBy: madeBy, person: person})
}

func wayInFenceOf(ctx context.Context) (wayInFence, bool) {
	fence, fenced := ctx.Value(wayInFenceKey{}).(wayInFence)
	return fence, fenced
}

// checkWayInFence executes inside the mutation's own transaction, before the mutation takes the
// versions of a row (accountAuthorityLock says in which order the locks come). caller is the
// context of whoever asked, without the transaction's limit. It answers ErrBecameOwner, or that
// it could not be read, which says nothing about person.
func (e *MemQLEngine) checkWayInFence(ctx, caller context.Context, tx bun.Tx) error {
	fence, fenced := wayInFenceOf(ctx)
	if !fenced {
		return nil
	}
	may, err := e.mayStoreWayIn(ctx, tx, fence)
	if err != nil {
		return unreadRefusal(caller, CodeOwnerUnread, "who the owners are", err)
	}
	if !may {
		return ErrBecameOwner
	}
	return nil
}

func (e *MemQLEngine) mayStoreWayIn(ctx context.Context, tx bun.Tx, fence wayInFence) (bool, error) {
	if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
		return false, err
	}
	row, known, err := authorityRow(ctx, tx, conceptIdentityUser, fence.madeBy)
	maker := accountRowPayload(row)
	if err != nil || activeOwner(maker) {
		return err == nil, err
	}
	row, _, err = authorityRow(ctx, tx, conceptIdentityUser, fence.person)
	if err != nil {
		return false, err
	}
	person := accountRowPayload(row)
	if person == nil || known && maker == nil {
		return false, errors.New("the row of one of the two people cannot be read")
	}
	// As the rank tree has it, an owner who is suspended is one.
	if auth.PrincipalOf(fence.person, string(auth.StoredRoleInAnyState(person))).IsOwner {
		return false, nil
	}
	owns, err := e.IsSeparateOrganizationOwner(contextWithAuthorityTx(ctx, tx), fence.person)
	return err == nil && !owns, err
}
