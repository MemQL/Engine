package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// address_shown.go -- what the sign-in node does about somebody whom the link of an
// invitation let in (component/memql, address_shown.go, says why). Two things: a sign-in
// that shows the address says so, before anything is made for it (AddressShown). And what
// lets somebody in who has not shown it yet is written only while they have not (AsRead),
// so that nothing which began before the address was shown is left when it is.

// AddressNotShown says that a link let the person in and that nobody has shown yet that
// the address is theirs.
func (u *UserRow) AddressNotShown() bool {
	return u != nil && u.LetInBy != "" && u.AddressShownAt.IsZero()
}

// ErrAccessEnded refuses what somebody's earlier access began: since then the person's own
// sign-in ended it, or their role changed.
var ErrAccessEnded = errors.New("identity: this access has ended since it was checked")

// addressAuthority is what an address is shown to: the engine, which ends what was before
// it in one write.
type addressAuthority interface {
	AddressShown(ctx context.Context, userID string, by memqlengine.AddressShownBy) (ended bool, err error)
}

// AddressShown is called by a sign-in that shows the person's address, a letter's or the
// directory's, before it makes a code or a session. It answers the person as they are
// afterwards. When it fails the sign-in must not go on.
func (s *Store) AddressShown(ctx context.Context, person *UserRow, by memqlengine.AddressShownBy) (*UserRow, error) {
	if !person.AddressNotShown() {
		return person, nil
	}
	failed := func(err error) (*UserRow, error) {
		s.warn("identity: the access from before an address was shown could not be ended, so nobody is signed in", "userId", person.ID, "error", err.Error())
		return nil, fmt.Errorf("identity.store: address shown: %w", err)
	}
	engine, ok := s.Engine.(addressAuthority)
	if !ok {
		return failed(errors.New("this node has no engine to end it"))
	}
	if _, err := engine.AddressShown(ctx, person.ID, by); err != nil {
		return failed(err)
	}
	now, err := s.LookupUserById(memqlengine.ContextWithFreshRead(ctx), person.ID)
	if err == nil && now == nil {
		err = errors.New("the person is not active")
	}
	if err != nil {
		return failed(err)
	}
	return now, nil
}

type personAsReadKey struct{}

type personAsRead struct {
	*UserRow
	unread error
}

// ContextWithPersonAsRead is ctx for a request that lets somebody in, with the person as
// they were read for it, or with why they could not be read. Whatever the store writes on it
// that lets them in is written for the person as they were then (AsRead). So the person is
// read BEFORE the last look at what they are let in by: a passkey that is looked at
// afterwards, or a code that is used up afterwards, is one that their own sign-in had not
// ended.
func ContextWithPersonAsRead(ctx context.Context, person *UserRow, unread error) context.Context {
	return context.WithValue(ctx, personAsReadKey{}, personAsRead{person, unread})
}

// AsRead writes something that lets somebody in. It holds the write to the person of ctx as
// they were read (ContextWithPersonAsRead): when their access ends at the same moment, or their
// role changes, nothing is written and the answer is ErrAccessEnded. It is that too when nobody
// was found: a passkey can be there without its person, whose handover was never stored.
// Where roles decide it is written, and refused where it is used.
// Nothing is written for a person who could not be read. Where no person was asked for it only
// writes.
//
// Something else on their row may change meanwhile, their name for one. That is no reason to
// refuse: the row is read again, and the write goes on while the access is the same.
func (s *Store) AsRead(ctx context.Context, write func(context.Context) error) error {
	read, asked := ctx.Value(personAsReadKey{}).(personAsRead)
	if read.unread != nil {
		return fmt.Errorf("identity.store: the person could not be read: %w", read.unread)
	}
	person := read.UserRow
	if person == nil && asked && auth.PlacesDecide() {
		return ErrAccessEnded
	}
	if person == nil {
		return write(ctx)
	}
	for {
		err := write(memqlengine.ContextWithRowVersionFence(ctx, "v1:identity:user", person.ID, person.version))
		if !memqlengine.IsRowVersionChanged(err) && !errors.Is(err, ErrApprovalRequestMoved) {
			return err
		}
		now, unread := s.LookupUserById(memqlengine.ContextWithFreshRead(ctx), person.ID)
		if unread != nil {
			return unread
		}
		if now == nil || now.RevocationEpoch != person.RevocationEpoch {
			return ErrAccessEnded
		}
		if now.version.Equal(person.version) {
			return err // something else that the write is held to has changed
		}
		person = now
	}
}
