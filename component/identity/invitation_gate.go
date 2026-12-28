package identity

import (
	"context"
	"fmt"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// invitation_gate.go -- one at a time for everything that lets a person in by an
// invitation.
//
// Whether an invitation still stands and whether somebody has its address are read, and
// then the person is written. Two that do so at the same moment, in two tabs or on two
// nodes, would both find it good, and one invitation would make two people. So all of it
// happens under one lock of the address. The address, and not the invitation: somebody who
// was invited twice has two links, and is one person.
//
// IT IS A WRITE GATE (component/memql, write_gate.go), on the pool that such locks have to
// themselves. What runs under the lock works on the request pool. Were the lock's own
// connection one of that pool, as many people as it has connections would each hold one
// and wait for a second.

// WithInvitedAddress runs fn while nobody else lets somebody in by an invitation to this
// address. The letters' case makes no difference, as it makes none for whose address it is.
//
// WITHOUT THE LOCK NOTHING RUNS. The other gates of a sign-in go on then, because each of
// them would keep somebody from signing in who may. Here the person tries again, while a
// second person with the first one's place would be there for good. Only where no database
// is wired, in a test of something else, does fn run alone.
func (s *Store) WithInvitedAddress(ctx context.Context, email string, fn func(context.Context) error) error {
	if s == nil || s.DirectDB == nil && s.GateDB == nil {
		return fn(ctx)
	}
	gates, err := memqlengine.ResolveWriteGatePool(s.GateDB, "identity.store", "give it database.Database.GateDB as Store.GateDB")
	if err != nil {
		return err
	}
	// What fn writes goes through the engine and is there when it returns. Then this ends
	// the lock, and whoever waited reads it.
	release, err := memqlengine.AcquireWriteGate(ctx, gates, "invited address:"+InSmallLetters(email))
	if err != nil {
		return fmt.Errorf("identity.store: the lock of an invited address cannot be taken: %w", err)
	}
	defer release()
	return fn(ctx)
}

// AwaitsFirstPasskey says whether the link of an invitation still adds the first passkey of
// the person whom it let in. They have never had a way to sign in, neither a passkey nor a
// followed letter, and nobody ended one, so nobody else's is touched by it. And nobody gave
// them a role since that comes to nobody by a link (auth.LinkMayGiveOnInstance), nor another
// place than a member's: whoever has the link would have it too.
//
// Two codes of one link may be in two hands. So whoever writes the passkey asks it under the
// lock of the invited address (WithInvitedAddress), and one of them is the first.
func (s *Store) AwaitsFirstPasskey(ctx context.Context, person *UserRow, invitationId string) (bool, error) {
	if !person.AddressNotShown() || !person.Active || person.LetInBy != memqlengine.BareShortId(invitationId) || !auth.LinkMayGiveOnInstance(auth.Role(person.Role)) {
		return false, nil
	}
	if auth.PlacesDecide() && person.Stands != auth.RoleMember {
		return false, nil
	}
	ways, err := s.executeAndExtractInternal(ctx, fmt.Sprintf(`query signInIdentitiesForUser(userId: %s, includeHistory: true)`, dslJSONString(person.ID)))
	if err != nil {
		return false, fmt.Errorf("identity.store: awaits first passkey: %w", err)
	}
	return len(ways) == 0, nil
}
