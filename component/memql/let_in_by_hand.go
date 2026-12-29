package memql

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// let_in_by_hand.go -- somebody whom the Owner or a Manager adds without an invitation, with
// the mutation createUser. Where places decide they come in as let_in.go says: with roles that
// are the adder's to give, stored in one transaction with the person.

const addsByHand = "identity.createUser"

// addedByHand is somebody new whom a client's write makes, with their roles.
type addedByHand struct {
	e      *MemQLEngine
	by, id string
	roles  []string
	person map[string]any

	written []memorynodes.Node // besides the person
}

// addsSomebody is the person whom this write adds, or nil where it adds nobody. It puts on the
// row who brought them in. A first owner has no roles, and the store takes one from nobody
// else. The server's own code gives nobody a role, so it adds nobody but a first owner: whoever
// comes in by it comes by LetIn.
func (e *MemQLEngine) addsSomebody(ctx context.Context, concept, id string, roles []string, payload map[string]any, meta writeMeta) (*addedByHand, error) {
	if concept != conceptIdentityUser || !auth.PlacesDecide() || meta.priorExisted || auth.StoredRoleInAnyState(payload) == auth.RoleOwner {
		return nil, nil
	}
	if auth.OriginFromContext(ctx).IsInternal() {
		return nil, &BuiltinRefusal{Status: 9 /* FailedPrecondition */, Code: "role_missing", Sentence: "Somebody new comes in with at least one role."}
	}
	by, err := auth.RequirePersonSession(ctx) // as whoever gives a role
	if err != nil {
		return nil, fmt.Errorf("%s: %w", concept, err)
	}
	by = BareShortId(by)
	payload["broughtInBy"] = by
	return &addedByHand{e: e, by: by, id: BareShortId(id), roles: roles, person: payload}, nil
}

// store stores the person by create and then their roles, in the transaction of txStore.
func (a *addedByHand) store(ctx context.Context, txStore memorynodes.Store, create func(ctx context.Context) error) error {
	bound, _ := txStore.(*bunStore)
	if bound == nil {
		return errNoDatabaseForCatalog
	}
	tx, inTx := bound.db.(bun.Tx)
	if !inTx || a.id == "" {
		return errors.New("somebody new needs an id of their own and one transaction")
	}
	ctx, cancel := context.WithTimeout(contextWithAuthorityTx(ctx, tx), 15*time.Second)
	defer cancel()
	if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
		return err
	}
	team, err := a.e.readTeam(ctx)
	if err != nil {
		return err
	}
	brings, no := team.judgeInvited(team.person(a.by), a.roles)
	if no != nil {
		return &BuiltinRefusal{Status: 9 /* FailedPrecondition */, Code: no.Code, Sentence: no.Message}
	}
	if stringFromAny(a.person["primaryEmail"]) != "" { // it was asked before too, without the lock
		switch refusal := team.refusedAddress(stringFromAny(a.person["primaryEmail"])); {
		case errors.Is(refusal, ErrAddressInUse):
			return &BuiltinRefusal{Status: 9, Code: CodeAddressInUse, Sentence: "the address belongs to somebody who has an account"}
		case errors.Is(refusal, ErrPersonRemoved):
			return refusedAsOfSomebodyRemoved()
		case refusal != nil:
			return &BuiltinRefusal{Status: 9, Code: CodeAccountSuspended, Sentence: "the address belongs to somebody who is suspended and can be let in again"}
		}
	}
	if err := create(ctx); err != nil {
		return err
	}
	after, err := a.e.readTeam(ctx)
	if err != nil {
		return err
	}
	ctx, w := a.e.newAccountAccessWriter(ctx, tx, after.state(a.by, a.id), a.by, accountAuthorityMutation{}, "letInByHand")
	if err := w.letHave(ctx, after.person(a.by).Place, a.id, brings); err != nil {
		return err
	}
	a.written = w.written
	return nil
}

// letHave gives somebody new their roles, notes it in the log, and reads what is stored then.
func (w *accountAccessWriter) letHave(ctx context.Context, place auth.Place, person string, roles []TeamRole) error {
	gains := []string{}
	for _, role := range roles {
		if err := w.giveRole(ctx, person, role.ID); err != nil {
			return err
		}
		gains = append(gains, slices.DeleteFunc(slices.Clone(role.Permissions), func(name string) bool { return !auth.GivenByARole(name) })...)
	}
	slices.Sort(gains)
	if err := w.recordRolesOf(ctx, place, RoleEffect{ID: person, Gains: slices.Compact(gains)}, roles, nil); err != nil {
		return err
	}
	stored, err := w.e.readTeam(ctx)
	if err != nil {
		return err
	}
	if is := stored.person(person); is.Place != auth.PlaceMember || !slices.Equal(roleIDs(is.Roles), roleIDs(roles)) {
		return errNotWhatWasToBeSaved
	}
	return nil
}
