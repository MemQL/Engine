package memql

import (
	"context"

	"github.com/MemQL/Engine/component/auth"
)

// DiscoverySession describes the verified caller to a provider, never a client-supplied
// subject. Its revision covers grants and role changes, not record-level eligibility.
type DiscoverySession struct {
	Person   string
	Account  PersonAccount
	Role     auth.Role
	Revision string
}

func discoveryActor(ctx context.Context) (string, string, string, error) {
	person, sid, err := personSessionWithSid(ctx)
	bound, ok := auth.SessionAccountFromContext(ctx)
	if err != nil || !ok || bound.Account == "" || auth.OriginFromContext(ctx).IsInternal() || auth.IsRoleTestContext(ctx) {
		return "", "", "", ErrCapabilityNotHeld
	}
	return person, bound.Account, sid, nil
}

// A caller can still belong to the previous account after a switch. Reject a
// stale request binding independently of membership. SessionAccountFor can
// establish a default, so use the read-only lookup here.
func (e *MemQLEngine) checkDiscoveryAccount(ctx context.Context, person, account, sid string) error {
	row, found, err := readSessionAccount(ctx, e.database(), sid)
	if err != nil {
		return err
	}
	if found && (BareShortId(row.UserID) != person || row.AccountID != account) {
		return ErrCapabilityNotHeld
	}
	return nil
}

// DiscoverySession uses the account already bound to this request. It never
// chooses a default account or writes the person's last-used account.
func (e *MemQLEngine) DiscoverySession(ctx context.Context) (DiscoverySession, error) {
	var empty DiscoverySession
	person, account, sid, err := discoveryActor(ctx)
	if err != nil {
		return empty, err
	}
	if err := e.checkDiscoveryAccount(ctx, person, account, sid); err != nil {
		return empty, err
	}
	accounts, role, err := e.personAccounts(ctx, person)
	if err != nil {
		return empty, err
	}
	ac, _ := auth.AccessFromContext(ctx)
	if ac == nil || role == "" || ac.Role != role {
		return empty, ErrCapabilityNotHeld
	}
	for _, member := range accounts {
		if member.AccountID != account {
			continue
		}
		u, found, err := authorityRow(ctx, e.authorityReader(ctx), conceptIdentityUser, person)
		if err != nil {
			return empty, err
		}
		payload := accountRowPayload(u)
		if !found || !activeAuthorityUser(payload) || stringFromAny(payload["role"]) != string(role) {
			return empty, ErrCapabilityNotHeld
		}
		epoch, _ := intWithOkFromAny(payload["revocationEpoch"])
		revision, err := e.AccessRevision(ctx, person, role, int64(epoch))
		if err != nil {
			return empty, err
		}
		return DiscoverySession{Person: person, Account: member, Role: role, Revision: revision}, nil
	}
	return empty, ErrCapabilityNotHeld
}

// DiscoverableFunction checks the registered construct's own execution gates.
// Providers must still check the account, channel, operation and record policy.
// This is a trusted in-process read. No registry record goes on the wire.
func (e *MemQLEngine) DiscoverableFunction(ctx context.Context, name string) (*Function, bool) {
	_, account, _, err := discoveryActor(ctx)
	if err != nil {
		return nil, false
	}
	fn, ok := e.Functions().Lookup(name)
	if !ok || !fn.Enabled || fn.ServerOnly || e.refuseBelowRequiredRank(ctx, fn, name) != nil || e.refuseBelowRequiredCapability(ctx, fn, name) != nil {
		return nil, false
	}
	gate := fn.RequiresCapability
	if fn.IsBuiltin() && !gate.complete() {
		return nil, false
	}
	if gate.declared() && !e.OrganizationCapable(ctx, account, gate.Verb, gate.Resource) {
		return nil, false
	}
	if !e.GlobalDataCapable(ctx, auth.VerbRead) || !e.OrganizationCapable(ctx, account, auth.VerbRead, auth.ResourceData) {
		return nil, false
	}
	// Use the transport's classification. A builtin can be a read, such
	// as inspecting one website. Its provider enforces any additional verbs.
	writes := fn.FunctionKind == "logic" || isMutationOrActionName(name, map[string]*Function{name: fn})
	if writes && !e.GlobalDataCapable(ctx, auth.VerbCreate) {
		return nil, false
	}
	return fn, true
}

// OwnershipOffer carries no recipient, challenge, identity or invitation proof.
type OwnershipOffer struct {
	Action string
	Scope  string
	Bound  bool
}

// OwnershipOffers inspects the same locked assignment and invitation state
// as the write path. It cannot be selected as an action by an HTTP caller.
func (e *MemQLEngine) OwnershipOffers(ctx context.Context) ([]OwnershipOffer, error) {
	p, err := e.OwnershipPlan(ctx)
	return p.Offers, err
}

// OwnershipPlan is an actor-scoped snapshot. No names, contact details,
// deadlines or invitation material leave Identity through discovery.
type OwnershipPlan struct {
	Revision string
	Offers   []OwnershipOffer
}

func (e *MemQLEngine) OwnershipPlan(ctx context.Context) (OwnershipPlan, error) {
	var p OwnershipPlan
	person, account, sid, err := discoveryActor(ctx)
	if err != nil || account != "self" {
		return p, ErrCapabilityNotHeld
	}
	v, err := e.ownership(ctx, OwnershipRequest{Actor: person, Session: sid}, false, &p.Offers)
	if err != nil {
		return OwnershipPlan{}, err
	}
	p.Revision = v.Revision
	return p, nil
}

// OwnershipConcepts checks the actual installed actor and assignment
// definitions. Expose only the reviewed contact constraint, never a raw
// concept, a private field's documentation or a person's value.
func (e *MemQLEngine) OwnershipConcepts() (emailRequired bool, ok bool) {
	user, err := e.Concepts().Get(conceptIdentityUser)
	if err != nil {
		return false, false
	}
	account, err := e.Concepts().Get(conceptAccount)
	if err != nil {
		return false, false
	}
	u, err := flattenConceptFields(user)
	if err != nil {
		return false, false
	}
	a, err := flattenConceptFields(account)
	if err != nil {
		return false, false
	}
	email := u["primaryEmail"]
	return email.Required, email.Type == "string" && email.Required && u["displayName"].Type == "string" && u["role"].Type == "string" && a["ownerUserId"].Type == "string" && a["separateOwnership"].Type == "bool"
}
