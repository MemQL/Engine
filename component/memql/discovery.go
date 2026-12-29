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

// discoveryActor is the person who asks, the account they ask in and their
// session: in their own session, or through an assistant of theirs, in the
// account its connection was made for.
func discoveryActor(ctx context.Context) (string, string, string, error) {
	bound, ok := auth.SessionAccountFromContext(ctx)
	if !ok || bound.Account == "" || auth.OriginFromContext(ctx).IsInternal() || auth.IsRoleTestContext(ctx) {
		return "", "", "", ErrCapabilityNotHeld
	}
	if assistant, ok := auth.AssistantSession(ctx); ok {
		ac, _ := auth.AccessFromContext(ctx)
		if ac == nil || ac.Synthetic || ac.Unranked || ac.RoleStandIn || BareShortId(assistant.Account) != bound.Account {
			return "", "", "", ErrCapabilityNotHeld
		}
		return BareShortId(assistant.UserID), bound.Account, BareShortId(assistant.SessionID), nil
	}
	person, sid, err := personSessionWithSid(ctx)
	if err != nil {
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
		if !found || !activeAuthorityUser(payload) || auth.StoredRole(payload) != role {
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
//
// The gates are those of a call: the rank and the capability the construct asks
// for, and what the person's role may do with data in the cluster. For what is
// an account's, or says nothing of whose it is, the account they are in has a
// say as well: the capability, and reading data, have to hold there too.
//
// Where a kind lets the cluster's owner alone write, the role decides every write
// of it, a change as well as a new row. So a mutation over it is told to the owner
// and to nobody else, whatever it asks for itself, unless that is a right to run the instance
// which lends the kind (running_the_instance.go). In a client's account the call may
// still refuse the owner (DISCOVERY.md).
//
// Where places decide, what writes is told to whoever a call of it is let in for
// (WriteAdmitted). Otherwise it takes a role that may write, but for two calls: whoever
// reads the cluster's data may ask for their own account to be deleted and call that off
// (aboutOwnDeletion).
//
// Where a call asks no account, no account's say counts here (asksNoAccount).
// Somebody who only looks on in an account makes their own access tokens there
// all the same, and who owns the cluster reads its audit log and its pending
// invitations in an account that is not theirs.
//
// It answers what the person may do, also when an assistant of theirs asks. An
// app can then say what they can do themselves, signed in. Whether a call is run
// for an assistant is for the stream to say (component/grpc).
func (e *MemQLEngine) DiscoverableFunction(ctx context.Context, name string) (*Function, bool) {
	_, account, _, err := discoveryActor(ctx)
	if err != nil {
		return nil, false
	}
	fn, ok := e.Functions().Lookup(name)
	if !ok || !fn.Enabled || fn.ServerOnly || e.refuseBelowRequiredRank(ctx, fn, name) != nil || e.refuseBelowRequiredCapability(ctx, fn, name) != nil {
		return nil, false
	}
	_, gate := fn.asks()
	if fn.IsBuiltin() && !gate.complete() {
		return nil, false
	}
	if !e.GlobalDataCapable(ctx, auth.VerbRead) {
		return nil, false
	}
	if !e.asksNoAccount(fn) {
		// What is open by place is asked for as reading data, which is asked next.
		byPlace := goesByPlace(ctx) && isOpenByPlace(builtinKey(fn), gate)
		if gate.declared() && !byPlace && !e.OrganizationCapable(ctx, account, gate.Verb, gate.Resource) {
			return nil, false
		}
		if !e.OrganizationCapable(ctx, account, auth.VerbRead, auth.ResourceData) {
			return nil, false
		}
	}
	// Use the transport's classification. A builtin can be a read, such
	// as inspecting one website. Its provider enforces any additional verbs.
	writes := fn.FunctionKind == "logic" || isMutationOrActionName(name, map[string]*Function{name: fn})
	if writes && !e.GlobalDataCapable(ctx, auth.VerbCreate) && !(goesByPlace(ctx) && asksItsOwnQuestion(fn)) && !aboutOwnDeletion(fn) {
		return nil, false
	}
	if fn.MutationTemplate != nil && refuseClusterOwnerTierCreate(ctx, fn.MutationTemplate.Concept) != nil {
		// Its right may lend the write (running_the_instance.go).
		kind, err := e.Concepts().Get(fn.MutationTemplate.Concept)
		if err != nil || !goesByPlace(ctx) || !changesTheInstance(gate) || !isOfTheInstance(kind) {
			return nil, false
		}
	}
	return fn, true
}

// asksNoAccount reports whether a call of the function is decided without the
// account the person is in.
//
// What belongs to the cluster is no account's. The kind a function is bound to
// says so, @belongsTo(cluster). A builtin is bound to no kind: one that asks for
// a right over principals is about the cluster's people.
//
// A query that states who may call it is decided by that statement, where its
// kind leaves the rows to such queries of its own tree (decidedByItsGate). Which
// rows it gives depends on the account each of them states, and not on the one the
// person asks from. This is about reads: the account keeps its say in a mutation
// over a kind that is an account's.
func (e *MemQLEngine) asksNoAccount(fn *Function) bool {
	kind, err := e.Concepts().Get(fn.BoundConcept)
	if err != nil {
		return fn.IsBuiltin() && fn.RequiresCapability.Resource == auth.ResourcePrincipal
	}
	return kind.ClusterWide() || isQueryKind(fn) && decidedByItsGate(fn, kind)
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
	// Who owns the instance is for the person alone to act on, so an assistant
	// of theirs is not told.
	_, assistant := auth.AssistantSession(ctx)
	if err != nil || assistant || account != "self" {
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
