package auth

// THE ACTOR-SHAPED CAPABILITY RESOLVER (app access grants record, section 1;
// epic memql#5295).
//
// Capable(role, verb, resource) answered a question about a ROLE. This file
// answers the one every gate actually asks -- may THIS ACTOR do verb on
// resource -- and it is the only such function: the seven call sites that used
// to ask the role-shaped question ask this one now, and the role-shaped
// function is gone (memql#5296).
//
// # The rule
//
//  1. Start from the role catalog: does the actor's role hold (verb, resource),
//     with the catalog's own deny-wins rule inside that level.
//  2. Overlay the actor's active GROUP grants. Any active group grant on the
//     pair replaces the role's answer; if the actor's groups disagree, deny
//     wins within the level, since no group is more specific than another.
//     In a decision about the cluster (Subject.Account empty) only the groups
//     that BIND the actor take part (GroupBindingSource): a client account's
//     group does not follow primary staff outside that account, so there its
//     grants decide nothing for them, allow and deny alike. A decision about
//     an account carries that account's groups, and all of them take part.
//  3. Overlay the actor's own USER grants. An active user grant replaces
//     whatever the previous levels said.
//
// For an actor whom no denial binds (DenialBindingSource), 2 and 3 go by what was
// allowed alone.
//
// Most specific wins ACROSS levels, deny wins WITHIN a level (decisions D1,
// D2). The alternative -- deny anywhere wins -- was rejected because it makes
// "give this one person access" fail silently whenever any group they are in
// says no.
//
// # What could not be read
//
// A pair is held only where nothing that could take it away is unread:
//
//   - The actor's own grants were read and name the pair: that stands, whatever
//     else could not be read. No level is more specific than theirs.
//   - Their own grants could not be read: not held.
//   - Their own grants say nothing about the pair, and the grants of their
//     groups, the groups themselves, or which of them bind could not all be
//     read: a deny of a group that was read decides, and without one the pair
//     is not held.
//
// "Not held" is then an answer about this moment and not about the person, and
// it is kept for the request alone: the next one reads again. Each read that
// failed is noted for whoever listens (ReadFailures), at the question that made
// it and at every one that the request's memo answers. Whoever refuses somebody,
// or shows what they hold, listens, and says "try again" where a read failed.
//
// # Who is a subject
//
// A PRINCIPAL: a person holding a rung on the role ladder. MaintenanceActor,
// the seed materializer, an automation's system actor and borrowed authority
// (ContextWithUserActor) are not principals -- they carry
// AccessContext.Unranked, the rank rules do not govern them (memql#4832, D4),
// and neither do grants. A deny naming the person server code borrows must not
// stop that code's own write on that person's behalf. An Unranked subject
// resolves exactly as the role catalog alone answers, and costs no read.
//
// So does whoever has an id that the server made up (NamesNoPerson): a system
// actor, one of the cluster's own, a connector and the visitors. Nobody is stored
// under such an id, a grant that names one is refused (component/memql,
// refuseGrantToNobody), and only people are placed in groups. So nothing that is
// unread could take a right from them, and they keep what their role holds while
// no grant can be read. A blank id is not among these: a caller who came without
// one is asked about as a person is.
//
// # Why the package holds the source rather than taking it as a parameter
//
// The same argument capability_catalog.go makes for the catalog: the gates are
// free functions called across four modules, and a half-threaded resolver --
// some sites reading rows, some not -- would have two opinions about one
// caller on one request. component/memql installs a graph-backed GrantSource
// at engine start and a MembershipSource beside it, and an engine starts with a
// database or not at all. Before that, and in a process that starts no engine,
// CapableFor is the catalog's answer and nothing else.
//
// # Cost (D9)
//
// Grants are read PER REQUEST and memoised on the context, beside the account
// scope. No new cache and no cross-node reload: a grant written on one replica
// is honoured on every other at the next request, because every request reads
// the rows. ContextWithGrantMemo installs the memo; component/memql does so at
// its execute entry, so two gates on one request cost one read of each level.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// The two subject kinds a grant may name. A ROLE IS NEVER A SUBJECT: a role's
// abilities are edited on the role, and putting them in two places is how
// they drift.
const (
	SubjectKindUser  = "user"
	SubjectKindGroup = "group"
)

// The two effects. Both are legal at every level (D1).
const (
	GrantAllow = "allow"
	GrantDeny  = "deny"
)

// Subject is the actor a capability question is asked about.
//
// Role and UserId come off the verified AccessContext; GroupIds are the
// actor's ACTIVE memberships, resolved by the installed MembershipSource and
// memoised by the engine per request. Unranked marks a non-principal, whose
// grants are not consulted -- see the header.
//
// GroupsUnread says that GroupIds may not be all of them, because a read behind
// them failed. Whoever builds a subject, or narrows the groups of one, sets it
// from the read that gave the groups: a list alone cannot say that somebody is
// missing from it, and a grant of a group that is missing is one nobody read.
//
// Account says WHAT THE DECISION IS ABOUT: the bare id of one account, or
// empty for a decision about the cluster. It is set only where a subject is
// narrowed to that account's groups (and the groups of no account) in the
// same step: component/memql's organizationCapabilityDecision, the engine's
// decision for one organization, and the check of who may manage an account's
// groups. Nothing a
// request carries sets it. It changes one thing here: which groups bind is
// asked only for a decision about the cluster (GroupBindingSource).
type Subject struct {
	Role         Role
	UserId       string
	GroupIds     []string
	GroupsUnread bool
	Unranked     bool
	Account      string
}

// Grant is one v1:rbac:grant row as the resolver sees it: the pair it names
// and its effect. Inactive carries the row's lifecycle flag so that ONE place
// -- this resolver -- decides that an inactive grant decides nothing; a source
// reports the row and does not editorialise.
//
// SubjectId is the user or group the row names, as the source read it. It
// decides nothing: it is how a Decision says WHICH group answered, which an
// operator reading somebody's access needs ("from the group Acme") and the
// level alone cannot say once a person is in more than one group. A source
// that leaves it empty costs the decision its SourceId and nothing else.
type Grant struct {
	Verb      string
	Resource  string
	Effect    string
	Inactive  bool
	SubjectId string
}

// GrantSource reads a subject's grants. Implemented by component/memql over
// the v1:rbac:grant rows (newest version per id), installed at engine start.
//
// Both methods are keyed by the subject's ids in whichever spelling the caller
// holds; the implementation matches bare and canonical alike, because an
// AccessContext.UserId arrives in both forms.
type GrantSource interface {
	// ActiveGrantsForUser returns the grants whose subject is this user.
	ActiveGrantsForUser(ctx context.Context, userId string) ([]Grant, error)
	// ActiveGrantsForGroups returns the grants whose subject is any of these
	// groups. Called only for a subject with at least one group.
	ActiveGrantsForGroups(ctx context.Context, groupIds []string) ([]Grant, error)
}

// GroupBindingSource is an OPTIONAL answer a GrantSource gives: which of a
// subject's groups bind them in a decision ABOUT THE CLUSTER, that is, whose
// grants take part in the group level of that decision.
//
// WHY THE QUESTION EXISTS. A group grant replaces the role's answer for every
// member of the group. That is right for a group whose members are its own
// people, and wrong OUTSIDE THE ACCOUNT for a CLIENT ACCOUNT'S group that holds
// somebody from the primary side: placing the cluster owner or a primary
// developer in a client's account (the account admits them, the primary owner
// stands in for it, a one-time pass records who already works there) must not
// change what they may do anywhere else. Without this a client's `deny` on its
// own group bars the cluster owner from an app on the whole cluster the moment
// they are placed in it, and its `allow` hands a primary admin an app their
// role does not hold. The grant writer's rank rule cannot prevent either: it is
// asked when the grant is written, and the membership can come afterwards.
//
// WHY ONLY FOR THE CLUSTER. Inside its account the group is the client's own
// instrument: a deny on it is how a client keeps a person, primary staff
// included, out of its organization's data, and that control stays. A decision
// about an account says so on its subject (Subject.Account) and carries the
// groups of that account only, so readGrants does not ask and all of them
// bind.
//
// WHY HERE. Subjects are built in several places (SubjectFromContext, the
// engine's own gates, a read about a named person), and every one of them
// reaches its group grants through readGrants. Asking there gives every gate
// that decides for the cluster one answer, and a reader of group grants outside
// readGrants asks through the same function (BindingGroups). Narrowing the
// memberships themselves would not do: a person's group ids also decide what is
// SHARED with them (a machine, a shared file), and those are not grants.
//
// WHY THE SOURCE ANSWERS, AND WHY IT IS HANDED THE SUBJECT. The rule needs
// facts this package cannot read: the account each group is tied to and, for a
// subject whose role is a stand-in (Unranked), the role the person's row
// stores. The source reads rows; this package only asks. The whole subject
// goes with the question so that a role which is the person's own answers
// without a read: this is asked on every request that resolves a capability.
// A source that does not implement the interface binds every group, which is
// the rule before this one and what every test double gets.
//
// The answer is a subset of subject.GroupIds in the spelling given. A source
// that cannot read what it needs returns them unchanged and notes the failure
// (NoteReadFailure), which is how it says that the question has no answer: of
// the groups it returns a deny then decides, and an allow does not.
type GroupBindingSource interface {
	GroupsBinding(ctx context.Context, subject Subject) []string
}

// DenialBindingSource is an OPTIONAL answer a GrantSource gives: whether what was
// denied binds a subject at all, by name or through one of their groups. Where it does
// not, no denial takes part in their decisions, and what they were given does.
//
// WHY THE QUESTION EXISTS. The grant writer lets nobody deny anything to whoever ranks
// above them, and it is asked when the grant is written. Somebody can rise above it
// afterwards, or be put in a group that was denied something by people who go by other
// ranks than the instance's. For whoever owns the instance the engine says that none binds
// (component/memql, DenialsBind).
//
// It is asked only where something was denied. A source that cannot read what it needs
// answers yes and notes the failure (NoteReadFailure). One that does not implement the
// interface lets every denial bind.
type DenialBindingSource interface {
	DenialsBind(ctx context.Context, subject Subject) bool
}

// MembershipSource answers a person's ACTIVE group ids. Implemented by
// component/memql over v1:identity:groupMembership, memoised per request on
// the same holder the account scope uses, so a request costs one membership
// read whichever gates it passes.
//
// A source that could not read all of them returns those it did and notes the
// failure (NoteReadFailure): SubjectFromContext hears it, and the subject says
// so (Subject.GroupsUnread).
type MembershipSource interface {
	ActiveGroupIdsForUser(ctx context.Context, userId string) []string
}

var (
	installedGrantSource      atomic.Pointer[GrantSource]
	installedMembershipSource atomic.Pointer[MembershipSource]
)

// SetGrantSource installs (or, with nil, clears) the cluster's grant source.
// Called by the engine at start; clearing is for tests.
func SetGrantSource(s GrantSource) {
	if s == nil {
		installedGrantSource.Store(nil)
		return
	}
	installedGrantSource.Store(&s)
}

// InstalledGrantSource returns the installed source, or nil.
func InstalledGrantSource() GrantSource {
	if p := installedGrantSource.Load(); p != nil {
		return *p
	}
	return nil
}

// SetMembershipSource installs (or, with nil, clears) the membership source.
func SetMembershipSource(s MembershipSource) {
	if s == nil {
		installedMembershipSource.Store(nil)
		return
	}
	installedMembershipSource.Store(&s)
}

// InstalledMembershipSource returns the installed source, or nil.
func InstalledMembershipSource() MembershipSource {
	if p := installedMembershipSource.Load(); p != nil {
		return *p
	}
	return nil
}

// SubjectFromContext builds the subject for the VERIFIED caller on ctx: role
// and user id off the AccessContext, group ids from the installed membership
// source. Nothing a request could forge reaches it.
//
// The bool is "there is a caller at all". An anonymous or connector actor is a
// caller with no groups: neither is a person, so neither is a member of
// anything, and asking the source for `anonymous` would be a read for a row
// that cannot exist.
func SubjectFromContext(ctx context.Context) (Subject, bool) {
	ac, ok := AccessFromContext(ctx)
	if !ok {
		return Subject{}, false
	}
	s := Subject{
		// LOWERCASED, the principalOf discipline: AccessContext.Role is
		// stamped straight off the user row without folding case, and an
		// unfolded value ranks 0 and holds nothing.
		Role:     Role(normalizeSlug(string(ac.Role))),
		UserId:   strings.TrimSpace(ac.UserId),
		Unranked: ac.Unranked,
	}
	if s.Unranked || s.UserId == "" || ac.IsAnonymousActor() || ac.IsConnector() || s.GoesByPlace() {
		return s, true // of these none has a group that counts
	}
	if ms := InstalledMembershipSource(); ms != nil {
		asking, failures := ContextHearingReadFailures(ctx)
		s.GroupIds = ms.ActiveGroupIdsForUser(asking, s.UserId)
		unread := failures.Err()
		s.GroupsUnread = unread != nil
		NoteReadFailure(ctx, unread)
	}
	return s, true
}

// The three levels a decision can come from -- the PROVENANCE the effective
// read reports beside every answer, so a person can be told "inherited from
// your role", "allowed by a group you are in" or "denied for you" rather than
// only yes or no (record section 3, "Reads"; epic memql#5298).
const (
	SourceRole  = "role"
	SourceGroup = "group"
	SourceUser  = "user"
)

// Decision is one resolved (verb, resource) answer with where it came from.
//
// Source names the MOST SPECIFIC level that spoke. A pair no grant names is
// the role's answer whichever way it points -- "your role does not hold this"
// is as much a role-level fact as "your role holds this".
//
// SourceId names WHO spoke at that level: the subject's role slug for the
// role level, the id of the group whose grant decided for the group level
// (the denying group when the subject's groups disagree, since deny wins
// there), the subject's own id for the user level. Empty when the source
// could not say -- a GrantSource that reports no SubjectId -- and where a level
// that could not be read leaves the pair not held: Source is that level then,
// and nobody at it has spoken.
//
// Barred reports that a limit on the subject's ROLE refused the pair before
// any level was consulted (ScopedRoleMayUse): an organization role on the
// engine's own administration. Held is then
// false whatever any grant says, and no grant can lift it -- which is a
// different answer to give a person than "nothing grants it".
type Decision struct {
	Verb     string
	Resource string
	Held     bool
	Source   string
	SourceId string
	Barred   bool
}

// CapableFor is THE capability decision: may this subject do verb on
// resource? Every enforcement site on the request path -- the requires-
// capability gates, the data-plane gate, the groups guard -- resolves through
// this function, so there is exactly one definition of the rule in the header.
func CapableFor(ctx context.Context, subject Subject, verb, resource string) bool {
	return DecideFor(ctx, subject, verb, resource).Held
}

// DecideFor is CapableFor with its provenance: the same rule, reporting which
// level answered. CapableFor is this function's Held field and nothing else,
// so the gates and the effective read cannot disagree about one caller.
func DecideFor(ctx context.Context, subject Subject, verb, resource string) Decision {
	if PlacesDecide() && subject.isAPerson() {
		return decideByPlace(ctx, subject)(verb, resource)
	}
	role := Role(normalizeSlug(string(subject.Role)))
	if !scopeMayUse(scopeInCatalog(string(role)), resource) {
		return Decision{Verb: verb, Resource: resource, Source: SourceRole, SourceId: string(role), Barred: true}
	}
	d := Decision{
		Verb:     verb,
		Resource: resource,
		Held:     roleHoldsInCatalog(role, verb, resource),
		Source:   SourceRole,
		SourceId: string(role),
	}
	if subject.withoutGrants() {
		return d
	}
	src := InstalledGrantSource()
	if src == nil {
		return d
	}
	return decideOver(d, subject.UserId, grantsFor(ctx, src, subject))
}

// withoutGrants reports whether no grant is this subject's, so that none is read for it:
// an Unranked one, and an id that the server made up (the header, "Who is a subject").
func (s Subject) withoutGrants() bool {
	return s.Unranked || strings.TrimSpace(s.UserId) != "" && NamesNoPerson(s.UserId)
}

// decideOver folds the two grant levels over a role-level answer, naming the
// group or person that decided. A user grant that reports no SubjectId is
// still the subject's own, so the subject's id stands in for it.
//
// From the most specific level down, and no further than a level that could not
// be read (the header's rule): what it would have said is not known, so what
// stands below it does not count either. What was read of the groups still
// counts where it takes the pair away.
func decideOver(d Decision, userId string, read grantLevels) Decision {
	if held, decided, by := overlay(read.user, d.Verb, d.Resource); decided {
		if by == "" {
			by = strings.TrimSpace(userId)
		}
		d.Held, d.Source, d.SourceId = held, SourceUser, by
		return d
	}
	if read.userUnread {
		d.Held, d.Source, d.SourceId = false, SourceUser, ""
		return d
	}
	if held, decided, by := overlay(read.group, d.Verb, d.Resource); decided && !(held && read.groupUnread) {
		d.Held, d.Source, d.SourceId = held, SourceGroup, by
		return d
	}
	if read.groupUnread {
		d.Held, d.Source, d.SourceId = false, SourceGroup, ""
	}
	return d
}

// EffectiveCapabilities is the caller's whole resolved set: one Decision per
// (verb, resource) pair the cluster knows about, with provenance.
//
// THE UNIVERSE IS "the pairs any role holds, plus the pairs this subject's own
// grants name". The first half is every resource the cluster knows -- a
// resource exists by being seeded on at least one role -- and the
// second half is what keeps a deny visible: a person barred from a resource
// their role never held would otherwise see no row for it, and a bar nobody
// can see is a bar nobody can lift. Pairs are sorted by resource then verb so
// two reads of one caller render identically.
//
// ONE READ OF EACH GRANT LEVEL, through the same memo CapableFor uses. The set
// is meant to be read once per sign-in by every signed-in person, so the cost
// of resolving it is the cost of one capability question.
//
// Where a level could not be read each pair says so as DecideFor does, and a
// pair that only a grant of that level names is missing. Whoever shows the set
// to somebody listens for that (ReadFailures).
func EffectiveCapabilities(ctx context.Context, subject Subject) []Decision {
	if PlacesDecide() && subject.isAPerson() {
		return everythingByPlace(ctx, subject)
	}
	role := Role(normalizeSlug(string(subject.Role)))
	universe := map[VerbResource]struct{}{}
	for _, vr := range catalogUniverse(role) {
		universe[vr] = struct{}{}
	}
	var read grantLevels
	if src := InstalledGrantSource(); src != nil && !subject.withoutGrants() {
		read = grantsFor(ctx, src, subject)
		for _, g := range append(append([]Grant(nil), read.user...), read.group...) {
			if g.Inactive || g.Verb == "" || g.Resource == "" {
				continue
			}
			universe[VerbResource{Verb: g.Verb, Resource: g.Resource}] = struct{}{}
		}
	}
	pairs := make([]VerbResource, 0, len(universe))
	for vr := range universe {
		pairs = append(pairs, vr)
	}
	sort.Slice(pairs, func(a, b int) bool {
		if pairs[a].Resource != pairs[b].Resource {
			return pairs[a].Resource < pairs[b].Resource
		}
		return pairs[a].Verb < pairs[b].Verb
	})
	out := make([]Decision, 0, len(pairs))
	for _, vr := range pairs {
		d := Decision{
			Verb:     vr.Verb,
			Resource: vr.Resource,
			Held:     roleHoldsInCatalog(role, vr.Verb, vr.Resource),
			Source:   SourceRole,
			SourceId: string(role),
		}
		if !subject.withoutGrants() {
			d = decideOver(d, subject.UserId, read)
		}
		if !scopeMayUse(scopeInCatalog(string(role)), vr.Resource) {
			d.Held = false
			d.Source = SourceRole
			d.SourceId = string(role)
			d.Barred = true
		}
		out = append(out, d)
	}
	return out
}

// catalogUniverse lists every (verb, resource) pair any role holds: from the
// installed catalog when it can enumerate its slugs, and from the compiled
// mirror otherwise -- the same two answers roleHasCapability gives, in the
// same order of precedence. The subject's OWN role's grants are always in it,
// so a catalog that cannot enumerate still yields the pairs the person holds.
func catalogUniverse(role Role) []VerbResource {
	seen := map[VerbResource]struct{}{}
	if cat := InstalledCapabilityCatalog(); cat != nil {
		for _, vr := range cat.Grants(normalizeSlug(string(role))) {
			if vr.Verb != "" && vr.Resource != "" {
				seen[vr] = struct{}{}
			}
		}
		if lister, ok := cat.(interface{ Slugs() []string }); ok {
			for _, slug := range lister.Slugs() {
				for _, vr := range cat.Grants(slug) {
					if vr.Verb != "" && vr.Resource != "" {
						seen[vr] = struct{}{}
					}
				}
			}
		}
	} else {
		for _, set := range capabilitySets {
			for vr := range set {
				seen[VerbResource{Verb: vr.verb, Resource: vr.resource}] = struct{}{}
			}
		}
	}
	out := make([]VerbResource, 0, len(seen))
	for vr := range seen {
		out = append(out, vr)
	}
	return out
}

// overlay folds one level's grants over one pair: deny wins within the level,
// an allow decides otherwise, and a level with nothing to say leaves the
// previous answer standing. Inactive rows decide nothing.
//
// `by` is the subject of a grant carrying the deciding effect -- a deny when
// any denies, an allow otherwise -- the lowest id when several do, so two
// reads of one subject name the same group. It is provenance only: which
// grant is named never changes the answer.
func overlay(grants []Grant, verb, resource string) (held bool, decided bool, by string) {
	sawAllow, sawDeny := false, false
	allowBy, denyBy := "", ""
	lowest := func(current, next string) string {
		next = strings.TrimSpace(next)
		if current == "" || (next != "" && next < current) {
			return next
		}
		return current
	}
	for _, g := range grants {
		if g.Inactive || g.Verb != verb || g.Resource != resource {
			continue
		}
		switch g.Effect {
		case GrantDeny:
			sawDeny = true
			denyBy = lowest(denyBy, g.SubjectId)
		case GrantAllow:
			sawAllow = true
			allowBy = lowest(allowBy, g.SubjectId)
		}
	}
	if sawDeny {
		return false, true, denyBy
	}
	if sawAllow {
		return true, true, allowBy
	}
	return false, false, ""
}

// grantLevels is what was read of a subject's grants, level by level. A level
// that could not be read may be missing grants, and says so: a grant that is in
// it was read, and one that is not in it may still exist.
type grantLevels struct {
	user, group             []Grant
	userUnread, groupUnread bool
}

// errGroupsUnread is what a listener hears at a question about a subject whose
// groups could not all be read, when it did not hear that read fail itself.
var errGroupsUnread = errors.New("the groups of the person could not all be read")

// grantsFor reads both levels for a subject, through the request memo when
// one is installed.
//
// A LEVEL THAT COULD NOT BE READ IS SAID TO BE, and decideOver holds nothing
// that it could have taken away. The error is noted for whoever installed a
// ReadFailures to hear it, at the question that made the read and at each that
// the memo answers: "not held" alone does not say which of the two it is.
func grantsFor(ctx context.Context, src GrantSource, subject Subject) grantLevels {
	memo, _ := ctx.Value(grantMemoKey{}).(*grantMemo)
	if memo == nil {
		return readGrants(ctx, src, subject)
	}
	entry := memo.entryFor(subject)
	entry.once.Do(func() {
		reading, failures := ContextHearingReadFailures(ctx)
		entry.read = readGrants(reading, src, subject)
		entry.failed = failures.Err()
	})
	NoteReadFailure(ctx, entry.failed)
	return entry.read
}

// readGrants reads the two levels. The group level is read when the subject's
// groups were, which of them bind was, and those groups' grants were: it
// listens to all three, and passes on what it hears. Of whom no denial binds it
// leaves the denials out (DenialBindingSource).
func readGrants(ctx context.Context, src GrantSource, subject Subject) grantLevels {
	var read grantLevels
	user, err := src.ActiveGrantsForUser(ctx, subject.UserId)
	if err == nil {
		read.user = user
	} else {
		read.userUnread = true
		NoteReadFailure(ctx, err)
	}

	asking, failures := ContextHearingReadFailures(ctx)
	if groups := BindingGroups(asking, src, subject); len(groups) > 0 {
		group, err := src.ActiveGrantsForGroups(asking, groups)
		if err == nil {
			read.group = group
		} else {
			NoteReadFailure(asking, err)
		}
	}
	if subject.GroupsUnread {
		NoteReadFailure(asking, errGroupsUnread)
	}
	if err := failures.Err(); err != nil {
		read.groupUnread = true
		NoteReadFailure(ctx, err)
	}

	denies := func(g Grant) bool { return g.Effect == GrantDeny }
	if binding, ok := src.(DenialBindingSource); ok && (slices.ContainsFunc(read.user, denies) || slices.ContainsFunc(read.group, denies)) &&
		!binding.DenialsBind(ctx, subject) {
		read.user = slices.DeleteFunc(slices.Clone(read.user), denies)
		read.group = slices.DeleteFunc(slices.Clone(read.group), denies)
	}
	return read
}

// BindingGroups is the subject's groups whose grants take part in its
// decision, the question readGrants asks before it reads a group grant. Which
// of the subject's groups bind is a question about the CLUSTER
// (GroupBindingSource says why), so for a decision that names no account the
// source answers it; a decision about an account carries that account's
// groups, and every one of them binds. A source that does not answer binds
// every group.
//
// Exported for a reader of group grants outside the resolver: asking this
// function keeps the two from disagreeing about which groups bind.
func BindingGroups(ctx context.Context, src GrantSource, subject Subject) []string {
	groups := subject.GroupIds
	if binding, ok := src.(GroupBindingSource); ok && subject.Account == "" && len(groups) > 0 {
		groups = binding.GroupsBinding(ctx, subject)
	}
	return groups
}

// grantMemo is the per-request holder, keyed BY SUBJECT rather than held as
// one value: a nested call under borrowed or system authority shares the
// request's context, and a memo that remembered the outer caller's grants
// would hand them to the inner one.
//
// The account a decision is about is part of the key. A decision about the
// cluster and one about an account can name the same person with the same
// groups and still read different grants (readGrants asks which groups bind
// only for the cluster), and one request asks both.
//
// So are the subject's role and its Unranked flag. Which groups bind a decision
// about the cluster is asked of the whole subject (GroupBindingSource): the
// engine leaves a client account's groups out for primary staff, judged by the
// role the subject carries, or by the role the person's row stores when the
// subject is a stand-in. And one request can resolve one person under two
// roles: a server-side write may put a writer the server built for the caller
// over the caller's own session. Keyed without them, whichever was asked first
// answered for both, so a client's deny on its group could bar the cluster
// owner for the rest of that request, or miss the writer it binds
// (TestTheGrantMemoKeepsTheRoleAndTheStandInApart).
//
// And so is whether all of the subject's groups could be read. A list of groups
// that is missing one can look like a list that is whole, and one request can
// ask with both (TestTheGrantMemoKeepsAPersonWhoseGroupsCouldNotAllBeReadApart).
//
// Beside them it keeps each person's standing (KeepStanding), which goes by the person
// alone.
type grantMemo struct {
	mu        sync.Mutex
	entries   map[string]*grantMemoEntry
	standings map[string]*standingEntry
}

type standingEntry struct {
	mu       sync.Mutex
	kept     bool
	standing Standing
	err      error
}

// keep is what read answers, kept from the first time that it was not cut short. The others
// who ask wait for it.
func (e *standingEntry) keep(ctx context.Context, read func() (Standing, error)) (Standing, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.kept {
		e.standing, e.err = read()
		cutShort := e.err != nil && (ctx.Err() != nil || errors.Is(e.err, context.Canceled) || errors.Is(e.err, context.DeadlineExceeded))
		e.kept = !cutShort
	}
	return e.standing, e.err
}

func (m *grantMemo) standingOf(person string) *standingEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.standings == nil {
		m.standings = map[string]*standingEntry{}
	}
	entry, ok := m.standings[person]
	if !ok {
		entry = &standingEntry{}
		m.standings[person] = entry
	}
	return entry
}

type grantMemoEntry struct {
	once sync.Once
	read grantLevels
	// failed is the first read behind it that failed (grantsFor).
	failed error
}

type grantMemoKey struct{}

func (m *grantMemo) entryFor(subject Subject) *grantMemoEntry {
	groups := append([]string(nil), subject.GroupIds...)
	sort.Strings(groups)
	standIn := "person"
	if subject.Unranked {
		standIn = "stand-in"
	}
	all := "all of these groups"
	if subject.GroupsUnread {
		all = "at least these groups"
	}
	key := strings.Join([]string{subject.UserId, subject.Account, normalizeSlug(string(subject.Role)), standIn, all, strings.Join(groups, "\x1e")}, "\x1f")
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries == nil {
		m.entries = map[string]*grantMemoEntry{}
	}
	entry, ok := m.entries[key]
	if !ok {
		entry = &grantMemoEntry{}
		m.entries[key] = entry
	}
	return entry
}

// ContextWithGrantMemo installs the per-request memo, once. The engine calls
// it at its execute entry; a context that already carries one is returned
// unchanged, so nested entries share the request's memo.
func ContextWithGrantMemo(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(grantMemoKey{}).(*grantMemo); ok {
		return ctx
	}
	return context.WithValue(ctx, grantMemoKey{}, &grantMemo{})
}

// ContextSharingGrantMemo is ctx with the memo that another context has, for several
// questions about one person that share what one of them read.
func ContextSharingGrantMemo(ctx, with context.Context) context.Context {
	return context.WithValue(ctx, grantMemoKey{}, with.Value(grantMemoKey{}))
}

// ReadFailures hears the authorization reads that failed while one question
// was being answered.
//
// What could not be read is not held and not reached: readGrants here and the
// membership reads in component/memql answer so, for every gate alike. That
// answer looks like the one about somebody who was never given the right, and
// telling a person that they may not is only right in the second case. So
// whoever refuses installs a holder and says "try again" when anything was
// noted on it. A read ABOUT somebody does the same (integration.rbac's
// effectiveAccessForSubject, and a person's own effectiveCapabilities): it shows
// a picture, and one drawn from part of the rows is a wrong picture stated with
// confidence. The readers answer the same with a holder and without one, and
// with none installed noting is a no-op.
type ReadFailures struct {
	mu    sync.Mutex
	first error
}

type readFailuresKey struct{}

// ContextWithReadFailures installs a fresh holder and returns it beside the
// context its reads must run on.
//
// A GRANT MEMO OF ITS OWN COMES WITH IT, so that a read that failed earlier in
// the request is made again: the request's memo keeps the failure with the
// answer, and would tell it to this holder too. Reads under the holder are
// memoised on the new memo instead, so they cost what they cost anywhere else.
func ContextWithReadFailures(ctx context.Context) (context.Context, *ReadFailures) {
	ctx, failures := ContextHearingReadFailures(ctx)
	return context.WithValue(ctx, grantMemoKey{}, &grantMemo{}), failures
}

// ContextHearingReadFailures installs a fresh holder and leaves the request's
// memos where they are. It is for an answer that the request keeps: what the
// request has read before stands behind it too, costs nothing more, and tells
// this holder of a read that failed as it tells whoever else asks (grantsFor).
// It is also for a call from its start, before there is a memo: every question
// that is asked until one is installed reads for itself.
func ContextHearingReadFailures(ctx context.Context) (context.Context, *ReadFailures) {
	if ctx == nil {
		ctx = context.Background()
	}
	failures := &ReadFailures{}
	return context.WithValue(ctx, readFailuresKey{}, failures), failures
}

// NoteReadFailure records a read's error on the context's holder, when there
// is one. A source whose answer has no place for an error says by it that the
// answer may be missing something (MembershipSource, GroupBindingSource).
//
// The innermost holder hears it and no other. Whoever installs one inside a call
// passes on what it heard, so that the call's own holder hears it too.
func NoteReadFailure(ctx context.Context, err error) {
	if ctx == nil || err == nil {
		return
	}
	failures, _ := ctx.Value(readFailuresKey{}).(*ReadFailures)
	if failures == nil {
		return
	}
	failures.mu.Lock()
	defer failures.mu.Unlock()
	if failures.first == nil {
		failures.first = err
	}
}

// Err is the first failure noted, or nil when every read answered.
func (f *ReadFailures) Err() error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.first
}

// GrantRowID derives the one id a (subjectKind, subjectId, verb, resourceType)
// tuple ever has -- the groupMembership discipline (D11): re-granting writes a
// new VERSION of one logical row rather than a second row, and revoking writes
// `active: false` at the same id.
//
// PER-PART DIGESTS, NOT A SEPARATOR (memql#3009). A resource type carries ':'
// and '/' (`app:<id>/<part>`), and the id becomes the short id of a
// canonical `v1:rbac:grant:<id>` -- so a joined form would both collide on a
// moved boundary and put a colon where BareShortId splits. Each part is
// sha256-hex (a fixed 64 characters), so the concatenation has exactly one
// decomposition, and the whole is digested again so the id is one short token.
func GrantRowID(subjectKind, subjectId, verb, resourceType string) string {
	return digestOfParts(subjectKind, subjectId, verb, resourceType)
}

// TickRowID derives the one id that a permission ticked for a person ever has, whichever
// way the person's id is spelled. It is a digest of its parts, as GrantRowID is.
func TickRowID(userID, permission string) string {
	return digestOfParts(bareUserId(userID), permission)
}

func digestOfParts(parts ...string) string {
	var joined strings.Builder
	for _, part := range parts {
		sum := sha256.Sum256([]byte(strings.TrimSpace(part)))
		joined.WriteString(hex.EncodeToString(sum[:]))
	}
	sum := sha256.Sum256([]byte(joined.String()))
	return hex.EncodeToString(sum[:])
}
