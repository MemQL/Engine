package auth

// PLACES AND TICKS.
//
// A person on the team is its Owner, a Manager or a member. The Owner holds every
// right. A Manager holds what the team may be given and what is for the Owner and
// Managers, but the money only where it is ticked for them. A member holds what their roles
// give (team_roles.go) and what is ticked for them, permission by permission. What each permission opens and who it is for is in the registry
// (permissions.go); the rights that no permission opens are in Standing.Holds.
//
// This decides unless MEMQL_PLACES is "off". A person's standing, read
// through the installed StandingSource, is the whole answer about them: their role,
// the catalog, groups and grants are not asked. Work of the server that is in no
// person's name goes by its role and the catalog, either way.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// Place is what somebody is on the team.
type Place string

const (
	PlaceNone    Place = "" // not on the team: a shut account, somebody of other accounts, or nobody stored
	PlaceOwner   Place = "owner"
	PlaceManager Place = "manager"
	PlaceMember  Place = "member"
)

// The roles of the places that no older role has the name of. They are roles only
// where places decide.
const (
	RoleManager Role = "manager"
	RoleMember  Role = "member"
)

// PlacesEnv is the setting that says whether places decide. Empty or "on" they do, with
// "off" the roles do as before, and a node does not start with another value
// (CheckPlacesSetting). A space or a newline around the word is nothing.
//
// ALL NODES OF AN INSTANCE HAVE TO AGREE. They share its rows, and each decides by its own
// setting: a node where it is off goes by the roles that the rows still have.
const PlacesEnv = "MEMQL_PLACES"

var (
	placesFromEnv = sync.OnceValue(placesBySetting)
	placesSet     atomic.Pointer[bool] // by SetPlacesDecide
)

func placesBySetting() bool { return strings.TrimSpace(os.Getenv(PlacesEnv)) != "off" }

// CheckPlacesSetting refuses a value of the setting that is none. A node asks it as it
// starts, before anything is decided.
func CheckPlacesSetting() error {
	switch value := os.Getenv(PlacesEnv); strings.TrimSpace(value) {
	case "", "off", "on":
		return nil
	default:
		return fmt.Errorf(`%s is %q: it has to be empty, "off" or "on"`, PlacesEnv, value)
	}
}

// PlacesDecide reports whether places and ticks say who may do what. The setting is
// read once, at the first question.
func PlacesDecide() bool {
	if on := placesSet.Load(); on != nil {
		return *on
	}
	return placesFromEnv()
}

// SetPlacesDecide turns the switch for a test, until undo is called.
func SetPlacesDecide(on bool) (undo func()) {
	before := placesSet.Swap(&on)
	return func() { placesSet.Store(before) }
}

// Belonging is what the memberships of a person say of the organization.
type Belonging int

const (
	BelongsUnsaid    Belonging = iota // nothing: they have none
	BelongsHere                       // they are in the organization
	BelongsElsewhere                  // they have been in other accounts alone
	BelongsNoMore                     // they were taken out of the organization
)

// PlaceIn is the place of a stored person (PlaceOf), with what their memberships say. The
// Owner is the Owner whatever they say. Whoever was taken out of the organization has none, and
// so has whoever belongs to other accounts, unless a place is stored for them.
func PlaceIn(user map[string]any, belongs Belonging) Place {
	place := PlaceOf(user)
	if place != PlaceOwner && (belongs == BelongsNoMore || belongs == BelongsElsewhere && user["place"] == nil) {
		return PlaceNone
	}
	return place
}

// PlaceOf is what a person's row alone says of their place (PlaceIn). The role owner alone says who the Owner is.
// Of everybody else the field place says whether they are a manager or a member, and
// without it they are a member. Whoever is not said to be active, is suspended or
// deleted has none, and so has a row whose field is another word.
func PlaceOf(user map[string]any) Place {
	if shutOut(user) {
		return PlaceNone
	}
	if isOwnerRung(stringField(user, "role")) {
		return PlaceOwner
	}
	switch user["place"] {
	case nil, string(PlaceMember):
		return PlaceMember
	case string(PlaceManager):
		return PlaceManager
	default:
		return PlaceNone
	}
}

func shutOut(user map[string]any) bool {
	unset := func(key string, blank any) bool { return user[key] == nil || user[key] == blank }
	return user["active"] != true || !unset("suspendedAt", "") || !unset("deleted", false)
}

// Role is the role that somebody at this place acts with, and "" for none.
func (p Place) Role() Role {
	if !p.onTheTeam() {
		return ""
	}
	return Role(p)
}

// StoredRole is the role that a person's row gives them: the one it stores, or where
// places decide that of its place (PlaceOf), and then "" for whoever is not active. Whether
// they are on the team their memberships say as well (PlaceIn).
func StoredRole(user map[string]any) Role {
	if !PlacesDecide() {
		return Role(stringField(user, "role"))
	}
	return PlaceOf(user).Role()
}

// StoredRoleInAnyState is StoredRole of somebody who may be suspended or shut out. It is
// for a question about how they stand to others, where nobody becomes less by that.
func StoredRoleInAnyState(user map[string]any) Role {
	if !PlacesDecide() {
		return StoredRole(user)
	}
	if len(user) == 0 {
		return ""
	}
	return PlaceOf(inAnyState(user)).Role()
}

// PlaceInAnyState is PlaceIn of somebody who may be suspended or shut out.
func PlaceInAnyState(user map[string]any, belongs Belonging) Place {
	if len(user) == 0 {
		return PlaceNone
	}
	return PlaceIn(inAnyState(user), belongs)
}

func inAnyState(user map[string]any) map[string]any {
	return map[string]any{"active": true, "place": user["place"], "role": user["role"]}
}

// NamesAPlace reports whether a role is the name of a place and of no role that somebody
// can be given: "manager" and "member", where places decide. A place is stored in a field of
// its own, and neither a token nor whatever writes a role says it.
func NamesAPlace(role Role) bool {
	role = Role(normalizeSlug(string(role)))
	return PlacesDecide() && (role == RoleManager || role == RoleMember)
}

// ArrivalRole is the role that is stored for somebody who comes in for the first time, of
// the one that a setting, an invitation, a directory or a client names for them. Where
// places decide they are a member, whatever it names, and a member's row says viewer.
func ArrivalRole(named string) string {
	if PlacesDecide() {
		return string(seedSlugViewer)
	}
	return named
}

// ArrivesAsAMember reports whether a word for somebody who is let in names what they are
// where places decide, or a role that was the same or less. A word for more gets nobody
// more: whoever says it is told that.
func ArrivesAsAMember(word string) bool {
	switch Role(normalizeSlug(word)) {
	case "", RoleMember, seedSlugUser, seedSlugViewer, RoleWriter, RoleReader:
		return PlacesDecide()
	}
	return false
}

func (p Place) onTheTeam() bool {
	return p == PlaceOwner || p == PlaceManager || p == PlaceMember
}

// Standing is what decides about a person: their place, what is ticked for them or given by
// their roles, which counts the same, and whether they came with a badge.
type Standing struct {
	Place Place
	Ticks []string // "campaigns/send": what is ticked for them, and what their roles give
	Roles []string // the names of a member's roles, to tell them. They decide nothing
	Badge bool
}

// atHand is the standing that counts. A badge is never more than a member: an Owner's or
// a Manager's has what everybody has.
func (s Standing) atHand() Standing {
	if s.Badge && (s.Place == PlaceOwner || s.Place == PlaceManager) {
		return Standing{Place: PlaceMember, Badge: true}
	}
	return s
}

// Holds reports whether the standing alone gives a right. Of create, update and delete
// on data that is the Owner's; whoever else writes does so inside an action
// (ContextWithAdmittedAction).
func (s Standing) Holds(verb, resource string) bool {
	if app, p, ok := PermissionThatOpens(verb, resource); ok {
		return s.HoldsPermission(app, p.ID)
	}
	s = s.atHand()
	switch {
	case verb == VerbRead && resource == ResourceData:
		return s.Place.onTheTeam()
	case resource == ResourcePrincipal, verb == VerbCreate && resource == ResourceAdmission,
		resource == ResourceConstruct, resource == ResourceDeployment: // how the instance is built and deployed
		return s.Place == PlaceOwner || s.Place == PlaceManager
	default:
		return s.Place == PlaceOwner
	}
}

// HoldsPermission reports whether the standing has an app's permission and this instance the
// app (InstanceHas). Without the app nobody has one, the Owner neither.
func (s Standing) HoldsPermission(app, id string) bool {
	return s.GivenPermission(app, id) && AnyAppAskedFor([]string{app}, app+"/"+id)
}

// GivenPermission reports whether place and ticks give an app's permission, whether or not
// this instance has the app: what is ticked waits for the app to come back. A member has one
// that is ticked for them, if they have the one that it needs as well, and so has a Manager
// one that is money. A tick that the app does not declare gives nothing.
func (s Standing) GivenPermission(app, id string) bool {
	// What is registered is never changed, so it can be read after the lock.
	permissionsMu.RLock()
	declared := appPermissions[app].Permissions
	permissionsMu.RUnlock()
	return s.atHand().has(app, declared, id)
}

func (s Standing) has(app string, declared []Permission, id string) bool {
	at := slices.IndexFunc(declared, func(p Permission) bool { return p.ID == id })
	if at < 0 {
		return false
	}
	p := declared[at]
	ticked := func() bool {
		return p.For == ForTeam && slices.Contains(s.Ticks, app+"/"+id) && (p.Needs == "" || s.has(app, declared, p.Needs))
	}
	switch s.Place {
	case PlaceOwner:
		return true
	case PlaceManager:
		return p.For == ForEverybody || p.For == ForOwnerAndManager || p.For == ForTeam && p.Money == NotMoney || ticked()
	case PlaceMember:
		return p.For == ForEverybody || ticked() && !(s.Badge && p.Money != NotMoney)
	default:
		return false
	}
}

// StandingSource reads a person's standing, by either spelling of their id. Whoever is
// not stored has the zero Standing. The engine installs one.
type StandingSource interface {
	StandingOf(ctx context.Context, userID string) (Standing, error)
}

var installedStandingSource atomic.Pointer[StandingSource]

// SetStandingSource installs the source, or clears it with nil.
func SetStandingSource(s StandingSource) {
	if s == nil {
		installedStandingSource.Store(nil)
		return
	}
	installedStandingSource.Store(&s)
}

// InstalledStandingSource returns the installed source, or nil.
func InstalledStandingSource() StandingSource {
	if p := installedStandingSource.Load(); p != nil {
		return *p
	}
	return nil
}

// KeepStanding is a person's standing with what the call says of it: read once in a
// request, whichever way their id is spelled, and with the badge of whoever acts, if it is
// their own, or began the work that is done in their name. A read that failed is kept as
// well, and nobody holds anything by it, unless it was cut short: whoever asks next, with
// time left, reads again. An installed source answers through it, and reads
// the person by the id that read is given: the bare one. An id of another kind stays whole
// there, and is nobody's. Whoever comes to a node where nobody signs in, for
// troubleshooting, is the Owner, and nobody is read.
func KeepStanding(ctx context.Context, userID string, read func(person string) (Standing, error)) (Standing, error) {
	if claims, _ := ClaimsFromContext(ctx); claims[LocalDevClaimKey] != nil && ServerMadeClusterOwner(ctx, userID) {
		return Standing{Place: PlaceOwner}, nil
	}
	person := bareUserId(userID)
	var standing Standing
	var err error
	if memo, _ := ctx.Value(grantMemoKey{}).(*grantMemo); memo != nil {
		standing, err = memo.standingOf(person).keep(ctx, func() (Standing, error) { return read(person) })
	} else {
		standing, err = read(person)
	}
	if err != nil {
		return Standing{}, err
	}
	ac, _ := AccessFromContext(ctx)
	standing.Badge = ac != nil && person != "" && bareUserId(ac.UserId) == person && (ac.badgeCredential || badgeBeganFor(ctx) == person)
	return standing, nil
}

// BadgeOf is whose badge this context goes by: the caller's own, or the one that began the
// work. "" is none.
func BadgeOf(ctx context.Context) string {
	if ac, _ := AccessFromContext(ctx); ac != nil && ac.badgeCredential {
		return bareUserId(ac.UserId)
	}
	return badgeBeganFor(ctx)
}

// WorkInAPersonsName reports whether the server does work here in a person's name, and no
// badge began it. A person's own request is not that.
func WorkInAPersonsName(ctx context.Context) bool {
	ac, _ := AccessFromContext(ctx)
	return ac != nil && !ac.Synthetic && BadgeOf(ctx) == "" && (ac.Unranked || restoredWorkOf(ctx, ac.UserId))
}

type admittedActionKey struct{}

type admittedAction struct {
	person, app string
	instance    bool         // it is about how the instance is built and deployed (ForTheInstance)
	over        *atomic.Bool // the action has ended (EndAdmittedAction)
}

// ContextWithAdmittedAction marks the call of an action that the engine has just let a
// person do, by the right it asked for. Inside it they write data, as far as the rules of
// the rows let them. Only component/memql sets it.
//
// The mark is of the innermost gate. A read, a right that no permission opens and an
// action of nobody's leave none, and end the one that was there. Whoever sets it ends it
// with the action (EndAdmittedAction).
func ContextWithAdmittedAction(ctx context.Context, userID, verb, resource string) context.Context {
	var mark admittedAction
	if app, _, ok := PermissionThatOpens(verb, resource); ok && verb != VerbRead {
		mark = admittedAction{person: bareUserId(userID), app: app, over: new(atomic.Bool)}
	} else if (resource == ResourceConstruct || resource == ResourceDeployment) && verb != VerbRead {
		mark = admittedAction{person: bareUserId(userID), instance: true, over: new(atomic.Bool)}
	}
	return context.WithValue(ctx, admittedActionKey{}, mark)
}

// EndAdmittedAction ends the action that ctx was marked with, for everything that still has
// the context or one made from it: what an action started and did not wait for goes on
// without its right to write.
func EndAdmittedAction(ctx context.Context) {
	if mark, _ := ctx.Value(admittedActionKey{}).(admittedAction); mark.over != nil {
		mark.over.Store(true)
	}
}

// withoutAdmittedAction is ctx outside of every action, for work that is taken up later.
func withoutAdmittedAction(ctx context.Context) context.Context {
	return context.WithValue(ctx, admittedActionKey{}, admittedAction{})
}

// AdmittedAction is the app of the action that the person is in, by either spelling of
// their id.
func AdmittedAction(ctx context.Context, userID string) (app string, ok bool) {
	mark := markOf(ctx, userID)
	return mark.app, mark.app != ""
}

// ForTheInstance reports whether the person is in an action that asked for a right to how the
// instance is built or deployed. It is in no app, and lends no right to write data: what it
// lends is component/memql's to say, kind by kind (lentForTheInstance).
func ForTheInstance(ctx context.Context, userID string) bool {
	return markOf(ctx, userID).instance
}

// markOf is the action that the person is in, and the zero value outside of one.
func markOf(ctx context.Context, userID string) admittedAction {
	mark, _ := ctx.Value(admittedActionKey{}).(admittedAction)
	if mark.person == "" || mark.person != bareUserId(userID) || mark.over.Load() {
		return admittedAction{}
	}
	return mark
}

// begunWithBadgeKey says on work that goes on with another actor than the call behind it
// whose badge that call came with.
type begunWithBadgeKey struct{}

func badgeBeganFor(ctx context.Context) string {
	person, _ := ctx.Value(begunWithBadgeKey{}).(string)
	return person
}

// keepingTheBadge is ctx with a note of the badge that the call on it came with, for a
// context on which somebody else is about to act or the same person without it. Every actor
// is put on a context through it (ContextWithAccess), so the note lasts through any number of them.
func keepingTheBadge(ctx context.Context) context.Context {
	if ac, _ := AccessFromContext(ctx); PlacesDecide() && ac != nil && ac.badgeCredential {
		return context.WithValue(ctx, begunWithBadgeKey{}, bareUserId(ac.UserId))
	}
	return ctx
}

// WritesOutsideActions reports whether the subject writes data without being in an action:
// the Owner, and work that the server does in the name of somebody on the team, unless a
// badge began it. It is about a subject that goes by a place.
func WritesOutsideActions(ctx context.Context, subject Subject) bool {
	return writesOutsideActions(ctx, subject, readStanding(ctx, subject.UserId))
}

// HasAPlace reports whether somebody is on the team. Nobody is whose place could not be read.
func HasAPlace(ctx context.Context, subject Subject) bool {
	return readStanding(ctx, subject.UserId).Place.onTheTeam()
}

// HasPermission reports whether somebody has a permission by its whole name, "campaigns/send".
// Nobody has one whose place and ticks could not be read.
func HasPermission(ctx context.Context, subject Subject, permission string) bool {
	app, id, _ := strings.Cut(permission, "/")
	return readStanding(ctx, subject.UserId).HoldsPermission(app, id)
}

// IsTheOwner reports whether somebody is the Owner. With a badge nobody is, and nobody whose
// place could not be read.
func IsTheOwner(ctx context.Context, subject Subject) bool {
	return readStanding(ctx, subject.UserId).atHand().Place == PlaceOwner
}

// PlaceOnCall is the place that counts for whoever a call acts for, as it is stored now: a
// badge's is a member's at most. The server's own work has none. A place that could not be
// read is an error.
func PlaceOnCall(ctx context.Context) (Place, error) {
	asking, failures := ContextHearingReadFailures(ctx)
	place := PlaceNone
	if subject, ok := SubjectFromContext(asking); ok && subject.GoesByPlace() {
		place = readStanding(asking, subject.UserId).atHand().Place
	}
	return place, failures.Err()
}

func writesOutsideActions(ctx context.Context, subject Subject, standing Standing) bool {
	if ac, _ := AccessFromContext(ctx); ac != nil && bareUserId(ac.UserId) == bareUserId(subject.UserId) &&
		(ac.badgeCredential || badgeBeganFor(ctx) != "") {
		return false
	}
	return standing.Holds(VerbCreate, ResourceData) ||
		standing.Place.onTheTeam() && (subject.Unranked || restoredWorkOf(ctx, subject.UserId))
}

// FloorRank is the rank that a definition asks for with a word (@requiresRank, rankFloor,
// unowned). Where places decide, "admin" and "developer" ask for the Owner or a Manager,
// "owner" for the Owner, and "user" and "viewer" for anybody on the team. Any other word
// ranks 0, which nobody is let through by.
func FloorRank(word string) int {
	if !PlacesDecide() {
		return RoleRank(Role(word))
	}
	switch Role(word) {
	case RoleOwner:
		return RoleRank(RoleOwner)
	case RoleAdmin, RoleDeveloper:
		return RoleRank(RoleManager)
	case seedSlugUser, seedSlugViewer:
		return RoleRank(RoleMember)
	default:
		return rankUnknown
	}
}

// Where places decide, a Decision comes from a place or from a permission. SourceId is
// the person's place, or the permission that opens the right, as "campaigns/send".
const (
	SourcePlace      = "place"
	SourcePermission = "permission"
)

var errNoStandingSource = errors.New("nothing is installed that reads a person's place")

// GoesByPlace reports whether a place is what decides about the subject.
func (s Subject) GoesByPlace() bool {
	return PlacesDecide() && s.isAPerson()
}

// isAPerson reports whether a place decides about the subject: a person, also where the
// server works in their name, and a caller who came without an id.
func (s Subject) isAPerson() bool {
	return !s.withoutGrants() || !NamesNoPerson(s.UserId)
}

// decideByPlace is DecideFor for a person where places decide, for as many rights as are
// asked: the standing is read once.
func decideByPlace(ctx context.Context, subject Subject) func(verb, resource string) Decision {
	standing := readStanding(ctx, subject.UserId)
	_, inAction := AdmittedAction(ctx, subject.UserId)
	mayWrite := inAction && standing.Place.onTheTeam() || writesOutsideActions(ctx, subject, standing)
	return func(verb, resource string) Decision {
		d := Decision{Verb: verb, Resource: resource, Held: standing.Holds(verb, resource), Source: SourcePlace, SourceId: string(standing.Place)}
		if app, p, ok := PermissionThatOpens(verb, resource); ok {
			d.Source, d.SourceId = SourcePermission, app+"/"+p.ID
		} else if resource == ResourceData && (verb == VerbCreate || verb == VerbUpdate || verb == VerbDelete) {
			d.Held = mayWrite
		}
		return d
	}
}

// readStanding is the person's standing, and none where it could not be read, which
// whoever listens hears (NoteReadFailure). Nobody is asked about without an id.
func readStanding(ctx context.Context, userID string) Standing {
	if strings.TrimSpace(userID) == "" {
		return Standing{}
	}
	src := InstalledStandingSource()
	if src == nil {
		NoteReadFailure(ctx, errNoStandingSource)
		return Standing{}
	}
	standing, err := src.StandingOf(ctx, userID)
	if err != nil {
		NoteReadFailure(ctx, err)
		return Standing{}
	}
	return standing
}

// everythingByPlace is EffectiveCapabilities for a person where places decide: every
// right that a permission opens, and those of the compiled sets.
func everythingByPlace(ctx context.Context, subject Subject) []Decision {
	rights := map[VerbResource]struct{}{}
	for _, app := range Permissions() {
		for _, p := range app.Permissions {
			for _, right := range p.Opens {
				rights[right] = struct{}{}
			}
		}
	}
	for _, set := range capabilitySets {
		for right := range set {
			rights[VerbResource{Verb: right.verb, Resource: right.resource}] = struct{}{}
		}
	}
	decide := decideByPlace(ctx, subject)
	all := make([]Decision, 0, len(rights))
	for right := range rights {
		all = append(all, decide(right.Verb, right.Resource))
	}
	slices.SortFunc(all, func(a, b Decision) int {
		return cmp.Or(cmp.Compare(a.Resource, b.Resource), cmp.Compare(a.Verb, b.Verb))
	})
	return all
}

// standingByPlace is roleStanding where places decide. A writer and a reader are what the
// server's own work acts as. No other role is known.
func standingByPlace(r Role) (rank int, known bool) {
	switch Role(normalizeSlug(string(r))) {
	case RoleOwner:
		return rankOwner, true
	case RoleManager:
		return rankAdmin, true
	case RoleMember, RoleReader:
		return rankViewer, true
	case RoleWriter:
		return rankUser, true
	default:
		return rankUnknown, false
	}
}

// roleHoldsByPlace is roleHasCapability where places decide: what a place holds with
// nothing ticked, and of a writer and a reader what the compiled sets have. It is asked
// of a role alone, which does not say whether a person has it.
func roleHoldsByPlace(r Role, verb, resource string) bool {
	switch r = Role(normalizeSlug(string(r))); r {
	case RoleWriter, RoleReader:
		return capabilitySets[r][vr(verb, resource)]
	default:
		return Standing{Place: Place(r)}.Holds(verb, resource)
	}
}
