package memql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// ticks.go -- how what is ticked for a person is changed, and what somebody is told of their
// own permissions. standing.go reads both. Who may give what, and the words for it, are
// integrations/rbac's (ticks.go there).

// CodeAccessUnavailable is the code of the answer where what somebody may do could not be
// read or stored. Nobody was refused and nothing was changed, so whoever asks tries again.
const CodeAccessUnavailable = "access_unavailable"

// personPermissionsChanged is the action of the entry that a save leaves in the log.
const personPermissionsChanged = "person_permissions_changed"

// TickedPerson is somebody as their rows say it at the moment.
type TickedPerson struct {
	ID        string        // bare
	Name      string        // what people call them
	Known     bool          // there is a row of them
	BroughtIn string        // the bare id of whoever brought them in, "" where that is not known
	Suspended bool          // for now
	Place     auth.Place    // also while they are suspended
	Ticks     []string      // what is ticked for them alone, beside their roles
	Roles     []TeamRole    // a member's
	Unknown   []string      // roles of theirs that come with another version of the program, and give nothing here
	Standing  auth.Standing // what counts: no place while they are suspended or shut out
}

// personsRows are what a TickedPerson was read from.
type personsRows struct {
	user  memorynodes.MemoryNode
	ticks []memorynodes.MemoryNode
	roles []memorynodes.MemoryNode // that they have them

	belongs auth.Belonging // what their memberships say
}

// PersonsTicks reads somebody's place, ticks and roles, by either spelling of their id, and not from
// what the request has kept.
func (e *MemQLEngine) PersonsTicks(ctx context.Context, userID string) (TickedPerson, error) {
	person, _, err := e.personsTicks(ctx, userID)
	if err != nil {
		return TickedPerson{}, unreadRefusal(ctx, CodeAccessUnavailable, "what this person may do", err)
	}
	return person, nil
}

func (e *MemQLEngine) personsTicks(ctx context.Context, userID string) (TickedPerson, personsRows, error) {
	person := strings.TrimPrefix(strings.TrimSpace(userID), conceptIdentityUser+":")
	if strings.Contains(person, ":") {
		return TickedPerson{ID: person}, personsRows{}, nil // an id of another kind, which is nobody's
	}
	return e.readPerson(ctx, person)
}

// GivenTicks is what ticking these permissions for somebody comes to.
type GivenTicks struct {
	Person   TickedPerson // as they are after it
	Effect   RoleEffect   // what they hold then and did not, and the other way round
	Revision string       // for the next change

	want []string
}

// JudgesTicks is what is to be ticked for the person when the saver asks for it, or why not. A
// person who has changed since the saver looked is stale. It is asked with both of them as they
// are stored at that moment.
type JudgesTicks func(saver, person TickedPerson, stale bool) ([]string, error)

// ErrTicksLookAgain is the answer to a save by what is not so any more.
func ErrTicksLookAgain() error { return refusedToLookAgain() }

func (t *wholeTeam) judgeTicks(by, person TickedPerson, revision string, judges JudgesTicks) (GivenTicks, error) {
	want, err := judges(by, person, revision != t.revisionOf(person))
	if err != nil {
		return GivenTicks{}, err
	}
	after := person
	after.Ticks = auth.SortedPermissions(want)
	after.Standing = standingWith(person.Standing.Place, after.Ticks, after.Roles)
	return GivenTicks{Person: after, Effect: person.changedInto(after, declaredPermissions()), Revision: revision, want: after.Ticks}, nil
}

// CheckTicks is what ChangeTicks would come to now, with the revision to do it with. Nothing is
// written.
func (e *MemQLEngine) CheckTicks(ctx context.Context, asker, userID string, judges JudgesTicks) (GivenTicks, error) {
	team, err := e.readTeam(ctx)
	if err != nil {
		return GivenTicks{}, unreadRefusal(ctx, CodeAccessUnavailable, "what this person may do", err)
	}
	person := team.person(userID)
	return team.judgeTicks(team.person(asker), person, team.revisionOf(person), judges)
}

// ChangeTicks makes what is ticked for somebody what judges says, in one transaction under
// the lock of all authority, and answers how they stand after it. If judges answers with an
// error, that is the answer and nothing is written. revision is the one that PersonsRoles or
// CheckTicks gave.
//
// Only what differs is written, with one entry in the log. A save that changes nothing leaves
// neither. saver is who WhoChangesTheTeam says.
func (e *MemQLEngine) ChangeTicks(caller context.Context, saver, userID, revision string, judges JudgesTicks) (done GivenTicks, err error) {
	err = e.saveUnderAuthority(caller, saver, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		by, person := team.person(saver), team.person(userID)
		ctx, refused, err = e.useApprovalFor(ctx, tx, saver, ApprovalOfTicks(person.Name, person.ID))
		if err != nil || refused != nil {
			return nil, refused, err
		}
		is, refused := team.judgeTicks(by, person, revision, judges)
		if refused != nil {
			return nil, refused, nil
		}
		given, taken := missingFrom(is.want, person.Ticks), missingFrom(person.Ticks, is.want)
		if len(given)+len(taken) == 0 {
			done = is
			return nil, nil, nil
		}

		ctx, w := e.newAccountAccessWriter(ctx, tx, team.state(by.ID, person.ID), by.ID, accountAuthorityMutation{}, "personPermissionsSet")
		for _, permission := range given {
			if err := w.appendRow(ctx, conceptRbacTick, auth.TickRowID(person.ID, permission), map[string]any{
				"userId": person.ID, "permission": permission, "givenBy": by.ID, "active": true,
			}); err != nil {
				return nil, nil, err
			}
		}
		ends := slices.DeleteFunc(slices.Clone(team.rows[person.ID].ticks), func(row memorynodes.MemoryNode) bool {
			return !slices.Contains(taken, stringFromAny(accountRowPayload(row)["permission"]))
		})
		if err := w.end(ctx, conceptRbacTick, ends, by.ID); err != nil {
			return nil, nil, err
		}
		if err := w.record(ctx, personPermissionsChanged, "user", person.ID, map[string]any{
			"userId": person.ID, "given": append([]string{}, given...), "taken": append([]string{}, taken...), "actorPlace": string(by.Place),
		}); err != nil {
			return nil, nil, err
		}
		if team, err = e.readTeam(ctx); err != nil {
			return nil, nil, err
		}
		done = is
		done.Person = team.person(person.ID)
		done.Revision = team.revisionOf(done.Person)
		if !slices.Equal(done.Person.Ticks, is.want) {
			return nil, nil, errNotWhatWasToBeSaved
		}
		return w.written, nil, nil
	})
	if err != nil {
		return GivenTicks{}, err
	}
	return done, nil
}

// ErrNoPlace is what somebody is told who is signed in and not on the team. A client shows them
// a page that says so.
var ErrNoPlace = &BuiltinRefusal{Status: 7 /* PermissionDenied */, Code: "no_place", Sentence: "you have no place in this organization"}

// AskForAPlace refuses whoever a place decides about and who has none. It is asked where somebody
// makes a way in for themselves. A place that could not be read is an error to try again.
func AskForAPlace(ctx context.Context) error {
	if !goesByPlace(ctx) {
		return nil
	}
	place, err := auth.PlaceOnCall(ctx)
	if err != nil {
		return unreadRefusal(ctx, CodeAccessUnavailable, "whether you are on the team", err)
	}
	if place == auth.PlaceNone {
		return ErrNoPlace
	}
	return nil
}

// PersonHasAPlace is ErrNoPlace for somebody who is not on the team, where places decide. It is
// asked where a way in is made for them, or something is approved with a passkey of theirs. A
// place that could not be read is another error, to try again.
func PersonHasAPlace(ctx context.Context, person string) error {
	if !auth.PlacesDecide() {
		return nil
	}
	var standing auth.Standing
	err := errors.New("this node cannot read who is on the team")
	if source := auth.InstalledStandingSource(); source != nil {
		standing, err = source.StandingOf(ctx, BareShortId(person))
	}
	if err != nil {
		return unreadRefusal(ctx, CodeAccessUnavailable, "whether they are on the team", err)
	}
	if standing.Place == auth.PlaceNone {
		return ErrNoPlace
	}
	return nil
}

// standingOnCall is the standing of whoever calls a builtin that is for everybody with a place.
// Whoever has none is refused, and so is everybody where places do not decide.
func (e *MemQLEngine) standingOnCall(ctx context.Context) (auth.Standing, error) {
	if !auth.PlacesDecide() {
		return auth.Standing{}, ErrNoPermissionsHere
	}
	var standing auth.Standing
	if subject, ok := auth.SubjectFromContext(ctx); ok && subject.GoesByPlace() {
		var err error
		if standing, err = e.StandingOf(ctx, subject.UserId); err != nil {
			auth.NoteReadFailure(ctx, err)
			return auth.Standing{}, unreadRefusal(ctx, CodeAccessUnavailable, "what you may do", err)
		}
	}
	if standing.Place == auth.PlaceNone {
		return auth.Standing{}, ErrNoPlace
	}
	return standing, nil
}

// myPermissionsBuiltin answers whoever calls what they may do: their place, each permission
// that is open to them, in its words, and each right that a permission opens or that is on
// something of the engine's own. With a badge that is what the badge gives. Whoever has no
// place is refused.
func (e *MemQLEngine) myPermissionsBuiltin(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	standing, err := e.standingOnCall(ctx)
	if err != nil {
		return nil, err
	}
	permissions, rights := []map[string]any{}, []map[string]any{}
	for _, app := range auth.Permissions() {
		for _, p := range app.Permissions {
			if !standing.HoldsPermission(app.App, p.ID) {
				continue
			}
			permissions = append(permissions, map[string]any{"app": app.App, "permission": app.App + "/" + p.ID, "says": p.Says})
			for _, right := range p.Opens {
				rights = append(rights, map[string]any{"verb": right.Verb, "resource": right.Resource})
			}
		}
	}
	for _, resource := range coreResources {
		for _, verb := range knownVerbs() {
			if _, _, opened := auth.PermissionThatOpens(verb, resource); !opened && standing.Holds(verb, resource) {
				rights = append(rights, map[string]any{"verb": verb, "resource": resource})
			}
		}
	}
	place := standing.Place
	if standing.Badge {
		place = auth.PlaceMember
	}
	payload, err := json.Marshal(map[string]any{"place": place, "badge": standing.Badge, "roles": append([]string{}, standing.Roles...), "permissions": permissions, "rights": rights})
	if err != nil {
		return nil, fmt.Errorf("myPermissions: %w", err)
	}
	return []memorynodes.MemoryNode{{ID: "my-permissions", Concept: "rbac:myPermissions", Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(), Payload: payload}}, nil
}
