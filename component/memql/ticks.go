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
	Known     bool          // there is a row of them
	Suspended bool          // for now
	Place     auth.Place    // also while they are suspended
	Standing  auth.Standing // what counts: no place while they are suspended or shut out
}

// personsRows are what a TickedPerson was read from.
type personsRows struct {
	user  memorynodes.MemoryNode
	ticks []memorynodes.MemoryNode
}

// PersonsTicks reads somebody's place and ticks, by either spelling of their id, and not from
// what the request has kept.
func (e *MemQLEngine) PersonsTicks(ctx context.Context, userID string) (TickedPerson, error) {
	person, _, err := e.personsTicks(ctx, userID)
	if err != nil {
		return TickedPerson{}, unreadRefusal(ctx, CodeAccessUnavailable, "what this person may do", err)
	}
	return person, nil
}

func (e *MemQLEngine) personsTicks(ctx context.Context, userID string) (TickedPerson, personsRows, error) {
	person := TickedPerson{ID: strings.TrimPrefix(strings.TrimSpace(userID), conceptIdentityUser+":")}
	var of personsRows
	if strings.Contains(person.ID, ":") {
		return person, of, nil // an id of another kind, which is nobody's
	}
	rows, err := e.standingRows(ctx, person.ID)
	if err != nil {
		return TickedPerson{}, of, err
	}
	if person.Standing, err = standingOf(rows); err != nil {
		return TickedPerson{}, of, err
	}
	for _, row := range rows {
		switch row.Concept {
		case conceptIdentityUser:
			of.user = row
		case conceptRbacTick:
			of.ticks = append(of.ticks, row)
		}
	}
	if user := accountRowPayload(of.user); user != nil {
		person.Known = true
		person.Suspended = user["suspendedAt"] != nil && user["suspendedAt"] != ""
		person.Place = auth.PlaceInAnyState(user, belongings(rows)[bareSpelling(of.user.ID)])
	}
	return person, of, nil
}

// ChangeTicks makes what is ticked for somebody what decide says, in one transaction under
// the lock of all authority, and answers how they stand after it. decide is given the saver
// and the person as they are stored at that moment. If it answers with an error, that is the
// answer and nothing is written.
//
// Only what differs is written, with one entry in the log. A save that changes nothing leaves
// neither. saver is somebody in their own session, which the caller has asked.
func (e *MemQLEngine) ChangeTicks(caller context.Context, saver, userID string, decide func(saver, person TickedPerson) ([]string, error)) (TickedPerson, error) {
	unavailable := func(what string, err error) error {
		if caller.Err() != nil {
			return err
		}
		return &BuiltinRefusal{Status: 14 /* Unavailable */, Code: CodeAccessUnavailable, Sentence: what + " just now; try again: " + err.Error()}
	}
	db := e.database()
	if db == nil {
		return TickedPerson{}, unavailable("this could not be saved", errNoDatabaseForCatalog)
	}
	ctx, cancel := context.WithTimeout(caller, 15*time.Second)
	defer cancel()
	var after TickedPerson
	var written []memorynodes.Node
	var refused error
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		ctx = contextWithAuthorityTx(ctx, tx)
		by, bysRows, err := e.personsTicks(ctx, saver)
		if err != nil {
			return err
		}
		person, theirs, err := e.personsTicks(ctx, userID)
		if err != nil {
			return err
		}
		want, err := decide(by, person)
		if err != nil {
			refused = err
			return err
		}
		want = slices.Compact(slices.Sorted(slices.Values(want)))
		missingFrom := func(list, from []string) []string {
			return slices.DeleteFunc(slices.Clone(list), func(tick string) bool { return slices.Contains(from, tick) })
		}
		had := person.Standing.Ticks
		given, taken := missingFrom(want, had), missingFrom(had, want)
		if len(given)+len(taken) == 0 {
			after = person
			return nil
		}

		s := &accountAccessState{users: map[string]memorynodes.MemoryNode{by.ID: bysRows.user, person.ID: theirs.user}}
		ctx, w := e.newAccountAccessWriter(ctx, tx, s, by.ID, accountAuthorityMutation{}, "personPermissionsSet")
		for _, permission := range given {
			if err := w.appendRow(ctx, conceptRbacTick, auth.TickRowID(person.ID, permission), map[string]any{
				"userId": person.ID, "permission": permission, "givenBy": by.ID, "active": true,
			}); err != nil {
				return err
			}
		}
		ends := slices.DeleteFunc(theirs.ticks, func(row memorynodes.MemoryNode) bool {
			p := accountRowPayload(row)
			return p["active"] != true || !slices.Contains(taken, stringFromAny(p["permission"]))
		})
		if _, err := w.changeRows(ctx, conceptRbacTick, ends, func(p map[string]any) {
			p["active"], p["givenBy"] = false, by.ID
		}); err != nil {
			return err
		}
		if err := w.record(ctx, personPermissionsChanged, "user", person.ID, map[string]any{
			"userId": person.ID, "given": append([]string{}, given...), "taken": append([]string{}, taken...), "actorPlace": string(by.Place),
		}); err != nil {
			return err
		}
		if after, _, err = e.personsTicks(ctx, person.ID); err != nil {
			return err
		}
		if !slices.Equal(after.Standing.Ticks, want) {
			return errors.New("what is stored is not what was to be saved")
		}
		written = w.written
		return nil
	})
	switch {
	case refused != nil:
		return TickedPerson{}, refused
	case err != nil:
		return TickedPerson{}, unavailable("this could not be saved", err)
	}
	e.announceAccountAccessWrites(caller, saver, written)
	return after, nil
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
	payload, err := json.Marshal(map[string]any{"place": place, "badge": standing.Badge, "permissions": permissions, "rights": rights})
	if err != nil {
		return nil, fmt.Errorf("myPermissions: %w", err)
	}
	return []memorynodes.MemoryNode{{ID: "my-permissions", Concept: "rbac:myPermissions", Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(), Payload: payload}}, nil
}
