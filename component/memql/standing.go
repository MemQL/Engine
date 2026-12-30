package memql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// standing.go -- a person's place, their roles and what is ticked for them, as they are stored
// (component/auth, places.go, says what they give).

// conceptRbacTick is the kind whose rows tick a permission for a person.
const conceptRbacTick = "v1:rbac:tick"

// The kinds of a role of the team, and of one that a person has (team_roles.go).
const (
	conceptTeamRole    = "v1:rbac:permissionSet"
	conceptPersonsRole = "v1:rbac:personSet"
)

var _ auth.StandingSource = (*MemQLEngine)(nil)

// StandingOf implements auth.StandingSource: the person's place, and what their active
// ticks and roles give, by either spelling of their id. It is read once in a request (auth.KeepStanding) and never
// kept beyond it, so a change counts from the next request on, on every node.
//
// Test: TestATickIsReadAtTheNextRequest.
func (e *MemQLEngine) StandingOf(ctx context.Context, userID string) (auth.Standing, error) {
	return auth.KeepStanding(ctx, userID, func(person string) (auth.Standing, error) { return e.readStanding(ctx, person) })
}

// readStanding reads the row, the ticks, the roles and the memberships of a person, by their bare
// id, in one statement, the newest version of each. A tick counts when that version says that it is
// active, and no other does, and so do a role and somebody's having it.
func (e *MemQLEngine) readStanding(ctx context.Context, person string) (auth.Standing, error) {
	read, _, err := e.readPerson(ctx, person)
	return read.Standing, err
}

func (e *MemQLEngine) readPerson(ctx context.Context, person string) (TickedPerson, personsRows, error) {
	rows, err := e.standingRows(ctx, person)
	if err != nil {
		return TickedPerson{}, personsRows{}, err
	}
	roles, err := teamRolesIn(rows)
	if err != nil {
		return TickedPerson{}, personsRows{}, err
	}
	return personIn(person, rows, roles)
}

func (e *MemQLEngine) standingRows(ctx context.Context, person string) ([]memorynodes.MemoryNode, error) {
	if person == "" {
		return nil, nil
	}
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, errNoDatabaseForCatalog
	}
	spellings := bun.In([]string{person, conceptIdentityUser + ":" + person})
	row := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).
		Where("concept = ?", conceptIdentityUser).
		Where("id IN (?)", spellings).
		OrderExpr(`"createdAt" DESC`).Limit(1)
	theirs := func(concept string) *bun.SelectQuery {
		return db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).
			DistinctOn("id").
			Where("concept = ?", concept).
			Where("payload->>'userId' IN (?)", spellings).
			OrderExpr(`id ASC, "createdAt" DESC`)
	}
	// The roles that any version of theirs names. Which of them they have now, personIn says.
	roles := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).
		DistinctOn("id").
		Where("concept = ?", conceptTeamRole).
		Where("id IN (SELECT ? || (payload->>'setId') FROM \"MemoryNodes\" WHERE concept = ? AND payload->>'userId' IN (?))",
			conceptTeamRole+":", conceptPersonsRole, spellings).
		OrderExpr(`id ASC, "createdAt" DESC`)
	var rows []memorynodes.MemoryNode
	if err := db.NewRaw("(?) UNION ALL (?) UNION ALL (?) UNION ALL (?) UNION ALL (?)", row, theirs(conceptRbacTick), theirs(conceptPersonsRole),
		theirs(conceptIdentityGroupMembership), roles).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("read the place, the ticks and the roles of a person: %w", err)
	}
	return rows, nil
}

// personIn is what the rows of a person say, by the roles that there are.
func personIn(person string, rows []memorynodes.MemoryNode, roles map[string]TeamRole) (TickedPerson, personsRows, error) {
	is := TickedPerson{ID: person}
	var of personsRows
	var place auth.Place
	has := map[string]TeamRole{}
	for _, row := range rows {
		if row.Concept == conceptTeamRole {
			continue
		}
		var payload map[string]any
		if err := json.Unmarshal(row.Payload, &payload); err != nil {
			return TickedPerson{}, personsRows{}, fmt.Errorf("read the row %s: %w", row.ID, err)
		}
		switch row.Concept {
		case conceptIdentityUser:
			of.user, is.Known = row, true
			is.Name, _ = payload["displayName"].(string)
			is.BroughtIn = BareShortId(stringFromAny(payload["broughtInBy"]))
			is.Suspended = payload["suspendedAt"] != nil && payload["suspendedAt"] != ""
			of.belongs = belongings(rows)[bareSpelling(row.ID)]
			is.Place, place = auth.PlaceInAnyState(payload, of.belongs), auth.PlaceIn(payload, of.belongs)
		case conceptRbacTick:
			of.ticks = append(of.ticks, row)
			if permission, _ := payload["permission"].(string); payload["active"] == true && permission != "" {
				is.Ticks = append(is.Ticks, permission)
			}
		case conceptPersonsRole:
			of.roles = append(of.roles, row)
			set, _ := payload["setId"].(string)
			if role, there := roles[set]; there && payload["active"] == true {
				has[role.ID] = role
			} else if payload["active"] == true && auth.ShippedRole(set) {
				is.Unknown = append(is.Unknown, set)
			}
		}
	}
	is.Ticks, is.Unknown = auth.SortedPermissions(is.Ticks), auth.SortedPermissions(is.Unknown)
	if is.Place == auth.PlaceMember {
		is.Roles = inOrder(has)
	}
	is.Standing = standingWith(place, is.Ticks, is.Roles)
	return is, of, nil
}

// belongings is what the memberships among these rows say of each person, by their bare id: the
// one answer to whether somebody is in the organization. The newest row of its own group is
// what counts, and without one a group of its own. A group of no account says nothing.
func belongings(rows []memorynodes.MemoryNode) map[string]auth.Belonging {
	belongs, own := map[string]auth.Belonging{}, map[string]memorynodes.MemoryNode{}
	for _, row := range rows {
		if row.Concept != conceptIdentityGroupMembership {
			continue
		}
		p := accountRowPayload(row)
		person, group := bareSpelling(stringFromAny(p["userId"])), bareIdOf(conceptIdentityGroup, stringFromAny(p["groupId"]))
		account, active := bareAccountId(stringFromAny(p["accountId"])), stringFromAny(p["status"]) == "active"
		if account == "" {
			account, _ = strings.CutPrefix(group, "acct-")
			if account == group {
				continue
			}
		}
		before, ruled := own[person]
		switch {
		case group == "acct-"+primaryAccountBareId():
			if ruled && !newerRow(row, before) {
				continue
			}
			own[person], belongs[person] = row, auth.BelongsNoMore
			// Whoever handed the instance on while roles decided was not taken out by that: they
			// stay on the team. Only a hand-over stores a removed row of this origin here.
			if active || p["origin"] == membershipOriginTransfer {
				belongs[person] = auth.BelongsHere
			}
		case ruled:
		case account == primaryAccountBareId():
			if active {
				belongs[person] = auth.BelongsHere
			}
		case belongs[person] == auth.BelongsUnsaid:
			belongs[person] = auth.BelongsElsewhere
		}
	}
	return belongs
}

func newerRow(row, than memorynodes.MemoryNode) bool {
	return row.CreatedAt.After(than.CreatedAt) || row.CreatedAt.Equal(than.CreatedAt) && row.ID > than.ID
}

// HoldersOf is who has an app's permission, as a decision about each of them says: the bare
// ids, sorted, of the people who are active, the Owner and Managers included. All of them are
// read in one statement.
//
// It is for the server's own work. Whoever comes with a person on the context, also work in
// their name, or with a visitor or a connector is refused. So is a call where places do not
// decide, and one about a permission that no app declares. What could not be read is an
// error, and never a shorter list.
//
// Test: TestWhoHoldsAPermission.
func (e *MemQLEngine) HoldersOf(ctx context.Context, app, permission string) ([]string, error) {
	if ac, _ := auth.AccessFromContext(ctx); ac != nil && !ac.Synthetic || ac == nil && !auth.OriginFromContext(ctx).IsInternal() {
		return nil, errHoldersForTheServer
	}
	if !auth.PlacesDecide() {
		return nil, ErrNoPermissionsHere
	}
	if !slices.ContainsFunc(auth.Permissions(), func(declared auth.AppPermissions) bool {
		return declared.App == app && slices.ContainsFunc(declared.Permissions, func(p auth.Permission) bool { return p.ID == permission })
	}) {
		return nil, fmt.Errorf("the permission %q is not declared", app+"/"+permission)
	}
	team, err := e.readTeam(ctx)
	if err != nil {
		return nil, unreadRefusal(ctx, CodeAccessUnavailable, "who has this permission", err)
	}
	holders := []string{}
	for person, is := range team.people {
		if is.Standing.HoldsPermission(app, permission) {
			holders = append(holders, person)
		}
	}
	slices.Sort(holders)
	return holders, nil
}

var errHoldersForTheServer = errors.New("who has a permission is for the server's own work to ask")

// wholeTeam is everybody who is stored, by their bare id, and every role that there is.
type wholeTeam struct {
	roles  map[string]TeamRole
	people map[string]TickedPerson
	rows   map[string]personsRows
}

// readTeam is readPerson of everybody, in one statement.
func (e *MemQLEngine) readTeam(ctx context.Context) (*wholeTeam, error) {
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, errNoDatabaseForCatalog
	}
	theirs, rows, err := e.everybodysRows(ctx, db, conceptRbacTick, conceptPersonsRole, conceptTeamRole)
	if err != nil {
		return nil, fmt.Errorf("read the places, the ticks and the roles of everybody: %w", err)
	}
	roles, err := teamRolesIn(rows)
	if err != nil {
		return nil, err
	}
	all := &wholeTeam{roles: roles, people: make(map[string]TickedPerson, len(theirs)), rows: make(map[string]personsRows, len(theirs))}
	for person, rows := range theirs {
		if all.people[person], all.rows[person], err = personIn(person, rows, roles); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// everybodysRows is the row of everybody who is stored, by their bare id, with their
// memberships and their rows of these kinds, all read in one statement. rows is all that was
// read, also of a kind whose rows are nobody's.
func (e *MemQLEngine) everybodysRows(ctx context.Context, db bun.IDB, kinds ...string) (theirs map[string][]memorynodes.MemoryNode, rows []memorynodes.MemoryNode, err error) {
	newest := func(concept string) *bun.SelectQuery {
		return db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).DistinctOn("id").
			Where("concept = ?", concept).OrderExpr(`id ASC, "createdAt" DESC`)
	}
	text, reads := "(?)", []any{newest(conceptIdentityUser)}
	for _, kind := range append(kinds, conceptIdentityGroupMembership) {
		text, reads = text+" UNION ALL (?)", append(reads, newest(kind))
	}
	if err := db.NewRaw(text, reads...).Scan(ctx, &rows); err != nil {
		return nil, nil, err
	}
	theirs = map[string][]memorynodes.MemoryNode{}
	for person, row := range newestOfEach(rows) {
		theirs[person] = append(theirs[person], row)
	}
	for _, row := range rows {
		if row.Concept == conceptIdentityUser {
			continue
		}
		var of map[string]any
		if err := json.Unmarshal(row.Payload, &of); err != nil {
			return nil, nil, fmt.Errorf("read the row %s: %w", row.ID, err)
		}
		userID, _ := of["userId"].(string)
		if person := bareSpelling(userID); theirs[person] != nil {
			theirs[person] = append(theirs[person], row)
		}
	}
	return theirs, rows, nil
}

// bareSpelling is the bare id of a stored one. Nothing else of it is changed, as standingRows
// compares it.
func bareSpelling(id string) string { return strings.TrimPrefix(id, conceptIdentityUser+":") }

// newestOfEach is the row of each person among these, by their bare id. An id has two
// spellings, and the newest row of either is theirs.
func newestOfEach(rows []memorynodes.MemoryNode) map[string]memorynodes.MemoryNode {
	people := map[string]memorynodes.MemoryNode{}
	for _, row := range rows {
		person := bareSpelling(row.ID)
		if before, twice := people[person]; row.Concept == conceptIdentityUser && (!twice || row.CreatedAt.After(before.CreatedAt)) {
			people[person] = row
		}
	}
	return people
}

// standingFingerprint is what the key of a kept answer says of the caller's standing where
// a place decides about them, and "" elsewhere. Two callers share an answer only if they have
// the same place, the same ticks and both a badge or neither, and while the same apps by
// license are there. read is false where the
// standing could not be read, which whoever listens hears (auth.NoteReadFailure): there is no
// key then, and that request neither takes a kept answer nor leaves one.
func (e *MemQLEngine) standingFingerprint(ctx context.Context) (term string, read bool) {
	ac, ok := auth.AccessFromContext(ctx)
	if !ok || ac == nil || !(auth.Subject{Role: ac.Role, UserId: ac.UserId, Unranked: ac.Unranked}).GoesByPlace() {
		return "", true
	}
	standing, err := e.StandingOf(ctx, ac.UserId)
	if err != nil {
		auth.NoteReadFailure(ctx, err)
		return "", false
	}
	term = fmt.Sprintf("%s|%t|%q", standing.Place, standing.Badge, standing.Ticks)
	if apps := auth.LicensedAppsNow(); auth.LicensorNamed() {
		term += "|" + apps
	}
	return term, true
}
