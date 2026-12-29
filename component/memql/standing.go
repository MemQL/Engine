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

// standing.go -- a person's place and what is ticked for them, as they are stored
// (component/auth, places.go, says what they give).

// conceptRbacTick is the kind whose rows tick a permission for a person.
const conceptRbacTick = "v1:rbac:tick"

var _ auth.StandingSource = (*MemQLEngine)(nil)

// StandingOf implements auth.StandingSource: the person's place and active ticks, by
// either spelling of their id. It is read once in a request (auth.KeepStanding) and never
// kept beyond it, so a change counts from the next request on, on every node.
//
// Test: TestATickIsReadAtTheNextRequest.
func (e *MemQLEngine) StandingOf(ctx context.Context, userID string) (auth.Standing, error) {
	return auth.KeepStanding(ctx, userID, func(person string) (auth.Standing, error) { return e.readStanding(ctx, person) })
}

// readStanding reads the row, the ticks and the memberships of a person, by their bare id, in
// one statement, the newest version of each. A tick counts when that version says that it is active, and no
// other does.
func (e *MemQLEngine) readStanding(ctx context.Context, person string) (auth.Standing, error) {
	rows, err := e.standingRows(ctx, person)
	if err != nil {
		return auth.Standing{}, err
	}
	return standingOf(rows)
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
	var rows []memorynodes.MemoryNode
	if err := db.NewRaw("(?) UNION ALL (?) UNION ALL (?)", row, theirs(conceptRbacTick), theirs(conceptIdentityGroupMembership)).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("read the place and the ticks of a person: %w", err)
	}
	return rows, nil
}

// standingOf is what the rows of a person say (standingRows).
func standingOf(rows []memorynodes.MemoryNode) (auth.Standing, error) {
	var standing auth.Standing
	belongs := belongings(rows)
	for _, row := range rows {
		var payload map[string]any
		if err := json.Unmarshal(row.Payload, &payload); err != nil {
			return auth.Standing{}, fmt.Errorf("read the row %s: %w", row.ID, err)
		}
		if row.Concept == conceptIdentityUser {
			standing.Place = auth.PlaceIn(payload, belongs[bareSpelling(row.ID)])
		} else if row.Concept != conceptRbacTick {
			continue
		} else if permission, _ := payload["permission"].(string); payload["active"] == true && permission != "" {
			standing.Ticks = append(standing.Ticks, permission)
		}
	}
	slices.Sort(standing.Ticks)
	standing.Ticks = slices.Compact(standing.Ticks)
	return standing, nil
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
	standings, err := e.everybodysStanding(ctx)
	if err != nil {
		return nil, unreadRefusal(ctx, CodeAccessUnavailable, "who has this permission", err)
	}
	holders := []string{}
	for person, standing := range standings {
		if standing.HoldsPermission(app, permission) {
			holders = append(holders, person)
		}
	}
	slices.Sort(holders)
	return holders, nil
}

var errHoldersForTheServer = errors.New("who has a permission is for the server's own work to ask")

// everybodysStanding is readStanding of everybody who is stored, by their bare id.
func (e *MemQLEngine) everybodysStanding(ctx context.Context) (map[string]auth.Standing, error) {
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, errNoDatabaseForCatalog
	}
	theirs, err := e.everybodysRows(ctx, db, conceptRbacTick)
	if err != nil {
		return nil, fmt.Errorf("read the places and the ticks of everybody: %w", err)
	}
	standings := make(map[string]auth.Standing, len(theirs))
	for person, rows := range theirs {
		standing, err := standingOf(rows)
		if err != nil {
			return nil, err
		}
		standings[person] = standing
	}
	return standings, nil
}

// everybodysRows is the row of everybody who is stored, by their bare id, with their
// memberships and their rows of these kinds, all read in one statement.
func (e *MemQLEngine) everybodysRows(ctx context.Context, db bun.IDB, kinds ...string) (map[string][]memorynodes.MemoryNode, error) {
	newest := func(concept string) *bun.SelectQuery {
		return db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).DistinctOn("id").
			Where("concept = ?", concept).OrderExpr(`id ASC, "createdAt" DESC`)
	}
	text, reads := "(?)", []any{newest(conceptIdentityUser)}
	for _, kind := range append(kinds, conceptIdentityGroupMembership) {
		text, reads = text+" UNION ALL (?)", append(reads, newest(kind))
	}
	var rows []memorynodes.MemoryNode
	if err := db.NewRaw(text, reads...).Scan(ctx, &rows); err != nil {
		return nil, err
	}
	theirs := map[string][]memorynodes.MemoryNode{}
	for person, row := range newestOfEach(rows) {
		theirs[person] = append(theirs[person], row)
	}
	for _, row := range rows {
		if row.Concept == conceptIdentityUser {
			continue
		}
		var of map[string]any
		if err := json.Unmarshal(row.Payload, &of); err != nil {
			return nil, fmt.Errorf("read the row %s: %w", row.ID, err)
		}
		userID, _ := of["userId"].(string)
		if person := bareSpelling(userID); theirs[person] != nil {
			theirs[person] = append(theirs[person], row)
		}
	}
	return theirs, nil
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
	if apps := auth.LicensedAppsAt(time.Now()); auth.LicensorNamed() {
		term += "|" + apps
	}
	return term, true
}
