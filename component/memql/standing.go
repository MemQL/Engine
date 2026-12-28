package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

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

// readStanding reads the row and the ticks of a person, by their bare id, in one statement,
// the newest version of each. A tick counts when that version says that it is active, and no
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
	ticks := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).
		DistinctOn("id").
		Where("concept = ?", conceptRbacTick).
		Where("payload->>'userId' IN (?)", spellings).
		OrderExpr(`id ASC, "createdAt" DESC`)
	var rows []memorynodes.MemoryNode
	if err := db.NewRaw("(?) UNION ALL (?)", row, ticks).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("read the place and the ticks of a person: %w", err)
	}
	return rows, nil
}

// standingOf is what the rows of a person say (standingRows).
func standingOf(rows []memorynodes.MemoryNode) (auth.Standing, error) {
	var standing auth.Standing
	for _, row := range rows {
		var payload map[string]any
		if err := json.Unmarshal(row.Payload, &payload); err != nil {
			return auth.Standing{}, fmt.Errorf("read the row %s: %w", row.ID, err)
		}
		if row.Concept == conceptIdentityUser {
			standing.Place = auth.PlaceOf(payload)
		} else if permission, _ := payload["permission"].(string); payload["active"] == true && permission != "" {
			standing.Ticks = append(standing.Ticks, permission)
		}
	}
	slices.Sort(standing.Ticks)
	standing.Ticks = slices.Compact(standing.Ticks)
	return standing, nil
}

// standingFingerprint is what the key of a kept answer says of the caller's standing where
// a place decides about them, and "" elsewhere. Two callers share an answer only if they have
// the same place, the same ticks and both a badge or neither. read is false where the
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
	return fmt.Sprintf("%s|%t|%q", standing.Place, standing.Badge, standing.Ticks), true
}
