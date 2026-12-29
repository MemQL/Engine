package memql

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// team_roles.go -- the roles of the team, as they are stored and as they count
// (component/auth, team_roles.go, says what they are). What a member's roles give is read
// with their ticks, in the same statement, and is from there on one list with them
// (standing.go), so every decision goes by a role without knowing of it.

// TeamRole is a role as it counts now.
type TeamRole struct {
	auth.TeamRole
	Shipped bool // it comes with the program, this version of it or another
	Edited  bool // and what is stored counts in place of what comes with the program
}

// teamRolesIn is every role that there is, by its bare id: what comes with the program, and
// what these rows say, the newest version of each. A role that is deleted is not among them.
func teamRolesIn(rows []memorynodes.MemoryNode) (map[string]TeamRole, error) {
	roles := map[string]TeamRole{}
	for id, role := range auth.ShippedTeamRoles() {
		roles[id] = TeamRole{TeamRole: role, Shipped: true}
	}
	for _, row := range rows {
		if row.Concept != conceptTeamRole {
			continue
		}
		var stored struct {
			Name        string
			Permissions []string
			Active      any
		}
		if err := json.Unmarshal(row.Payload, &stored); err != nil {
			return nil, fmt.Errorf("read the row %s: %w", row.ID, err)
		}
		if stored.Active != true {
			continue
		}
		id := bareIdOf(conceptTeamRole, row.ID)
		shipped := auth.ShippedRole(id)
		roles[id] = TeamRole{
			TeamRole: auth.TeamRole{ID: id, Name: stored.Name, Permissions: auth.SortedPermissions(stored.Permissions)},
			Shipped:  shipped, Edited: shipped,
		}
	}
	return roles, nil
}

// inOrder is these roles as people are shown them, by name.
func inOrder(roles map[string]TeamRole) []TeamRole {
	return slices.SortedFunc(maps.Values(roles), func(a, b TeamRole) int {
		if byName := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); byName != 0 {
			return byName
		}
		return strings.Compare(a.ID, b.ID)
	})
}

// standingWith is how a member stands with these roles and these ticks of their own, and how
// anybody else stands, whom no role gives anything.
func standingWith(place auth.Place, ticks []string, roles []TeamRole) auth.Standing {
	standing := auth.Standing{Place: place, Ticks: slices.Clone(ticks)}
	for _, role := range roles {
		standing.Roles = append(standing.Roles, role.Name)
		for _, permission := range role.Permissions {
			if auth.GivenByARole(permission) {
				standing.Ticks = append(standing.Ticks, permission)
			}
		}
	}
	standing.Ticks = auth.SortedPermissions(standing.Ticks)
	return standing
}

// GivenByRoles is every permission that their roles give somebody, sorted.
func (p TickedPerson) GivenByRoles() []string { return standingWith(p.Place, nil, p.Roles).Ticks }
