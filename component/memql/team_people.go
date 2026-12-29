package memql

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// team_people.go -- who is on the team, for everybody on it.
//
// It stands beside accountAccess, which is for whoever manages an account: that one reads
// the account's groups, grants and invitations and answers with addresses. This one reads the
// people's rows and whether they are in the organization, and no more, so that what it does
// not tell is never at hand.

// teammate is what everybody on the team is told of somebody on it.
type teammate struct {
	ID    string     `json:"id,omitempty"`
	Name  string     `json:"name"`
	Place auth.Place `json:"place,omitempty"`
}

// teamPeopleBuiltin answers whoever has a place with the people who have one, by name. With a
// badge it is their names alone. Whoever has no place is refused.
//
// Test: TestEverybodySeesWhoIsOnTheTeam.
func (e *MemQLEngine) teamPeopleBuiltin(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	standing, err := e.standingOnCall(ctx)
	if err != nil {
		return nil, err
	}
	unread := func(err error) error {
		auth.NoteReadFailure(ctx, err)
		return unreadRefusal(ctx, CodeAccessUnavailable, "who is on the team", err)
	}
	db := e.authorityReader(ctx)
	if db == nil {
		return nil, unread(errNoDatabaseForCatalog)
	}
	everybody, _, err := e.everybodysRows(ctx, db)
	if err != nil {
		return nil, unread(err)
	}
	team, err := teamOf(everybody)
	if err != nil {
		return nil, unread(err)
	}
	if standing.Badge {
		for i := range team {
			team[i] = teammate{Name: team[i].Name}
		}
	}
	payload, err := json.Marshal(map[string]any{"people": team})
	if err != nil {
		return nil, fmt.Errorf("teamPeople: %w", err)
	}
	return []memorynodes.MemoryNode{{ID: "team-people", Concept: "account:teamPeople", Type: memorynodes.NodeTypeObject, CreatedAt: time.Now().UTC(), Payload: payload}}, nil
}

// teamOf is the people among everybody (everybodysRows) who have a place, by name.
func teamOf(everybody map[string][]memorynodes.MemoryNode) ([]teammate, error) {
	team := []teammate{}
	for person, rows := range everybody {
		is, _, err := personIn(person, rows, nil)
		if err != nil {
			return nil, err
		}
		if is.Standing.Place != auth.PlaceNone {
			team = append(team, teammate{ID: person, Name: nameWithoutAddress(accountRowPayload(rows[0])), Place: is.Standing.Place})
		}
	}
	slices.SortFunc(team, func(a, b teammate) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.ID, b.ID))
	})
	return team, nil
}

var anAddress = regexp.MustCompile(`\S\s*@\s*\S`)

// nameWithoutAddress is the name that a person has given, and "" where there is none or it has
// an address in it. Whoever signs in for the first time without a name is stored under the part
// of their address before the @ (defaultDisplayName, component/identity/magiclink), and that is
// no name that they gave.
func nameWithoutAddress(user map[string]any) string {
	field := func(name string) string { return strings.TrimSpace(stringFromAny(user[name])) }
	display, address := field("displayName"), field("primaryEmail")
	if at := strings.LastIndex(address, "@"); at > 0 && strings.EqualFold(display, address[:at]) {
		display = ""
	}
	for _, name := range []string{display, strings.TrimSpace(field("firstName") + " " + field("lastName"))} {
		if name != "" && !anAddress.MatchString(name) {
			return name
		}
	}
	return ""
}
