package memql

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/MemQL/Engine/component/auth"
)

// Whoever puts something into a role, or gives one, has it themselves. A Manager has all that
// a role can give, so it is asked here of somebody who has less.
func TestNobodyGivesWithARoleWhatTheyDoNotHave(t *testing.T) {
	firstApp(t)
	const see, publish = "first/see", "first/publish"
	team := &wholeTeam{roles: map[string]TeamRole{"r": {TeamRole: auth.TeamRole{ID: "r", Name: "R", Permissions: []string{publish, see}}}}}
	less := TickedPerson{ID: "less", Standing: auth.Standing{Place: auth.PlaceMember, Ticks: []string{see}}}
	manager := TickedPerson{ID: "manager", Standing: auth.Standing{Place: auth.PlaceManager}}
	declared := declaredPermissions()
	saves := func(by TickedPerson, before TeamRole, permissions ...string) string {
		_, no := team.judgeSaved(by, before, RoleChange{Name: "New", Permissions: permissions}, declared)
		if no == nil {
			return ""
		}
		return no.Code
	}
	const refused = "role_not_yours_to_give"
	assert.Empty(t, saves(less, TeamRole{}, see))
	assert.Equal(t, refused, saves(less, TeamRole{}, publish))
	assert.Empty(t, saves(less, team.roles["r"], publish, see), "what is in the role already stays")
	assert.Empty(t, saves(manager, TeamRole{}, publish))
	assert.Nil(t, refusedAsNotHad(manager, []string{publish, "gone/pack"}, declared))
	no := refusedAsNotHad(less, []string{see, publish}, declared)
	if assert.NotNil(t, no) {
		assert.Equal(t, refused, no.Code)
		assert.Equal(t, []string{publish}, no.About)
	}
	manager.Place = auth.PlaceManager
	_, no = team.judgeInvited(manager, []string{"r"})
	assert.Nil(t, no)
	_, no = team.judgeInvited(TickedPerson{ID: "member", Place: auth.PlaceMember, Standing: auth.Standing{Place: auth.PlaceMember}}, []string{"r"})
	assert.NotNil(t, no, "a member invites nobody")
}
