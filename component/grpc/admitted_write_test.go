package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/MemQL/Engine/component/auth"
)

// oneStanding is what decides about everybody here.
type oneStanding struct {
	standing auth.Standing
	err      error
}

func (o *oneStanding) StandingOf(context.Context, string) (auth.Standing, error) {
	return o.standing, o.err
}

// placesAre lets places decide, with one standing for everybody.
func placesAre(t *testing.T) *oneStanding {
	t.Helper()
	o := &oneStanding{}
	before := auth.InstalledStandingSource()
	auth.SetStandingSource(o)
	undo := auth.SetPlacesDecide(true)
	t.Cleanup(func() { undo(); auth.SetStandingSource(before) })
	return o
}

const (
	ownName     = `mutation updateMyName(firstName: "A", displayName: "A")`
	writtenHere = `insert("v1:identity:user", id="gate-member", payload={"displayName":"A"})`
)

func TestTheDoorSaysTryAgain(t *testing.T) {
	eng := gateTestEngine(t)
	person := placesAre(t)
	for _, call := range []string{ownName, writtenHere, "query " + gateReadQuery} {
		person.standing, person.err = auth.Standing{Place: auth.PlaceMember}, nil
		s, cs, log := gateSignedIn(t, eng, map[string]any{"sub": "v1:identity:user:gate-member", "sid": "a-session", "role": "member"})
		said := gateSays(t, s, cs, log, call)
		assert.Equal(t, call == writtenHere, strings.Contains(said, `role "member" holds no create capability`), "%s: %s", call, said)

		person.err = notRead
		driveGateQuery(t, s, "unread", call)
		toldToTryAgain(t, cs, log, "unread", `role \"member\" holds no read capability`)
	}
}

// What a text writes is let in for the Owner, and otherwise where it asks its own question.
func TestTheDoorLetsInWhatAsksItsOwnQuestion(t *testing.T) {
	eng := gateTestEngine(t)
	person := placesAre(t)
	for place, role := range map[auth.Place]string{auth.PlaceOwner: "owner", auth.PlaceManager: "manager", auth.PlaceMember: "member"} {
		person.standing = auth.Standing{Place: place}
		s, cs, log := gateSignedIn(t, eng, map[string]any{"sub": "v1:identity:user:gate-" + role, "sid": "a-session", "role": role})
		says := func(call string) string { return gateSays(t, s, cs, log, call) }
		assert.Empty(t, says(ownName), role)
		assert.Empty(t, says(`mutation archiveClientAccount(accountId: "a")`), "%s: the engine asks for the rank", role)
		if role != "owner" {
			assert.Contains(t, says(writtenHere), "holds no create capability", role)
		}
	}
}

func TestWhoRunsTheClusterIsTheOwnerOrAManager(t *testing.T) {
	placesAre(t)
	for role, runs := range map[auth.Role]bool{auth.RoleOwner: true, auth.RoleManager: true, auth.RoleMember: false, auth.RoleWriter: false, "": false} {
		assert.Equal(t, runs, isOwnerOrAdmin(&auth.AccessContext{UserId: "u", Role: role}), "%q", role)
	}
	assert.False(t, isOwnerOrAdmin(nil))
	defer auth.SetPlacesDecide(false)()
	for role, runs := range map[auth.Role]bool{auth.RoleOwner: true, auth.RoleAdmin: true, auth.RoleDeveloper: false, auth.RoleManager: false} {
		assert.Equal(t, runs, isOwnerOrAdmin(&auth.AccessContext{UserId: "u", Role: role}), "%q without places", role)
	}
}
