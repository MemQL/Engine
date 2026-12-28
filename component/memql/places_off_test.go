package memql

import (
	"context"
	"errors"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// askedForGroups is a membership source that counts who asks, and cannot answer.
type askedForGroups struct{ times int }

func (a *askedForGroups) ActiveGroupIdsForUser(ctx context.Context, _ string) []string {
	a.times++
	auth.NoteReadFailure(ctx, errors.New("the memberships cannot be read"))
	return nil
}

// Where places do not decide, whether they would is no question that a read answers. A context
// without a memo asks each of these anew.
func TestWithoutPlacesNobodysMembershipsAreAskedForThem(t *testing.T) {
	t.Cleanup(auth.SetPlacesDecide(false))
	grants, members, standings := auth.InstalledGrantSource(), auth.InstalledMembershipSource(), auth.InstalledStandingSource()
	t.Cleanup(func() {
		auth.SetGrantSource(grants)
		auth.SetMembershipSource(members)
		auth.SetStandingSource(standings)
	})
	e := &MemQLEngine{}
	e.InstallGrantResolution()
	asked := &askedForGroups{}
	auth.SetMembershipSource(asked)

	ctx, failures := auth.ContextHearingReadFailures(auth.ContextWithAccess(context.Background(),
		&auth.AccessContext{UserId: "v1:identity:user:owner", Role: auth.RoleOwner}))
	for name, answers := range map[string]func() bool{
		"the account of a call":              func() bool { return e.CallAccount(ctx) == primaryAccountBareId() },
		"an operator of the organization":    func() bool { return organizationOperator(ctx) },
		"staff over the accounts":            func() bool { return accountsStaff(ctx) },
		"goes by a place":                    func() bool { return !goesByPlace(ctx) },
		"writes in an app":                   func() bool { return writesInApp(ctx, "app:letters") },
		"nobody writes in an app":            func() bool { return !writesInApp(context.Background(), "app:letters") },
		"changes the row of somebody else":   func() bool { return changesOthersRows(ctx) },
		"nobody changes a row by that alone": func() bool { return changesOthersRows(context.Background()) },
		"has a place":                        func() bool { return !e.worksHere(ctx) },
		"is the Owner":                       func() bool { return !isTheOwner(ctx) },
		"reads what is shared":               func() bool { return sharedWithTheReader(ctx, "v1:letters:letter") },
		"works for another account":          func() bool { return !writesIn(ctx, "client") },
		"writes a group":                     func() bool { return refuseSecondOrganization(ctx, conceptIdentityGroup, true) == nil },
		"owner or administrator":             func() bool { return rowAuthzIsOwnerOrAdmin(ctx) },
		"key of a kept answer": func() bool {
			term, read := e.standingFingerprint(ctx)
			return term == "" && read
		},
	} {
		asked.times = 0
		if !answers() {
			t.Errorf("%s: another answer than without the setting", name)
		}
		if asked.times != 0 {
			t.Errorf("%s: asked %d times for the memberships", name, asked.times)
		}
	}
	if err := failures.Err(); err != nil {
		t.Errorf("a failed read was noted: %v", err)
	}
}
