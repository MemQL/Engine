package memql

import (
	"context"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// access_revision_db_test.go -- the revision of a named person's access, as
// the engine resolves it for them (AccessRevision).

// listedCatalog is the test catalog with its roles listed, as the instance's
// own catalog lists them, so that a person's answer covers every pair any role
// holds, as it does on a node.
type listedCatalog struct{ *capabilityFake }

func (c listedCatalog) Slugs() []string {
	out := make([]string, 0, len(c.ranks))
	for slug := range c.ranks {
		out = append(out, slug)
	}
	sort.Strings(out)
	return out
}

// restoreGrantResolution puts back whatever grant and membership sources were
// in place before the test put its own there.
func restoreGrantResolution(t *testing.T) {
	t.Helper()
	grants, members := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	t.Cleanup(func() {
		auth.SetGrantSource(grants)
		auth.SetMembershipSource(members)
	})
}

// A GRANT THAT HOLDS ONLY INSIDE AN ORGANIZATION MOVES ITS PERSON'S REVISION.
// A client account's group allows a part of an app the person's role lacks.
// Across the instance that gives them nothing; inside the organization it
// does, so what they may do has changed and the revision moves. Written on one
// replica, read on the other. An unchanged person reads the same revision
// twice.
func TestAGrantThatHoldsOnlyInsideAnOrganizationMovesTheRevision(t *testing.T) {
	a, b := clientGroupWorld(t)
	catalog, ok := auth.InstalledCapabilityCatalog().(*capabilityFake)
	require.True(t, ok, "the client group world puts the test catalog in place")
	auth.SetCapabilityCatalog(listedCatalog{catalog})
	admit(t, a, "adm")
	requireInGroup(t, b, "adm", "acct-client")

	ctx := context.Background()
	before, err := b.AccessRevision(ctx, "adm", auth.RoleAdmin, 0)
	require.NoError(t, err)
	again, err := b.AccessRevision(ctx, "adm", auth.RoleAdmin, 0)
	require.NoError(t, err)
	require.Equal(t, before, again, "an unchanged person read two revisions")

	require.False(t, decideAbout(t, b, "adm", auth.RoleAdmin, "client", auth.VerbExecute, clientGroupPart).Held,
		"precondition: the person does not hold the part inside the organization yet")
	writeGrant(t, a, auth.SubjectKindGroup, "acct-client", auth.VerbExecute, clientGroupPart, auth.GrantAllow)
	require.False(t, decideOn(t, b, "adm", auth.RoleAdmin, auth.VerbExecute, clientGroupPart).Held,
		"precondition: the allow gives the person nothing across the instance")
	require.True(t, decideAbout(t, b, "adm", auth.RoleAdmin, "client", auth.VerbExecute, clientGroupPart).Held,
		"precondition: the allow holds for the person inside the organization")

	after, err := b.AccessRevision(ctx, "adm", auth.RoleAdmin, 0)
	require.NoError(t, err)
	require.NotEqual(t, before, after, "a grant that holds only inside the organization left the person's revision where it was")

	counted, err := b.AccessRevision(ctx, "adm", auth.RoleAdmin, 1)
	require.NoError(t, err)
	require.NotEqual(t, after, counted, "a raised revocation counter left the revision where it was")
}

// A REVISION IS NEVER ANSWERED OVER A READ THAT FAILED. The resolver answers a
// gate from what it could read, on purpose; a revision computed that way would
// be wrong, and the next good read would move it back. So a failed read is the
// answer: an error.
func TestARevisionIsNotAnsweredOverAFailedRead(t *testing.T) {
	restoreGrantResolution(t)
	e := &MemQLEngine{db: closedDatabase(t)}
	e.InstallGrantResolution()

	revision, err := e.AccessRevision(context.Background(), "person", auth.RoleWriter, 0)
	require.Error(t, err)
	require.Empty(t, revision)
}

// WITHOUT GRANT RESOLUTION THERE IS NO REVISION. The resolver would answer
// from roles alone, and a revision blind to grants would not move when one
// changes.
func TestThereIsNoRevisionWithoutGrantResolution(t *testing.T) {
	restoreGrantResolution(t)
	auth.SetGrantSource(nil)
	auth.SetMembershipSource(nil)
	e := &MemQLEngine{db: closedDatabase(t)}

	revision, err := e.AccessRevision(context.Background(), "person", auth.RoleWriter, 0)
	require.ErrorContains(t, err, "grant resolution")
	require.Empty(t, revision)
}
