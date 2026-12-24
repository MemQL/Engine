package memql

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

// WHO MADE A ROW THAT EVERYBODY READS is told to whoever may read people. What a
// client asks a running node is in app/record_makers_db_test.go. Here is what no
// kind of the engine's has: a relationship that follows the maker, and one that
// leads from another kind to such a row.

const makersKinds = `/// A notice for the whole house.
@rowAuthz(public, requiresIdentity, reason="It is no secret.")
@serverWritten
concept notice {
  title string

  @relationship(type="createdBy", field="createdBy", target=author, direction="outgoing")
}

/// Somebody who puts up notices.
@rowAuthz(public, requiresIdentity, reason="It is no secret.")
@serverWritten
concept author {
  name string

  @relationship(type="createdBy", field="createdBy", target=notice, direction="incoming")
}

/// A wall that a notice hangs on. It does not say who reads it.
concept wall {
  noticeId string

  @relationship(type="references", field="noticeId", target=notice, direction="outgoing")
}
`

const makersQueries = `use makers.concepts.{ notice, wall }

/// Every notice, as it is stored.
query notice notices {
  filter row => row.title == "Quiet hours"
}

/// Every wall, with what hangs on it.
query wall walls {
  filter row => row.noticeId.includes("quiet")
}
`

// mountMakers adds the kinds, and writes a notice by one author on one wall.
func mountMakers(t *testing.T) (e *MemQLEngine, told, notTold context.Context) {
	t.Helper()
	// The tree is loaded first, so that what is put back at the end holds it.
	_, err := LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	before := memorynodes.All()
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	mountBundle(t, "makers", map[string]string{"concepts.memql": makersKinds, "queries.memql": makersQueries})
	_, skips, err := LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)
	require.Empty(t, skips)

	e = boundaryCast(t)
	seedPrincipal(t, e, "wri", auth.RoleWriter)
	at := time.Now().UTC().Add(-time.Hour)
	const ann = "v1:makers:author:ann"
	seedRawRow(t, context.Background(), e.database(), "v1:makers:author", ann, at, "system:test", map[string]any{"name": "Ann"})
	seedRawRow(t, context.Background(), e.database(), "v1:makers:notice", "v1:makers:notice:quiet", at, ann, map[string]any{"title": "Quiet hours"})
	seedRawRow(t, context.Background(), e.database(), "v1:makers:wall", "v1:makers:wall:north", at, "system:test", map[string]any{"noticeId": "v1:makers:notice:quiet"})
	return e, ownSession(t, e, "adm", auth.RoleAdmin), ownSession(t, e, "wri", auth.RoleWriter)
}

func TestARelationshipToTheMakerLeadsWhoeverIsToldTheName(t *testing.T) {
	e, told, notTold := mountMakers(t)
	for _, tc := range []struct{ what, asks, leadsTo string }{
		{"from a row to its maker", `createdBy(concept==v1:makers:notice)`, "v1:makers:author:ann"},
		{"from a maker to their rows", `createdBy(concept==v1:makers:author)`, "v1:makers:notice:quiet"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			got, err := e.Execute(told, tc.asks)
			require.NoError(t, err)
			require.Equal(t, []string{tc.leadsTo}, got.Bundle.GetRootIds())
			got, err = e.Execute(notTold, tc.asks)
			require.NoError(t, err)
			require.Empty(t, got.Bundle.GetNodes())
			require.Empty(t, got.Bundle.GetEdges())
		})
	}
	// What hangs together with a row is sent with it.
	for _, asks := range []string{`concept==v1:makers:notice`, `concept==v1:makers:author`} {
		t.Run("with "+asks, func(t *testing.T) {
			got, err := e.Execute(told, asks)
			require.NoError(t, err)
			require.Len(t, got.Bundle.GetNodes(), 2)
			require.NotEmpty(t, got.Bundle.GetEdges())
			got, err = e.Execute(notTold, asks)
			require.NoError(t, err)
			require.Len(t, got.Bundle.GetNodes(), 1)
			require.Empty(t, got.Bundle.GetEdges())
		})
	}
}

// An answer is kept for whoever asks the same next. Somebody who is given the
// right to read people, or loses it, is told by it at once.
func TestAKeptAnswerNamesTheMakerToWhoeverIsTold(t *testing.T) {
	for _, asks := range []string{`query makers.notices()`, `query makers.walls()`, `concept==v1:makers:notice`, `concept==v1:makers:wall`} {
		t.Run(asks, func(t *testing.T) {
			e, _, _ := mountMakers(t)
			e.InstallGrantResolution()
			t.Cleanup(func() {
				auth.SetGrantSource(nil)
				auth.SetMembershipSource(nil)
			})
			named := func(user string, role auth.Role) string {
				got, err := e.Execute(ownSession(t, e, user, role), asks)
				require.NoError(t, err)
				return makerIn(t, got.Bundle, "v1:makers:notice:quiet")
			}
			const ann = "v1:makers:author:ann"
			require.Empty(t, named("wri", auth.RoleWriter))
			grant := writeGrant(t, e, "user", "wri", auth.VerbRead, auth.ResourcePrincipal, "allow")
			require.Equal(t, ann, named("wri", auth.RoleWriter), "with the right to read people")
			deactivateGrant(t, e, grant)
			require.Empty(t, named("wri", auth.RoleWriter), "without it again")
			require.Equal(t, ann, named("adm", auth.RoleAdmin))
			require.Empty(t, named("wri", auth.RoleWriter), "after somebody who is told")
		})
	}
}

// makerIn is the maker that an answer names for a row.
func makerIn(t *testing.T, bundle *memqlv1.GraphBundle, id string) string {
	t.Helper()
	for _, node := range bundle.GetNodes() {
		if node.GetId() == id {
			return node.GetCreatedBy()
		}
	}
	require.Fail(t, "the row is not in the answer", "%s: %v", id, bundle.GetNodes())
	return ""
}
