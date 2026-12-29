package memql

import (
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

// A subscription tells what a statement tells. Of a kind the node does not know
// that is nothing, however the row is asked for and whoever asks: here one that was
// stored while the kind was known. A statement that names the kind is refused.
func TestAKindTheNodeDoesNotKnowIsNeitherReadNorTold(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceMember)
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	const kind = "v1:library:leaflet"
	registerPack(t, "library", map[string]string{"concepts.memql": "/// A leaflet.\n@serverWritten\n" +
		"@rowAuthz(public, reason=\"Leaflets lie about.\")\n@belongsTo(cluster)\nconcept leaflet {\n  text string!\n}\n"})
	eng, db, ctx := readMergeTestEngine(t)
	id := kind + ":" + uniqueSuffix("leaflet")
	_, err := eng.Execute(auth.ContextWithInternalOrigin(ctx), `insert("`+kind+`", id="`+id+`", payload={"text": "about it"})`)
	require.NoError(t, err)
	row := subPayload(t, latestPayload(t, ctx, db, kind, id))

	asks := func(known bool) {
		for _, role := range []string{"owner", "developer", "admin", "writer", "reader"} {
			ana := personCtx("ana", role)
			access, _ := auth.AccessFromContext(ana)
			told := AdmitSubscriptionRow(eng.SubscriptionRankContext(ctx), access, kind, id, row)
			for _, statement := range []string{rawRead(kind), `id=="` + id + `"`, rawRead(kind) + ` && id=="` + id + `"`} {
				read, err := gatedRoots(eng, ana, statement)
				if known {
					require.NoError(t, err, "%s asks %s", role, statement)
					require.Equal(t, []string{BareShortId(id)}, read, "%s asks %s", role, statement)
					continue
				}
				require.Empty(t, read, "%s asks %s", role, statement)
				if strings.Contains(statement, kind+`"`) {
					require.ErrorContains(t, err, kind, "%s asks %s", role, statement)
				}
			}
			require.Equal(t, known, told != SubscriptionDeny, "the %s was told otherwise than a statement answers", role)
		}
	}
	known := concept.All()
	now := maps.Clone(known)
	delete(now, kind)
	concept.ReplaceAll(now)
	asks(false)
	concept.ReplaceAll(known)
	asks(true)
}
