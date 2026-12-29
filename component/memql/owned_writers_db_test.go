package memql

// owned_writers_db_test.go -- what the mutations over an owned concept store on a
// started node, for a person who may write data and names somebody else wherever a
// mutation takes a name (owned_writers.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

// The node says which mutations of a mounted folder let their caller name the owner.
// Those are the ones that do, and with every other one a row a person stores or
// changes stays theirs. Nobody changes another person's row with any of them.
func TestARowIsItsWritersUnlessTheLoadNamesTheMutation(t *testing.T) {
	authtest.RolesDecide(t)
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	var all []string
	for _, tc := range ownerCases {
		all = append(all, tc.mutation)
	}
	mountBundle(t, serverWrittenDomain, ownerBundle(ownedMemo, all...))
	eng, db, _ := readMergeTestEngine(t)
	const memo = "v1:fixture:memo"
	remove := func() {
		_, err := db.NewDelete().Model((*concept.MemoryNode)(nil)).Where("concept = ?", memo).Exec(context.Background())
		require.NoError(t, err)
		eng.InvalidateCacheForConcept(memo)
	}
	t.Cleanup(remove)
	ana := personCtx("ana", "writer")

	named := map[string]bool{}
	for _, problem := range unstatedOwnerProblems(concept.List(), eng.functions) {
		named[problem.construct] = true
	}
	for _, mutation := range all {
		t.Run(mutation, func(t *testing.T) {
			defer remove()
			for id, owner := range map[string]string{"mine": "ana", "ana": "ana", "theirs": "wes"} {
				_, err := eng.Execute(auth.ContextWithInternalOrigin(ana), fmt.Sprintf(`insert("%s", id=%q, payload={"text": "first", "ownerUserId": %q})`, memo, id, owner))
				require.NoError(t, err)
			}
			fn, err := eng.functions.Get("fixture." + mutation)
			require.NoError(t, err)
			written := false
			for _, id := range []string{"new", "mine", "theirs"} {
				values := map[string]string{
					"memoId": fmt.Sprintf("%q", id), "text": `"second"`, "ownerUserId": `"wes"`, "payload": `{"text": "second", "ownerUserId": "wes"}`,
				}
				var given []string
				for _, arg := range fn.ArgsSchema.Fields {
					given = append(given, arg.Name+": "+values[arg.Name])
				}
				_, err := eng.Execute(ana, fmt.Sprintf("mutation fixture.%s(%s)", mutation, strings.Join(given, ", ")))
				written = written || err == nil
			}
			require.Equal(t, !statesWhoMayCall(fn), written, "whoever may write data writes with it")

			var rows []concept.MemoryNode
			require.NoError(t, db.NewSelect().Model(&rows).DistinctOn("id").Where("concept = ?", memo).OrderExpr(`id, "createdAt" DESC`).Scan(context.Background()))
			require.GreaterOrEqual(t, len(rows), 3)
			another := false
			for _, row := range rows {
				var stored map[string]any
				require.NoError(t, json.Unmarshal(row.Payload, &stored))
				if BareShortId(row.ID) == "theirs" {
					require.Equal(t, map[string]any{"text": "first", "ownerUserId": "wes"}, stored)
					continue
				}
				another = another || stored["ownerUserId"] != "ana"
			}
			require.Equal(t, named["fixture."+mutation], another, "stores a row that is not its caller's, and the node says so")
		})
	}
}
