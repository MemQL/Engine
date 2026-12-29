package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// WHAT IS SAID TO BE THE CALL DOES WHAT THE CALL DOES, and nothing besides. Whoever only reads
// has a text let through because it writes nothing, or because it is one of the two calls, and
// the engine then reads the text again to run it. So every text of lone_mutation_test.go is
// judged and run here, by somebody who only reads. One that is the call changes their own
// request and nobody else's, and one that is said to write nothing writes nothing.
func TestALoneMutationDoesThatAndNothingElse(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	e, db, _ := readMergeTestEngine(t)
	const person, other = "only-reads", "somebody-else"
	seedPrincipal(t, e, person, auth.RoleReader)
	seedPrincipal(t, e, other, auth.RoleReader)
	const writtenByThem = `"createdBy" = '` + conceptIdentityUser + ":" + person + `'`
	t.Cleanup(func() {
		_, _ = db.NewDelete().Model((*memorynodes.MemoryNode)(nil)).Where(writtenByThem).Exec(context.Background())
		e.InvalidateCacheForConcept(conceptIdentityUser)
	})
	ctx := ownSessionContext(t, context.Background(), person, auth.RoleReader)

	// versions is how many versions of rows the person has stored, and row the newest one of
	// somebody's row.
	versions := func() int64 {
		t.Helper()
		n, err := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).Where(writtenByThem).Count(context.Background())
		require.NoError(t, err)
		return n
	}
	row := func(who string) map[string]any {
		t.Helper()
		var node memorynodes.MemoryNode
		require.NoError(t, db.NewSelect().Model(&node).Where("concept = ? AND id = ?", conceptIdentityUser, conceptIdentityUser+":"+who).
			OrderExpr(`"createdAt" DESC`).Limit(1).Scan(context.Background()))
		var fields map[string]any
		require.NoError(t, json.Unmarshal(node.Payload, &fields))
		return fields
	}
	before := versions()
	_, err := e.Execute(ctx, anotherWrite)
	require.NoError(t, err)
	require.Greater(t, versions(), before, "the other write of these texts is stored where it is run")

	texts := append([]string{}, loneCallSpellings...)
	for _, lookalikes := range loneCallLookalikes {
		texts = append(texts, lookalikes...)
	}
	said := map[string]int{}
	for _, name := range ownDeletionCalls {
		for _, text := range texts {
			text = loneCallText(text, name)
			lone, verb := e.LoneMutation(ctx, text), e.DataVerbFor(ctx, text)
			before, was, others := versions(), row(person), row(other)
			_, err := e.Execute(ctx, text)
			is := row(person)
			switch {
			case lone != "":
				said["the call"]++
				require.Equal(t, "identity."+name, lone, "%q", text)
				require.NoError(t, err, "%q", text)
				assert.Equal(t, before+1, versions(), "%q: the versions stored", text)
				asked := fmt.Sprint(is["deletionScheduledAt"])
				assert.Equal(t, name == "scheduleMyAccountDeletion", asked != "", "%q: asked for the deletion at %q", text, asked)
				delete(was, "deletionScheduledAt")
				delete(is, "deletionScheduledAt")
				assert.Equal(t, was, is, "%q: the rest of their row", text)
			case verb == auth.VerbRead:
				said["no write"]++
				assert.Equal(t, before, versions(), "%q: the versions stored", text)
			default:
				said["another write"]++
				continue
			}
			assert.Equal(t, others, row(other), "%q: somebody else's row", text)
		}
	}
	require.Equal(t, len(ownDeletionCalls)*len(loneCallSpellings), said["the call"], "the texts that are the call, of all: %v", said)
	require.NotZero(t, said["no write"], "%v", said)
	require.NotZero(t, said["another write"], "%v", said)
}
