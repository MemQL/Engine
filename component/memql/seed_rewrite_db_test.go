package memql

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// A second boot sweep over an unchanged seed appends NO version. A sweep that
// appended one per seed row on every boot would grow every seeded id by a
// version per boot, and each version raises the catalog-reload event on every
// node for a change that has not happened.
func TestASecondSeedSweepAppendsNoVersionToAnUnchangedRow(t *testing.T) {
	eng, db, ctx := readMergeTestEngine(t)
	if eng.seedMaterializer == nil {
		t.Fatalf("Init did not wire the seed materializer")
	}
	const rowId = "v1:rbac:capability:cap-owner-read-principal"
	versions := func() int {
		var n int
		if err := db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE id = ?`, rowId).Scan(ctx, &n); err != nil {
			t.Fatalf("count versions: %v", err)
		}
		return n
	}

	sweep := func(label string) {
		if err := eng.seedMaterializer.Start(context.Background()); err != nil {
			t.Fatalf("%s sweep: %v", label, err)
		}
		_ = eng.seedMaterializer.Stop(context.Background())
	}

	sweep("first")
	first := versions()
	if first == 0 {
		t.Fatalf("the first sweep did not materialize %s", rowId)
	}
	sweep("second")
	if second := versions(); second != first {
		t.Fatalf("an unchanged seed row went from %d to %d versions across one sweep; want no new version", first, second)
	}
}

const everySeedDomain = "everyseed"

// mountEverySeed adds, for each thing that a kind can say of its readers, a kind with
// two seeds: one row for the cluster and one for every user. A seed names the label of
// its row, and nothing of whether it is active.
func mountEverySeed(t *testing.T) {
	t.Helper()
	var kinds, writes, seeds strings.Builder
	uses := "use " + everySeedDomain + ".concepts.{ "
	for i, says := range everyRule {
		kind := fmt.Sprintf("seeded%d", i)
		uses += kind + ", "
		fmt.Fprintf(&kinds, "/// A row that a seed writes.\n%s\nconcept %s {\n  label       string\n  active      bool\n"+
			"  ownerUserId string\n  accountId   string\n  accountIds  []string\n}\n\n", says, kind)
		fmt.Fprintf(&writes, `/// The row as the server writes it.
@serverOnly
mutation %[1]s create%[2]s {
  args {
    %[1]sId      string!
    label        string!
    ownerUserId  string
    active       bool
  }
  insert {
    accept { label, ownerUserId }
    stamp {
      id:      args.%[1]sId
      active:  args.active ?? true
    }
  }
}

`, kind, ucFirst(kind))
		fmt.Fprintf(&seeds, "seed %[1]s one%[2]d { label: \"as it ships\" }\n\n@scope(\"perUser\")\nseed %[1]s each%[2]d { label: \"as it ships\" }\n\n", kind, i)
	}
	uses = strings.TrimSuffix(uses, ", ") + " }\n\n"
	// The tree is loaded first, so that what is put back at the end holds it.
	_, err := LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	before := memorynodes.All()
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	mountBundle(t, everySeedDomain, map[string]string{"concepts.memql": kinds.String(), "mutations.memql": uses + writes.String(), "seeds.memql": uses + seeds.String()})
	_, skips, err := LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)
	require.Empty(t, skips)
}

// TestARowThatSomebodyChangedStandsAfterTheNextStart: whatever its kind says of its
// readers. The instance is a reader too, and a rule can keep a row from it. A start
// finds the row all the same, and takes back nothing of what the seed does not name.
func TestARowThatSomebodyChangedStandsAfterTheNextStart(t *testing.T) {
	authtest.RolesDecide(t)
	mountEverySeed(t)
	first, second, _ := twoNodes(t)
	for _, node := range []*MemQLEngine{first, second} {
		breaksTheSweep(t, node).broken.Store(false) // somebody stands in for the groups
	}
	seedPrincipal(t, first, "somebody", auth.RoleWriter)
	sweeps(t, first)
	isThrough(t, first)
	type aRow struct{ says, kind, id string }
	var rows []aRow
	for i, says := range everyRule {
		kind := fmt.Sprintf("seeded%d", i)
		rows = append(rows, aRow{says, kind, fmt.Sprintf("one%d", i)}, aRow{says, kind, fmt.Sprintf("each%d-somebody", i)})
	}
	where := func(row aRow) string { return fmt.Sprintf(`id = 'v1:%s:%s:%s'`, everySeedDomain, row.kind, row.id) }
	for _, row := range rows {
		require.Equal(t, 1, versionsOf(t, first, where(row)), "%s %s is not written", row.says, row.id)
		args := map[string]any{row.kind + "Id": row.id, "label": "as it ships", "active": false}
		if strings.HasPrefix(row.id, "each") {
			args["ownerUserId"] = conceptIdentityUser + ":somebody"
		}
		runServerMutation(t, systemActorContext(context.Background()), first, "create"+ucFirst(row.kind), args)
	}

	sweeps(t, second)
	isThrough(t, second)
	for _, row := range rows {
		t.Run(row.id+" "+row.says, func(t *testing.T) {
			require.Equal(t, 2, versionsOf(t, second, where(row)), "the row was written over")
			require.Equal(t, 1, versionsOf(t, second, where(row)+` AND payload->>'active' = 'false'`))
		})
	}
}
