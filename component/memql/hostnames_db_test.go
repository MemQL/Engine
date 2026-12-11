package memql

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Postgres-gated: skips when no database is reachable.

func TestAHostnameIsHeldByOneRowWhoeverAsks(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	if eng == nil {
		return // skipped: no database
	}
	ctx := context.Background()
	h := eng.Hostnames()
	host := uniqueSuffix("board") + ".example.test"
	board, other := "v1:guardtest:item:board", "v1:gallery:page:front"

	require.NoError(t, h.Claim(ctx, host, board))
	require.NoError(t, h.Claim(ctx, strings.ToUpper(host)+".", board), "its holder claims a name again, in any spelling")

	err := h.Claim(ctx, host, other)
	require.ErrorIs(t, err, ErrHostnameTaken)
	var taken *HostnameTakenError
	require.ErrorAs(t, err, &taken)
	require.Equal(t, board, taken.Holder, "a claim refused names the row that holds the name")

	holder, held, err := h.Holder(ctx, host)
	require.NoError(t, err)
	require.True(t, held)
	require.Equal(t, board, holder)
	names, err := h.HeldBy(ctx, board)
	require.NoError(t, err)
	require.Equal(t, []string{host}, names)

	require.NoError(t, h.Free(ctx, host, other), "freeing a name another row holds changes nothing")
	holder, _, err = h.Holder(ctx, host)
	require.NoError(t, err)
	require.Equal(t, board, holder)

	require.NoError(t, h.Free(ctx, host, board))
	_, held, err = h.Holder(ctx, host)
	require.NoError(t, err)
	require.False(t, held, "a name its holder frees is free")
	require.NoError(t, h.Claim(ctx, host, other), "and anyone may claim it")
}

func TestClaimsOnOneHostnameAtOnceTakeOne(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	if eng == nil {
		return // skipped: no database
	}
	ctx := context.Background()
	host := uniqueSuffix("race") + ".example.test"
	const claimants = 16
	errs := make([]error, claimants)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range claimants {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = eng.Hostnames().Claim(ctx, host, fmt.Sprintf("v1:guardtest:item:claimant-%d", i))
		}()
	}
	close(start)
	wg.Wait()

	var won []int
	for i, err := range errs {
		if err == nil {
			won = append(won, i)
			continue
		}
		require.ErrorIs(t, err, ErrHostnameTaken, "claimant %d", i)
	}
	require.Len(t, won, 1, "claims made at once on one name: exactly one holds it")
	holder, held, err := eng.Hostnames().Holder(ctx, host)
	require.NoError(t, err)
	require.True(t, held)
	require.Equal(t, fmt.Sprintf("v1:guardtest:item:claimant-%d", won[0]), holder)
}

// An app's guard keeps a hostname to one row across the instance: of two
// rows written at once with one name, one is stored and the other refused,
// and the holder writes its row again freely.
func TestAGuardKeepsAHostnameToOneRowAcrossTheInstance(t *testing.T) {
	eng, db := guardTestEngine(t)
	withWriteGuard(t, guardTestItem, func(ctx context.Context, w *GuardedWrite) error {
		host, _ := w.Row()["label"].(string)
		return w.ClaimHostname(ctx, host)
	})
	ctx := clusterOwnerCtx("u-guard-hostname")
	sfx := uniqueSuffix("hostname")
	host := sfx + ".example.test"
	ids := []string{"first-" + sfx, "second-" + sfx}

	errs := make([]error, len(ids))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = eng.Execute(ctx, fmt.Sprintf(`mutation createItem(itemId: %q, label: %q)`, id, host))
		}()
	}
	close(start)
	wg.Wait()

	stored, refused := -1, -1
	for i, err := range errs {
		if err == nil {
			stored = i
		} else {
			require.ErrorIs(t, err, ErrHostnameTaken)
			refused = i
		}
	}
	require.True(t, stored >= 0 && refused >= 0, "one of the two writes is stored and the other refused: %v", errs)
	holderID := rowIDOf(guardTestItem, ids[stored])
	require.Equal(t, 1, storedVersions(t, ctx, db, guardTestItem, holderID))
	require.Zero(t, storedVersions(t, ctx, db, guardTestItem, rowIDOf(guardTestItem, ids[refused])),
		"the refused row is not stored")

	_, err := eng.Execute(ctx, fmt.Sprintf(`mutation setItemStatus(itemId: %q, status: "published")`, ids[stored]))
	require.NoError(t, err, "the holder's own next write keeps its name")
	holder, held, err := eng.Hostnames().Holder(ctx, host)
	require.NoError(t, err)
	require.True(t, held)
	require.Equal(t, holderID, holder)

	_, err = eng.Execute(ctx, fmt.Sprintf(`insert(%q, payload={"label":%q})`, guardTestItem, "other-"+host))
	require.ErrorContains(t, err, "names none", "a direct create that names no id cannot claim a name")
}
