package memql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// newest_version_by_id_plan_db_test.go -- the reads a write makes for the
// newest version of one id: the read-merge prior and the unchanged-content
// check (bunStore.QueryMemoryNodes) and both row version fence reads
// (fenceWriteTarget, checkRowVersionFences).

// newestByIDPlan is what a plan of a newest-version read did. A chunk is
// counted at its scan, not at a TimescaleDB Custom Scan wrapping it.
type newestByIDPlan struct {
	orderedChunkWalk bool     // a ChunkAppend that walks the chunks in time order
	chunkScans       int      // chunk scans in the plan
	unprobed         []string // chunk scans whose index condition does not name the id
	discarded        int      // chunk rows a filter read and threw away
	raw              string
}

func explainNewestByID(t *testing.T, db *bun.DB, query string) newestByIDPlan {
	t.Helper()
	var raw []byte
	require.NoError(t, db.QueryRowContext(context.Background(), `EXPLAIN (ANALYZE,FORMAT JSON) `+query).Scan(&raw))
	return parseNewestByIDPlan(t, raw)
}

// parseNewestByIDPlan reads an EXPLAIN (ANALYZE, FORMAT JSON) answer, however
// the statement was run: inlined here, or prepared on one connection as the
// stored point reader's key read is (latest_scan_point_db_test.go).
func parseNewestByIDPlan(t *testing.T, raw []byte) newestByIDPlan {
	t.Helper()
	var plans []map[string]any
	require.NoError(t, json.Unmarshal(raw, &plans))
	out := newestByIDPlan{raw: string(raw)}
	var inspect func(plan map[string]any)
	inspect = func(plan map[string]any) {
		nodeType, _ := plan["Node Type"].(string)
		provider, _ := plan["Custom Plan Provider"].(string)
		order, _ := plan["Order"].([]any)
		if provider == "ChunkAppend" && len(order) > 0 {
			out.orderedChunkWalk = true
		}
		relation, _ := plan["Relation Name"].(string)
		if strings.Contains(relation, "_chunk") && nodeType != "Custom Scan" {
			out.chunkScans++
			cond, _ := plan["Index Cond"].(string)
			if recheck, ok := plan["Recheck Cond"].(string); ok {
				cond = recheck
			}
			if !strings.Contains(cond, "(id = ") {
				out.unprobed = append(out.unprobed, relation+": "+nodeType+" "+cond)
			}
			removed, _ := plan["Rows Removed by Filter"].(float64)
			loops, _ := plan["Actual Loops"].(float64)
			out.discarded += int(removed * loops)
		}
		children, _ := plan["Plans"].([]any)
		for _, child := range children {
			inspect(child.(map[string]any))
		}
	}
	inspect(plans[0]["Plan"].(map[string]any))
	return out
}

func newestByIDPlanShape(t *testing.T, db *bun.DB, query string, orderedAppend bool) string {
	t.Helper()
	setting := "off"
	if orderedAppend {
		setting = "on"
	}
	var lines []string
	require.NoError(t, db.RunInTx(context.Background(), nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('timescaledb.enable_ordered_append', ?, true)`, setting); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `EXPLAIN (COSTS OFF) `+query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				return err
			}
			lines = append(lines, line)
		}
		return rows.Err()
	}))
	return strings.Join(lines, "\n")
}
