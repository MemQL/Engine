package memql

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
)

type pauseCacheReadKey struct{}
type pauseCacheRead struct {
	once         sync.Once
	read, resume chan struct{}
	// row is the stored id the paused read is about. Only a statement naming
	// it is the read's own: a read may first ask who the caller is (the client
	// boundary reads a writer context's stored role, for the cache key), and
	// that user-row read must not be where it pauses.
	row string
}

func (h *pauseCacheRead) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	return ctx
}
func (h *pauseCacheRead) AfterQuery(ctx context.Context, e *bun.QueryEvent) {
	// The read is paused after its LAST read of the row: the true-latest reload
	// (loadLatestNodes), not the scan before it. A read of one id scans through
	// the same function (latest_scan_point.go), and a pause after that scan
	// would let the reload see the write the test makes while it waits.
	point := strings.HasPrefix(e.Query, "SELECT * FROM public.memql_latest_node(")
	batch := strings.Contains(e.Query, "MemoryNodes") && strings.Contains(e.Query, "id IN (")
	if ctx.Value(pauseCacheReadKey{}) != true || e.Err != nil || !strings.HasPrefix(e.Query, "SELECT") || !(point || batch) {
		return
	}
	if h.row != "" && !strings.Contains(e.Query, h.row) {
		return
	}
	h.once.Do(func() {
		close(h.read)
		select {
		case <-h.resume:
		case <-ctx.Done():
		}
	})
}

// v1:platform:globalVariable is the fixture because its reads are cached by
// default: on a concept whose reads the result cache never holds, a late fill
// could not hide the write and the final read would pass for nothing.
func TestResultCacheInflightStorageReadCannotRestorePreWriteRows(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	// Private pool: the hook must never pause another test's queries.
	eng, db, _ := readMergeTestEngine(t)
	owner := clusterOwnerCtx("late-cache-owner-" + uniqueSuffix("u"))
	variable := "late-cache-" + uniqueSuffix("variable")
	name := "LATE_CACHE_" + uniqueSuffix("name")
	runMutation(t, owner, eng, "setGlobalVariable", map[string]any{"id": variable, "name": name, "value": "before"})
	hook := &pauseCacheRead{read: make(chan struct{}), resume: make(chan struct{}), row: "v1:platform:globalVariable:" + variable}
	db.AddQueryHook(hook)
	ctx, cancel := context.WithTimeout(context.WithValue(owner, pauseCacheReadKey{}, true), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	query := `query globalVariable(name: "` + name + `")`
	go func() {
		result, err := eng.Execute(ctx, query)
		if err == nil {
			rows := MaterializeRows(result)
			if len(rows) != 1 || rows[0]["value"] != "before" {
				err = fmt.Errorf("positive control: blocked read did not hold the pre-write row: %v", rows)
			}
		}
		done <- err
	}()
	select {
	case <-hook.read:
	case <-ctx.Done():
		t.Fatal("the query did not reach storage")
	}
	runMutation(t, owner, eng, "setGlobalVariable", map[string]any{"id": variable, "name": name, "value": "after"})
	close(hook.resume)
	require.NoError(t, <-done)
	eng.cache.cache.Wait()
	result, err := eng.Execute(owner, query)
	require.NoError(t, err)
	rows := MaterializeRows(result)
	require.Len(t, rows, 1)
	require.Equal(t, "after", rows[0]["value"], "a completed write must not be hidden by a query that started before it")
}
