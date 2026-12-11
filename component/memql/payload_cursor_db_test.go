package memql

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/require"
)

func TestPayloadKeysetRejectsInvalidCursorAndUnsupportedTypes(t *testing.T) {
	eng, _, _ := sharedReadMergeEngine(t)
	concept, err := eng.concepts.Get("v1:cluster:node")
	require.NoError(t, err)
	sorter, err := compileSortFields([]SortField{{Field: "nodeType", Direction: SortDirectionAsc}})
	require.NoError(t, err)
	require.NoError(t, sorter.enablePayloadKeyset(concept))
	require.True(t, sorter.payloadKeyset)
	row := memorynodes.MemoryNode{ID: "v1:cluster:node:cursor", Payload: json.RawMessage(`{"nodeType":"name"}`)}
	token, err := encodePageCursor(row, sorter)
	require.NoError(t, err)
	_, err = decodePageCursor(token, sorter)
	require.NoError(t, err)
	opposite, err := compileSortFields([]SortField{{Field: "nodeType", Direction: SortDirectionDesc}})
	require.NoError(t, err)
	require.NoError(t, opposite.enablePayloadKeyset(concept))
	_, err = decodePageCursor(token, opposite)
	require.ErrorIs(t, err, ErrCursorSortMismatch)
	for _, invalid := range []string{"", "not-base64!", "e30", strings.Repeat("a", 17)} {
		_, err = decodePageCursor(invalid, sorter)
		require.ErrorIs(t, err, ErrCursorMalformed)
	}
	for _, field := range []string{"labels", "unknown", "capabilities"} {
		fallback, err := compileSortFields([]SortField{{Field: field}})
		require.NoError(t, err)
		require.NoError(t, fallback.enablePayloadKeyset(concept))
		require.True(t, fallback.needsFullScan(), field)
		require.False(t, fallback.payloadKeyset, field)
	}
}

// Explicit intrinsic tie directions are authored ordering too. The intrinsic
// (createdAt,id ASC) cursor must not be reused for id DESC or id-first pages.
func TestIntrinsicValueKeysetHonorsAuthoredIDOrder(t *testing.T) {
	eng, db, _ := sharedReadMergeEngine(t)
	ctx := clusterOwnerCtx("intrinsic-order-owner")
	owner := uniqueSuffix("intrinsic-order")
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var ids []string
	for i := 0; i < 13; i++ {
		id := fmt.Sprintf("%s:%s-%02d", keysetConcept, owner, i)
		seedKeysetRow(t, ctx, db, id, at, owner)
		ids = append(ids, id)
	}
	for _, clause := range []string{`"createdAt", "desc", "id", "desc"`, `"id", "desc"`, `"id", "asc"`} {
		call := fmt.Sprintf(`sort(paginate(concept==%s&&createdBy==%q,5),%s)`, keysetConcept, owner, clause)
		var got []string
		cursor := ""
		for page := 0; page < 3; page++ {
			result, err := eng.Execute(ContextWithCursor(ctx, cursor), call)
			require.NoError(t, err)
			got = append(got, pageIDs(t, result)...)
			cursor = result.GetMeta().Cursor
			if page < 2 {
				require.NotEmpty(t, cursor)
			} else {
				require.Empty(t, cursor)
			}
		}
		want := append([]string(nil), ids...)
		if !strings.HasSuffix(clause, `"asc"`) {
			slices.Reverse(want)
		}
		require.Equal(t, want, got, clause)
	}
}

// A secondary intrinsic key is part of the ordering even when timestamps are
// equal. Continuing only by (createdAt,id) repeats or skips rows whose author
// order differs from id order. Text intrinsics keep Go's trimmed/absent rules.
func TestIntrinsicTextKeysetKeepsSecondaryOrderAndBlankValuesDB(t *testing.T) {
	eng, db, _ := sharedReadMergeEngine(t)
	ctx := clusterOwnerCtx("intrinsic-text-owner")
	prefix := uniqueSuffix("intrinsic-text")
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	authors := []string{"Zulu", "Alpha", " Omega ", "Éclair", "", "\t\u2003", "alpha", "Beta", "beta", "Ωmega", "Gamma", "Delta", "Eta"}
	var fixture []memorynodes.MemoryNode
	var ids []string
	for i, author := range authors {
		id := fmt.Sprintf("%s:%s-%02d", keysetConcept, prefix, i)
		seedKeysetRow(t, ctx, db, id, at, author)
		ids = append(ids, id)
		fixture = append(fixture, memorynodes.MemoryNode{ID: id, CreatedAt: at, CreatedBy: author})
	}
	encodedIDs, err := json.Marshal(ids)
	require.NoError(t, err)
	for _, spec := range [][]SortField{
		{{Field: "createdAt", Direction: SortDirectionDesc}, {Field: "createdBy", Direction: SortDirectionDesc}},
		{{Field: "createdAt", Direction: SortDirectionDesc}, {Field: "createdBy", Direction: SortDirectionAsc}},
		{{Field: "createdBy", Direction: SortDirectionDesc}},
		{{Field: "createdBy", Direction: SortDirectionAsc}, {Field: "row.id", Direction: SortDirectionDesc}},
	} {
		sorter, err := compileSortFields(spec)
		require.NoError(t, err)
		wantRows := append([]memorynodes.MemoryNode(nil), fixture...)
		require.NoError(t, sorter.sortNodes(wantRows))
		var want, terms []string
		for _, row := range wantRows {
			want = append(want, row.ID)
		}
		for _, field := range spec {
			terms = append(terms, fmt.Sprintf("%q,%q", field.Field, field.Direction))
		}
		call := fmt.Sprintf(`sort(paginate(concept==%s&&id in %s,5),%s)`, keysetConcept, encodedIDs, strings.Join(terms, ","))
		cursor := ""
		var got []string
		for page, size := range []int{5, 5, 3} {
			result, err := eng.Execute(ContextWithCursor(ctx, cursor), call)
			require.NoError(t, err)
			rows := pageIDs(t, result)
			require.Len(t, rows, size, "page %d of %s", page, call)
			got = append(got, rows...)
			cursor = result.GetMeta().Cursor
			if page < 2 {
				require.NotEmpty(t, cursor, call)
			} else {
				require.Empty(t, cursor, call)
			}
		}
		require.Equal(t, want, got, call)
	}
}
