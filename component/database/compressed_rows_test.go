package database

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// OLD ROWS GO DAY BY DAY, and what is too young to be compressed goes in one.
func TestPortionsByAge(t *testing.T) {
	young := time.Now().UTC()
	old := time.Date(2020, 3, 1, 23, 0, 0, 0, time.UTC)
	rows := []time.Time{young, old.Add(2 * time.Hour), old, young.Add(-48 * time.Hour), old.Add(-time.Hour)}
	itself := func(at time.Time) time.Time { return at }
	require.Equal(t, []AgePortion[time.Time]{
		{From: old.Add(-time.Hour), To: old, Rows: []time.Time{old.Add(-time.Hour), old}},
		{From: old.Add(2 * time.Hour), To: old.Add(2 * time.Hour), Rows: []time.Time{old.Add(2 * time.Hour)}},
		{From: young.Add(-48 * time.Hour), To: young, Rows: []time.Time{young.Add(-48 * time.Hour), young}},
	}, PortionsByAge(rows, itself))
	require.Empty(t, PortionsByAge(nil, itself))
	require.Equal(t, "90 days", memoryNodesCompressAfter, "memoryNodesYoungFor has to stay below it")
}
