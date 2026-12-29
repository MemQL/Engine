package memql

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// besideTheStore is every file that writes or deletes rows of the graph by a statement of its
// own, and why none of them changes what the letters of a way back need (way_back_letters.go).
// Every other write goes through bunStore, which asks.
var besideTheStore = map[string]string{
	"component/memql/executor.go":                   "the store itself, which asks",
	"component/memql/account_access_writer.go":      "one statement for rows whose address it keeps",
	"component/memql/person_erasing.go":             "whoever is off the team for thirty days, and the address that the first setup named",
	"component/memql/account_assignment_write.go":   "the accounts that a row is in, and no other field",
	"component/database/timescaledb.go":             "the state of the database, a row of its own kind",
	"component/database/memory-nodes/repository.go": "a store that no node writes with",
	"component/database/dbtest/client_account.go":   "for tests",
	"component/identity/approval_store.go":          "requests for an approval",
	"component/identity/approval_link.go":           "links to an approval",
	"component/identity/authactivity/prune.go":      "the log of sign-ins",
	"component/node/status_history_purge.go":        "the state of the nodes",
	"component/retention/sweep.go":                  "old versions of kinds that say how long they are kept, never the newest",
}

var writesRows = regexp.MustCompile(`(?i)(INSERT INTO|UPDATE|DELETE FROM) "MemoryNodes"|\.NewInsert\(\)|\.NewUpdate\(\)|\.NewDelete\(\)`)

// A new file that writes rows past the store says here why the letters are safe from it.
func TestWhoWritesRowsBesideTheStore(t *testing.T) {
	found := map[string]bool{}
	for _, root := range []string{"app", "component", "integrations", "sdk"} {
		require.NoError(t, filepath.WalkDir(filepath.Join("..", "..", root), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			source, err := os.ReadFile(path)
			if err == nil && writesRows.Match(source) {
				found[strings.TrimPrefix(filepath.ToSlash(path), "../../")] = true
			}
			return err
		}))
	}
	for file := range found {
		if besideTheStore[file] == "" {
			t.Errorf("%s writes rows by a statement of its own: say here why it changes nothing that the letters of a way back need, or have it ask (refuseWhileLettersAreKept)", file)
		}
	}
	for file := range besideTheStore {
		if !found[file] {
			t.Errorf("%s writes no rows by itself any more: take it off the list", file)
		}
	}
}
