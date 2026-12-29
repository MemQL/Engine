package memql

// kept_answer_db_test.go -- an answer that is kept for the next reader, as clients read it.

import (
	"fmt"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// pinboardTree is an app with boards that everybody reads. Each leads to a note, which is
// for whoever wrote it.
var pinboardTree = fstest.MapFS{
	dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: parser.LanguageVersion, Edition: parser.Edition}.Render())},
	"concepts.memql": {Data: []byte(`
/// A board, for everybody.
@rowAuthz(public, requiresIdentity, reason="It is no secret.")
@serverWritten
concept board {
  noteId  string

  @relationship(type="references", field="noteId", target=note, direction="outgoing")
}

/// A note, for whoever wrote it.
@rowAuthz(owner="ownerUserId")
concept note {
  ownerUserId  string
}
`)},
	"queries.memql": {Data: []byte(`use pinboard.concepts.{ board }

/// One board, with its note.
query board pinnedOn {
  args {
    boardId  string!
  }
  filter row => row.id == args.boardId
}
`)},
}

func TestAKeptAnswerIsTheReadersOwnOnAStream(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	kinds := concept.All()
	memqldsl.RegisterTree("pinboard", pinboardTree)
	t.Cleanup(func() {
		memqldsl.UnregisterTree("pinboard")
		concept.ReplaceAll(kinds)
	})
	p := newPlacedPeople(t)
	const writer, colleague = "a-viewer", "another-viewer"
	shown := map[string]int{writer: 2, colleague: 1}
	for _, order := range [][]string{{writer, colleague}, {colleague, writer}} {
		t.Run(order[0]+" first", func(t *testing.T) {
			board := "of-" + order[0]
			p.write(t, "v1:pinboard:note", board, map[string]any{"ownerUserId": "v1:identity:user:" + writer})
			p.write(t, "v1:pinboard:board", board, map[string]any{"noteId": "v1:pinboard:note:" + board})
			for _, reader := range order {
				ask := func() int {
					s, cs, _ := gateSignedIn(t, p.engine, map[string]any{"sub": reader, "sid": "a-session", "role": "viewer"})
					driveGateQuery(t, s, "read", fmt.Sprintf(`query pinnedOn(boardId: %q)`, board))
					return len(waitForQueryResult(t, cs, "read", 8*time.Second).GetResult().GetBundle().GetNodes())
				}
				require.Equal(t, shown[reader], ask(), "%s reads the board, and the note if it is theirs", reader)
				// The answer is taken in beside the call.
				kept := metrics.ResultCacheQueryReadValue("pinnedOn", true)
				require.Eventually(t, func() bool {
					return ask() == shown[reader] && metrics.ResultCacheQueryReadValue("pinnedOn", true) > kept
				}, 8*time.Second, 10*time.Millisecond, "what is kept answers %s", reader)
			}
		})
	}
}
