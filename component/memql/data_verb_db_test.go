package memql

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// data_verb_db_test.go -- what DataVerbFor says of a text, held against what the
// text does when it is run.

const verbTestDomain = "verbprobe"

var verbTestTree = fstest.MapFS{
	"concepts.memql": {Data: []byte(`/// A line of somebody's list.
@rowAuthz(owner="ownerUserId")
concept line {
  ownerUserId  string
  text         string
}
`)},
	"shapes.memql": {Data: []byte(`use verbprobe.concepts.{ line }

@row
shape line lineFull {
  row.id
  text
}
`)},
	"queries.memql": {Data: []byte(`use verbprobe.concepts.{ line }
use verbprobe.shapes.{ lineFull }

/// Every line.
query line linesAll {
  shape  lineFull
}

/// The lines of one text, or every line.
query line linesOf {
  args {
    text  any
  }
  filter  row => args.text == nil || row.text == args.text
  shape   lineFull
}
`)},
	"mutations.memql": {Data: []byte(`use verbprobe.concepts.{ line }

/// Add a line.
@actor
mutation line addLine {
  args {
    lineId  string!
    text    string
  }
  insert {
    accept { text }
    stamp {
      id: args.lineId
      ownerUserId: actor.userId
    }
  }
}

/// Change a line.
mutation line changeLine {
  args {
    lineId  string!
    text    string
  }
  update {
    accept { text }
    stamp { id: args.lineId }
  }
}
`)},
	"logic.memql": {Data: []byte(`use verbprobe.mutations.{ addLine }

/// Add a line, and return what was given with it.
logic addAndTell {
  args {
    lineId  string!
    told    any
  }
  added := mutation addLine(lineId: args.lineId)
  return args.told
}
`)},
}

// logicsRun counts the logics that are run, and runs none.
type logicsRun struct{ n int64 }

func (r *logicsRun) RunLogicBody(context.Context, string, []map[string]any, map[string]any) (any, error) {
	r.n++
	return true, nil
}

// A GATE LETS A READ THROUGH, so a text that is reported as one writes nothing
// by itself when it is run: wherever in it a write stands, and however many
// calls it makes. What a builtin's handler writes is in no text.
func TestATextReportedAsAReadWritesNothingByItself(t *testing.T) {
	before := memorynodes.All()
	memqldsl.RegisterTree(verbTestDomain, withLanguageLine(verbTestTree))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(verbTestDomain)
		memorynodes.ReplaceAll(before)
	})
	e, db, _ := readMergeTestEngine(t)
	logics := &logicsRun{}
	e.SetLogicRunner(logics)
	ctx := rankActorCtx("someone", auth.RoleWriter)
	t.Cleanup(func() {
		_, _ = db.NewDelete().Model((*memorynodes.MemoryNode)(nil)).Where("concept = ?", "v1:verbprobe:line").Exec(context.Background())
	})
	changes := func() int64 {
		t.Helper()
		rows, err := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).Where("concept = ?", "v1:verbprobe:line").Count(context.Background())
		require.NoError(t, err)
		return rows + logics.n
	}
	_, err := e.Execute(ctx, `mutation addLine(lineId: "there", text: "a line")`)
	require.NoError(t, err)

	places := []string{
		"WRITE", "(WRITE)", "WRITE;", "// linesAll()\nWRITE", "/* linesAll() */ WRITE", "WRITE // linesAll()",
		"query WRITE", "builtin WRITE", "logic WRITE", "action WRITE",
		// beside a read, and beside another write
		"linesAll() && WRITE", "WRITE && linesAll()", "linesAll() || WRITE", "true || WRITE", "false && WRITE", "!WRITE", "!(!WRITE)",
		"linesAll(); WRITE", "WRITE; linesAll()", "linesAll(), WRITE", "linesAll() WRITE", "linesAll()\nWRITE", "WRITE; WRITE", "WRITE\nWRITE",
		// inside a directive or an expression
		"count(WRITE)", `sort(WRITE, "text", "asc")`, "paginate(WRITE, 1)", `asOf(WRITE, "2030-01-01T00:00:00Z")`, "asOf(linesAll(), WRITE)", "withDepth(WRITE, 1)",
		"refine(paginate(linesAll(), 1), row => WRITE)", "refine(paginate(linesAll(), 1), row => row.text == WRITE)", "childOf(WRITE)", "WRITE.first()", "WRITE.first().text", "linesAll().where(x => WRITE)", "[1].any(x => WRITE)",
		"WRITE == 1", "text == WRITE", "WRITE + 1", "coalesce(nil, WRITE)", "nil ?? WRITE", `concat("a", WRITE)`, "error(WRITE)",
		"cond(true, WRITE, linesAll())", `cond(now > "2020-01-01T00:00:00Z", WRITE, linesAll())`, "true ? WRITE : linesAll()", `actor.userId == "someone" ? WRITE : linesAll()`,
		// as an argument
		"linesOf(text: WRITE)", "query linesOf(text: [WRITE])", `builtin contentId(concept: "x", payload: WRITE)`, `mutation addLine(lineId: WRITE)`, "[WRITE]", "{a: WRITE}",
	}
	id := 0
	for _, c := range []struct {
		write string
		runs  bool
	}{
		{`mutation addLine(lineId: "ID")`, true},
		{`addLine(lineId: "ID")`, true},
		{`mutation changeLine(lineId: "there", text: "ID")`, true},
		{`insert("v1:verbprobe:line", id="ID", payload={"text":"a line"})`, true},
		{`logic addAndTell(lineId: "ID")`, true},
		{`addAndTell(lineId: "ID", told: true)`, true},
		// No text is an update() literal: the name is read as a function's.
		{`update("v1:verbprobe:line", id="there", payload={"text":"ID"})`, false},
	} {
		wrote := 0
		for _, place := range places {
			id++
			text := strings.ReplaceAll(strings.ReplaceAll(place, "WRITE", c.write), "ID", fmt.Sprintf("line-%d", id))
			verb, had := e.DataVerbFor(ctx, text), changes()
			_, _ = e.Execute(ctx, text) // most of them are no call anybody can make
			if changes() != had {
				wrote++
				assert.Equal(t, auth.VerbCreate, verb, text)
			}
		}
		assert.Equal(t, c.runs, wrote > 0, c.write)
	}

	// A mutation left in what a query compares with is reported, though nothing
	// runs it there today.
	left := `linesOf(text: addLine(lineId: "left"))`
	assert.Equal(t, auth.VerbCreate, e.DataVerbFor(ctx, left), left)
}
