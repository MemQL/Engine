package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// WHOSE A CURSOR IS.
//
// A client sends a cursor with a request to read a list on, over the stream or over HTTP,
// and it may send one with any statement. It is a place among the rows of that statement.
// What a logic or a builtin reads for itself begins at the front, so what it finds is the
// same whatever cursor comes with the call, and so is what it decides by that. The test of
// what else a client calls asks this of every one of them (staysRefused).

// cursorAt is a cursor for a list that has the newest rows first. What is left of a list
// from there on was written before this time.
func (n *ruleNode) cursorAt(t *testing.T, at time.Time) string {
	t.Helper()
	_, cursor, err := n.owner.readsOn("paginate(concept=="+personKind+", 1)", "")
	require.NoError(t, err)
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	require.NoError(t, err)
	says := map[string]json.RawMessage{}
	require.NoError(t, json.Unmarshal(raw, &says), "%s", raw)
	require.Contains(t, says, "t", "a cursor says no time")
	says["t"] = json.RawMessage(strconv.FormatInt(at.Add(-time.Microsecond).UnixNano(), 10))
	raw, err = json.Marshal(says)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// aCursor is one of these, and where a list goes on from there.
type aCursor struct{ where, says string }

// placesCursors makes the cursors that whoever is refused a call asks once more with.
func (r *recordRules) placesCursors(t *testing.T) {
	t.Helper()
	r.cursors = []aCursor{{"before every row", r.cursorAt(t, time.Unix(1, 0))}}
	for _, kind := range []string{personKind, membershipKind, groupKind, clientAccount, grantKind, roleKind} {
		written := slices.SortedFunc(maps.Values(r.written(t, kind)), time.Time.Compare)
		require.Greater(t, len(written), 1, "%s has no middle", kind)
		r.cursors = append(r.cursors, aCursor{"in the middle of " + kind, r.cursorAt(t, written[len(written)/2])})
	}
}

// cursorsInto are a cursor from which on nothing is left of a list, and one from which on
// all but the newest row of a kind is, by where they are.
func (n *ruleNode) cursorsInto(t *testing.T, kind string) map[string]string {
	t.Helper()
	var newest time.Time
	require.NoError(t, n.db.NewRaw(`SELECT max("createdAt") FROM "MemoryNodes" WHERE concept = ?`, kind).Scan(context.Background(), &newest))
	return map[string]string{"before every row": n.cursorAt(t, time.Unix(1, 0)), "behind the newest row": n.cursorAt(t, newest)}
}

const reception = "reception"

var receptionFiles = fstest.MapFS{
	dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
	"concepts.memql": {Data: []byte(`/// Somebody who came to the reception.
@rowAuthz(public, requiresIdentity, reason="Everybody who works there sees who has come.")
@serverWritten
concept visitor {
  name  string!
}
`)},
	"queries.memql": {Data: []byte(`use reception.concepts.{ visitor }

/// Who came, two to a page.
query visitor visitorsByPage {
  filter    row => row.name != ""
  paginate  2
}
`)},
	"logic.memql": {Data: []byte(`use reception.queries.{ visitorsByPage }

/// Who came last.
logic lastVisitors {
  visitors := query visitorsByPage()
  return visitors.nodes()
}
`)},
}

func TestALogicReadsItsPageFromTheFrontWhateverCursorComesWithTheCall(t *testing.T) {
	rolesDecide(t)
	memqldsl.RegisterTree(reception, receptionFiles)
	t.Cleanup(func() { memqldsl.UnregisterTree(reception) })
	n := startRuleNode(t)
	const visitor = "v1:" + reception + ":visitor"
	for i, name := range []string{"first", "second", "third"} {
		_, err := n.db.NewInsert().Model(&concept.MemoryNode{
			ID: visitor + ":" + name, Concept: visitor, Type: concept.NodeTypeObject, CreatedAt: time.Now().Add(time.Duration(i-3) * time.Minute), CreatedBy: "system:test",
			Schema: json.RawMessage(`{}`), Payload: json.RawMessage(`{"name": "the ` + name + `"}`), Metadata: json.RawMessage(`{}`), Provenance: json.RawMessage(`{"source":"test"}`),
		}).Exec(context.Background())
		require.NoError(t, err)
	}
	aName := regexp.MustCompile(`the (first|second|third)`)
	came := func(p *rulePerson) (names []string) {
		for _, got := range p.everyRoute(t, "logic lastVisitors()") {
			require.Empty(t, got.refused, got.route)
			names = append(names, aName.FindAllString(got.text, -1)...)
		}
		return names
	}
	overBothRoutes := []string{"the third", "the second", "the third", "the second"}
	assert.Equal(t, overBothRoutes, came(n.writer))
	for where, cursor := range n.cursorsInto(t, visitor) {
		assert.Equal(t, overBothRoutes, came(n.writer.readsOnAt(cursor)), "sent with a cursor %s", where)
	}
}

// A group stands as high as the highest of its people. So an administrator denies nothing
// to one that a developer is in, and it is found that they are.
func TestACallOverHTTPFindsEverybodyInAGroupWhateverCursorItBrings(t *testing.T) {
	rolesDecide(t)
	n := startRuleNode(t)
	asks := func(p *rulePerson, name string, args map[string]any) map[string]any {
		t.Helper()
		return replyOf(t, p.overHTTP(t, rendered("builtin", name, args)))
	}
	team := fmt.Sprint(asks(n.owner, "groupCreate", map[string]any{"name": "Team", "accountId": primaryAccount})["groupId"])
	for _, joins := range []*rulePerson{n.someone(t, "admin"), n.developer} {
		asks(n.owner, "groupMemberAdd", map[string]any{"groupId": team, "userId": joins.user})
	}
	cursors := n.cursorsInto(t, membershipKind)
	cursors["nowhere"] = ""
	for where, cursor := range cursors {
		said := asks(n.admin.readsOnAt(cursor), "grantSet", map[string]any{"subjectKind": "group", "subjectId": team, "verb": "update", "resourceType": "data", "effect": "deny"})
		assert.Equal(t, "grant_subject_outranks_caller", said["code"], "sent with a cursor %s: %v", where, said)
	}
	assert.Empty(t, n.stored(t, grantKind), "what was written")
}
