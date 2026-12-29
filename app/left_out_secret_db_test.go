package app

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// A refused write is answered with a reference, and the node's log holds the reason under
// it, with the value. It does not hold a value that a declaration of the kind calls a
// secret, be it only a mounted folder's that is left out because the program's stands.
func TestTheLogHoldsNoRefusedValueThatAnyDeclarationCallsASecret(t *testing.T) {
	bothWays(t, theLogHoldsNoRefusedValueThatAnyDeclarationCallsASecret)
}

func theLogHoldsNoRefusedValueThatAnyDeclarationCallsASecret(t *testing.T) {
	locker := func(fields string) string {
		return "/// A locker in the hall.\n@rowAuthz(clusterOwner)\n@belongsTo(cluster)\nconcept locker {\n" + fields + "}\n"
	}
	line := dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render()
	memqldsl.RegisterTree("cloakroom", fstest.MapFS{"memql.toml": {Data: []byte(line)}, "concepts.memql": {
		Data: []byte(locker("  shelf int @maximum(40)\n  number int @maximum(9999)\n  opensAt datetime\n")),
	}})
	t.Cleanup(func() { memqldsl.UnregisterTree("cloakroom") })
	mountFolder(t, "lobby", "cloakroom", locker("  number int @secret\n  opensAt datetime @secret\n"))
	n := startRuleNode(t)

	const word = "open-sesame"
	for _, tc := range []struct {
		payload map[string]any
		says    string
	}{
		{map[string]any{"shelf": 471}, "must be <= 40 but found 471"},
		{map[string]any{"number": 47110}, "must be <= 9999 but found <redacted>"},
		{map[string]any{"opensAt": word}, "<redacted> is not valid 'date-time'"},
	} {
		for _, got := range n.owner.everyRoute(t, bareInsert(t, "v1:cloakroom:locker", "one", tc.payload)) {
			require.NotEmpty(t, got.refused, got.text)
			assert.Contains(t, got.refused, tc.says, got.route)
		}
	}
	assert.Empty(t, n.log.linesWith(word))
}
