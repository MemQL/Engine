package memql

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// commentOn is the comment above a declaration in a file, its lines joined.
func commentOn(t *testing.T, file, declaration string) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	lines := strings.Split(string(raw), "\n")
	at := slices.IndexFunc(lines, func(line string) bool { return strings.HasPrefix(strings.TrimSpace(line), declaration) })
	require.Positive(t, at, "%s does not declare %s", file, declaration)
	var words []string
	for at--; strings.HasPrefix(strings.TrimSpace(lines[at]), "//"); at-- {
		words = append(words, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[at]), "//")))
	}
	slices.Reverse(words)
	return strings.Join(words, " ")
}

// Whoever writes a client reads what an id-only notification holds in one of three
// places. Each names every key of it, and the generated one says what the proto says.
func TestEveryKeyOfAnIdOnlyNotificationIsDescribed(t *testing.T) {
	sent := idOnlyEventPayload(map[string]any{
		"concept": "v1:library:loan", "id": "l1", "createdAt": "now", "topic": "graph.node.updated.v1:library:loan",
		"eventKind": "node_updated", "nodeId": "the row's own", "borrower": "Ana",
	})
	proto := commentOn(t, "memql.proto", "bool payload_omitted = 5;")
	for where, says := range map[string]string{
		"memql.proto":      proto,
		"the Go client":    commentOn(t, "../../sdk/go/client/types.go", "PayloadOmitted bool"),
		"the server's own": commentOn(t, "subscription_rowauthz.go", "func idOnlyEventPayload("),
	} {
		for key := range sent {
			require.Contains(t, says, "`"+key+"`", "%s does not name %s", where, key)
		}
	}
	require.Equal(t, proto, commentOn(t, "gen/memql.pb.go", "PayloadOmitted bool"), "the generated comment says something else than the proto")
}
