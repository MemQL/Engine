package memql

import (
	"context"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// AdmitSourceRow checks whether the caller may see a row a plug-in read
// directly from the node store. Check the source row before returning a
// summary: the summary has lost the concept, owner and ID the check needs.
// When folding versions, select the latest version first so a denied latest
// version cannot expose an older one.
func AdmitSourceRow(ctx context.Context, node memorynodes.MemoryNode) bool {
	return admitRowAuthzBuiltinResult(ctx, node)
}
