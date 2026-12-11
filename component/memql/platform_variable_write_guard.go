package memql

import (
	"context"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
)

// A CONFIGURATION VARIABLE'S ROW IS WRITTEN BY THE DEPLOYMENT'S AUDIENCE.
//
// v1:platform:globalVariable and v1:platform:partitionVariable hold the
// deployment's plaintext configuration. The resolvers read a row by NAME
// (ResolveVariable / ResolveSystemVariable, engine_variables.go), and callers
// that fall back to the environment consult the row first. So whoever may
// write a row decides what a name means on every node.
//
// THE RULE. A write to either concept is admitted for the audience of the
// row-authz write escape (rowauthz_write_guard.go) and refused for everyone
// else:
//
//   - a cluster owner, including the deployment's own system actors.
//   - trusted server-side Go stamping internal origin for this one write, after
//     it has authorized its caller. That is the way in for a person who is not
//     a cluster owner: a settings save derives the row's name itself, validates
//     the value and then writes.
//
// It covers the named mutations, the raw insert literal and an inline or
// authored body alike, on a fresh id or over a stored row, because
// executeWrite is where they converge. A gate declared on one mutation would
// be judged for that one call and for none of the others.
//
// WHY NOT A ROW TIER. @rowAuthz(clusterOwner) states exactly this write rule,
// but a tier decides reads too, and these rows are read by design: logic reads
// its settings through `query globalVariable(...)`, and Go readers hold
// whatever context they were handed, some with no identity at all. Under a
// tier such a caller would read zero rows, which reads as a setting nobody
// made.
//
// WHY NOT @serverWritten. It admits internal origin alone, and a cluster owner
// writes these rows over the wire.
//
// WHAT THIS DOES NOT DECIDE. Which names a settings save may write is that
// handler's to say. And a body the registered tree runs under a system actor
// writes as the deployment: authoring the tree is already authority over the
// whole cluster.

// platformVariableConcepts are the concepts this rule governs: the two the
// variable resolvers read.
var platformVariableConcepts = map[string]bool{
	conceptGlobalVariable:    true,
	conceptPartitionVariable: true,
}

// guardPlatformVariableWrite refuses a write to a configuration variable's row
// from anyone but a cluster owner or server code stamped for the write.
//
// Called by executeWrite before the stored row is read: the answer is a
// property of the concept and the caller, never of the payload, so a refused
// write reads nothing and cannot be partial.
func guardPlatformVariableWrite(ctx context.Context, conceptName string) error {
	if !platformVariableConcepts[conceptName] {
		return nil
	}
	if _, escaped := rowAuthzWriteEscape(ctx); escaped {
		return nil
	}
	holds := "holds no role"
	if ac, ok := auth.AccessFromContext(ctx); ok && ac != nil && strings.TrimSpace(string(ac.Role)) != "" {
		holds = fmt.Sprintf("holds %q", string(ac.Role))
	}
	return fmt.Errorf(
		"%s: write refused -- a configuration variable's row is written by a cluster owner, or by "+
			"server code that has authorized its caller and stamps internal origin for the one write "+
			"(a settings save). The resolver reads a row by name ahead of the environment, so who "+
			"writes a row decides what its name means on every node. This caller %s; use the settings "+
			"surface that owns the value, or ask a cluster owner",
		conceptName, holds)
}
