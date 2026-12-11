package memql

import (
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/language/tiers"
)

// TestImplicationReadsTheLoweredClusterOwnerGate: an edition-2026 filter lowers
// the cluster-owner gate -- a comparison that reads no row field -- to a plan
// constant carrying its expression rather than to a comparison on the actor
// path. The analyzer credits both spellings of the gate and nothing else:
// without that, every composite-tier query would read as undecidable, though
// each carries the tier's own term.
func TestImplicationReadsTheLoweredClusterOwnerGate(t *testing.T) {
	lower := func(src string) ExpressionNode {
		t.Helper()
		lam, err := languageParser.ParseV1Lambda(src)
		if err != nil {
			t.Fatalf("parse %s: %v", src, err)
		}
		ir, err := Lower(lam.Body, LowerEnv{Position: tiers.PositionQueryFilter, Param: lam.Params[0], Args: map[string]ArgType{}})
		if err != nil {
			t.Fatalf("lower %s: %v", src, err)
		}
		return ir
	}
	composite := &languageParser.RowAuthzDecl{Tier: languageParser.RowAuthzOwned, Owner: "ownerUserId", ClusterOwnerBypass: true}
	plainOwned := &languageParser.RowAuthzDecl{Tier: languageParser.RowAuthzOwned, Owner: "ownerUserId"}
	clusterOwner := &languageParser.RowAuthzDecl{Tier: languageParser.RowAuthzClusterOwner}

	for _, tc := range []struct {
		decl   *languageParser.RowAuthzDecl
		filter string
		want   implicationVerdict
	}{
		// The composite tier's own term, as every query over such a concept
		// spells it, and either of its arms alone.
		{composite, `row => row.status == "open" && (row.ownerUserId == actor.userId || actor.isClusterOwner == true)`, verdictImplied},
		{composite, `row => row.status == "open" && (actor.isClusterOwner == true || row.ownerUserId == actor.userId)`, verdictImplied},
		{composite, `row => row.status == "open" && actor.isClusterOwner == true`, verdictImplied},
		// Every spelling of the gate the comparison arm accepts.
		{clusterOwner, `row => actor.isClusterOwner`, verdictImplied},
		{clusterOwner, `row => true == actor.isClusterOwner`, verdictImplied},
		{clusterOwner, `row => actor.isClusterOwner != false`, verdictImplied},
		// A plain owned tier has no cluster-owner escape, so the gate does not
		// imply it -- and it is still a transparent conjunct, so the verdict
		// is would-narrow.
		{plainOwned, `row => row.status == "open" && actor.isClusterOwner == true`, verdictWouldNarrow},
		// Nothing but the gate is credited: another actor comparison is an
		// opaque plan constant, and a gate compared with false is not the gate.
		{clusterOwner, `row => actor.role == "admin"`, verdictUndecidable},
		{clusterOwner, `row => actor.isClusterOwner == false`, verdictUndecidable},
	} {
		got, reason := analyzeImplication(lower(tc.filter), tc.decl)
		if got != tc.want {
			t.Errorf("%s under %s: %s (%s), want %s", tc.filter, tc.decl.Tier, got, reason, tc.want)
		}
	}
}
