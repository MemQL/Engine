package parser

import (
	"strings"
	"testing"
)

// gatedQueries is the one word that is both: beside an owner it is an argument
// of the owned tier, and alone it is a tier, whose rows no caller is answered
// for who they are.
func TestParseRowAuthzGatedQueries(t *testing.T) {
	for _, tc := range []struct {
		line string
		want RowAuthzDecl
	}{
		{`@rowAuthz(gatedQueries)`, RowAuthzDecl{Tier: RowAuthzGatedQueries}},
		{`@rowAuthz(owner="userId", gatedQueries)`, RowAuthzDecl{Tier: RowAuthzOwned, Owner: "userId", GatedQueries: true}},
		{`@rowAuthz(gatedQueries, owner="userId")`, RowAuthzDecl{Tier: RowAuthzOwned, Owner: "userId", GatedQueries: true}},
		{`@rowAuthz(owner="userId", account="accountId", rankFloor="admin", gatedQueries, clusterOwner)`,
			RowAuthzDecl{Tier: RowAuthzOwned, Owner: "userId", Account: "accountId", RankFloor: "admin", GatedQueries: true, ClusterOwnerBypass: true}},
	} {
		got, err := ParseRowAuthz(rowAuthzAttr(t, tc.line))
		if err != nil {
			t.Fatalf("ParseRowAuthz(%s) error = %v", tc.line, err)
		}
		if *got != tc.want {
			t.Errorf("ParseRowAuthz(%s) = %+v, want %+v", tc.line, *got, tc.want)
		}
		if !got.AdmitsGatedQueries() {
			t.Errorf("%s does not admit a gated query", tc.line)
		}
		rendered, err := FormatRowAuthz(*got)
		if err != nil {
			t.Fatalf("FormatRowAuthz(%+v) error = %v", *got, err)
		}
		back, err := ParseRowAuthz(rowAuthzAttr(t, rendered))
		if err != nil || *back != *got {
			t.Errorf("round trip: %+v -> %s -> %+v (%v)", *got, rendered, back, err)
		}
	}

	for _, d := range []*RowAuthzDecl{nil, {Tier: RowAuthzPublic}, {Tier: RowAuthzClusterOwner}, {Tier: RowAuthzOwned, Owner: "userId"}, {Tier: RowAuthzGranted, Spec: "s"}} {
		if d.AdmitsGatedQueries() {
			t.Errorf("%+v admits a gated query it does not declare", d)
		}
	}
}

func TestRowAuthzGatedQueriesRefusals(t *testing.T) {
	for _, tc := range []struct{ line, wantNames string }{
		{`@rowAuthz(gatedQueries="yes")`, "takes no value"},
		{`@rowAuthz(owner="userId", gatedQueries="yes")`, "takes no value"},
		// Two tiers in one list, whichever they are.
		{`@rowAuthz(public, gatedQueries)`, "exactly one tier"},
		{`@rowAuthz(clusterOwner, gatedQueries)`, "exactly one tier"},
		{`@rowAuthz(via="spaceMember", gatedQueries)`, "exactly one tier"},
	} {
		decl, err := ParseRowAuthz(rowAuthzAttr(t, tc.line))
		if err == nil {
			t.Errorf("ParseRowAuthz(%s): want a refusal, got %+v", tc.line, decl)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantNames) {
			t.Errorf("ParseRowAuthz(%s) error = %q, want it to say %q", tc.line, err, tc.wantNames)
		}
	}
	for _, d := range []RowAuthzDecl{
		{Tier: RowAuthzPublic, GatedQueries: true},
		{Tier: RowAuthzClusterOwner, GatedQueries: true},
		{Tier: RowAuthzGranted, Spec: "spaceMember", GatedQueries: true},
		{Tier: RowAuthzGatedQueries, GatedQueries: true},
	} {
		if rendered, err := FormatRowAuthz(d); err == nil {
			t.Errorf("FormatRowAuthz(%+v) = %q, want a refusal", d, rendered)
		}
	}
}
