package memoryNodes

import (
	"slices"
	"strings"
	"testing"
)

func TestConceptServerWrittenDeclaration(t *testing.T) {
	for _, annotated := range []bool{false, true} {
		source := "concept receipt {\n value string\n}\n"
		if annotated {
			source = "@serverWritten\n" + source
		}
		c, err := buildConcept(t, source)
		if err != nil || c.ServerWritten != annotated {
			t.Fatalf("annotated=%v: concept=%+v, error=%v", annotated, c, err)
		}
	}
	for _, annotation := range []string{"@serverWritten(\"yes\")", "@serverWritten\n@serverWritten"} {
		_, err := buildConcept(t, annotation+"\nconcept receipt {\n value string\n}\n")
		if err == nil || !strings.Contains(err.Error(), "serverWritten") {
			t.Fatalf("malformed declaration %q accepted: %v", annotation, err)
		}
	}
}

// Beside the server's own code, a server-written kind may name who else writes
// its rows: the cluster owner, and the mutations a client reaches it through.
func TestConceptServerWrittenNamesItsOtherWriters(t *testing.T) {
	const body = "\nconcept receipt {\n value string\n}\n"
	for _, tc := range []struct {
		annotation   string
		through      []string
		clusterOwner bool
	}{
		{annotation: "@serverWritten"},
		{annotation: "@serverWritten(clusterOwner)", clusterOwner: true},
		{annotation: `@serverWritten(through="renameMyReceipt")`, through: []string{"renameMyReceipt"}},
		{annotation: `@serverWritten(through="renameMyReceipt, addReceipt", clusterOwner)`, through: []string{"renameMyReceipt", "addReceipt"}, clusterOwner: true},
	} {
		c, err := buildConcept(t, tc.annotation+body)
		if err != nil {
			t.Fatalf("%s: %v", tc.annotation, err)
		}
		if !c.ServerWritten || c.ClusterOwnerWritten != tc.clusterOwner || !slices.Equal(c.WrittenThrough, tc.through) {
			t.Errorf("%s declares serverWritten=%v clusterOwner=%v through=%v", tc.annotation, c.ServerWritten, c.ClusterOwnerWritten, c.WrittenThrough)
		}
	}
	for annotation, names := range map[string]string{
		`@serverWritten(through="")`:                                 "through",
		`@serverWritten(through="renameMyReceipt,")`:                 "through",
		`@serverWritten(through="identity.renameMyReceipt")`:         "identity.renameMyReceipt",
		`@serverWritten(through="renameMyReceipt(id: 1)")`:           "renameMyReceipt(id: 1)",
		`@serverWritten(through="renameMyReceipt, renameMyReceipt")`: "renameMyReceipt",
		`@serverWritten(through)`:                                    "through",
		`@serverWritten(clusterOwner="yes")`:                         "clusterOwner",
		`@serverWritten(owner="createdBy")`:                          "owner",
	} {
		_, err := buildConcept(t, annotation+body)
		if err == nil || !strings.Contains(err.Error(), names) {
			t.Errorf("%s: got %v, want a refusal naming %s", annotation, err, names)
		}
	}
}
