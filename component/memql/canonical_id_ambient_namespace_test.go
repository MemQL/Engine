package memql

import (
	"strings"
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// canonical_id_ambient_namespace_test.go
//
// `canonicalId(value, <concept>)` resolves its concept argument against
// file-top `use` imports, or ambiently when the concept is same-domain.
// Same-domain means the namespace the concept assembles under, not the
// containing DIRECTORY. A test against the directory:
//
//	strings.Contains(id, ":"+domain+":")
//
// never matches for a pack whose directory differs from its namespace. A pack
// in `deployment/` pinned to the namespace `cluster` assembles its concepts to
// `v1:cluster:deployment` while the directory is `deployment`, and the loader
// would answer:
//
//	canonicalId: concept "deployment" is neither imported nor a same-domain concept
//
// about a concept declared in that very domain. Namespace remapping is a
// supported feature -- a directory need not dictate the canonical id -- so
// this is not an exotic shape.
//
// # Why the directory test is unsatisfiable
//
// No spelling would work. The error asks for an import; the same-domain import
// it asks for is the one the same-domain-use gate strips. The ambient rule and
// the gate must agree about what "same domain" means for a remapped pack, or
// the loader says "not same-domain, import it" while the gate says "that is a
// same-domain import, remove it".
//
// # The rule
//
// The ambient check asks whether the file's domain could have DECLARED the
// concept (see idIsInDomainAmbientScope). An AMBIGUOUS name still needs an
// import unless one of the domain's own namespaces declares it, because two
// concepts sharing a trailing segment is exactly what the import discipline
// protects against.

// remappedPackResolver models a pack whose DIRECTORY differs from its
// namespace: files live in `zdeploy/`, concepts assemble under `zcluster`.
// Built by construction rather than by pointing at a real pack, so the
// coverage does not depend on any one pack continuing to exist.
//
// The registry below holds a SINGLE concept, so every assertion that resolves
// through it would pass under a uniqueness rule too: none of them
// distinguishes "the ambient rule is namespace-aware" from "the ambient rule
// is uniqueness-based", and a flat (non-remapped) fixture would pass them
// identically. The two-concept fixture in
// canonical_id_declared_namespace_test.go is the one that tells them apart.
func remappedPackResolver(extra ...string) *ConceptResolver {
	all := map[string]*memoryNodes.Concept{
		"v1:zcluster:widget": {Name: "v1:zcluster:widget"},
	}
	for _, name := range extra {
		all[name] = &memoryNodes.Concept{Name: name}
	}
	registry := &memoryNodes.MemoryRegistry{}
	registry.ReplaceAll(all)
	return NewConceptResolver(registry)
}

// TestCanonicalId_AmbientResolvesInARemappedPack pins the remapped case.
//
// The file sits in `zdeploy/`; its concept assembles under `zcluster`. No
// import, and none should be needed.
func TestCanonicalId_AmbientResolvesInARemappedPack(t *testing.T) {
	// The ambient hint is the DECLARED namespace, so a synthetic fixture must
	// state it. The loader reads it from the domain's real namespace.pin,
	// which a made-up `zdeploy` has not got.
	got, err := remappedPackResolver().
		ResolveCanonicalIdConceptRefsInNamespace(`canonicalId(args.x, widget)`, "zdeploy", "zcluster")
	if err != nil {
		t.Fatalf("canonicalId did not resolve ambiently in a namespace-remapped pack.\n"+
			"The concept is declared in this file's own domain; an ambient check that compares the "+
			"assembled id against the DIRECTORY (\"zdeploy\") rather than the namespace it "+
			"actually assembles under (\"zcluster\") never matches, and the import the loader "+
			"then asks for is one the same-domain-use gate strips.\n  error: %v", err)
	}
	if !strings.Contains(got, `canonicalId(args.x, "v1:zcluster:widget")`) {
		t.Errorf("ambient resolution produced the wrong canonical id.\n  got: %s", got)
	}
}

// TestCanonicalId_AmbientAndSameDomainGateAgree checks the ambient rule and the
// same-domain-use gate do not contradict: for any file, exactly one of
// "ambient works" and "an import is required" should be true, and the gate must
// permit whichever it is. If BOTH were false for a remapped pack, ambient would
// fail and the import that would work would be the one the gate strips.
//
// Asserted as the conjunction rather than as two separate facts, because the
// conjunction is what gives a file a working spelling.
func TestCanonicalId_AmbientAndSameDomainGateAgree(t *testing.T) {
	const domain = "zdeploy"

	// 1. Ambient resolution works, so no import is needed.
	if _, err := remappedPackResolver().
		ResolveCanonicalIdConceptRefsInNamespace(`canonicalId(args.x, widget)`, domain, "zcluster"); err != nil {
		t.Fatalf("ambient resolution fails, so an import IS required here: %v", err)
	}

	// 2. And the same-domain import is stripped by the gate -- which is only
	//    consistent BECAUSE ambient works. If the rewrite stopped stripping it,
	//    the two rules would have drifted apart in the other direction.
	src := []byte("use zdeploy.concepts.{ widget }\n\nmutation widget doThing {\n  insert {\n    id: args.x\n  }\n}\n")
	rewritten, err := languageParser.RewriteSameDomainUse(domain, src)
	if err != nil {
		t.Fatalf("RewriteSameDomainUse: %v", err)
	}
	if string(rewritten) == string(src) {
		t.Errorf("the same-domain-use gate does not strip `use %s.concepts.{ widget }`.\n"+
			"The ambient rule and the gate must agree: ambient resolution works for this file, "+
			"so the import is redundant and the gate should remove it. Two rules that both "+
			"accept it are the mirror of two rules that both refuse.", domain)
	}
}

// TestCanonicalId_AmbiguousNameStillRequiresAnImport is the over-widening guard.
//
// Deleting the ambient check entirely would also let a remapped pack resolve,
// and that would be worse: two concepts sharing a trailing segment across
// namespaces is exactly the collision the import discipline protects against,
// and binding one of them by whichever the hint happened to favour is a silent
// wrong answer.
func TestCanonicalId_AmbiguousNameStillRequiresAnImport(t *testing.T) {
	r := remappedPackResolver("v1:zother:widget")

	// From a domain that is neither namespace: ambiguous, no directory match,
	// so an import is required.
	// From a namespace that is NEITHER of the declaring ones: no match, so an
	// import is required. Under the declared-namespace rule what makes this
	// refuse is that no candidate carries `zsomewhere`, not that the bare name
	// is ambiguous -- the ambiguity is what stops the DIRECTORY from rescuing
	// it.
	_, err := r.ResolveCanonicalIdConceptRefsInNamespace(`canonicalId(args.x, widget)`, "zdeploy", "zsomewhere")
	if err == nil {
		t.Error("an AMBIGUOUS concept name resolved ambiently. `widget` is declared under both " +
			"zcluster and zother, so nothing in the file says which is meant -- this must still " +
			"demand an explicit import.")
	}

	// From the directory that DOES name one of the namespaces, the ambient
	// same-domain rule still applies.
	got, derr := r.ResolveCanonicalIdConceptRefsInNamespace(`canonicalId(args.x, widget)`, "zother", "zother")
	if derr != nil {
		t.Fatalf("a directory that names the concept's own namespace must still resolve "+
			"ambiently even when the bare name is ambiguous elsewhere: %v", derr)
	}
	if !strings.Contains(got, `"v1:zother:widget"`) {
		t.Errorf("same-domain disambiguation picked the wrong concept.\n  got: %s", got)
	}
}

// TestCanonicalId_CrossDomainNameRequiresAnImport pins the other half of the
// import discipline: a concept from another namespace is not in ambient scope,
// whether or not it happens to be unique.
//
// Uniqueness is the condition boot itself uses for signature binding, so
// binding a unique cross-domain name ambiently would be consistent with boot.
// That argument is real but is outweighed by blast radius: `canonicalId`
// DERIVES ROW IDS, and the import discipline exists so a cross-domain
// reference has to be written down. A bundle author writing
// `canonicalId(x, user)` meaning their own `user` should get a loud failure,
// not a silent bind to the engine's -- and under MEMQL_DSL_PATH that author is
// in a different repository.
func TestCanonicalId_CrossDomainNameRequiresAnImport(t *testing.T) {
	r := remappedPackResolver()

	// A file whose declared namespace is not the concept's: no ambient scope.
	if _, err := r.ResolveCanonicalIdConceptRefsInNamespace(
		`canonicalId(args.x, widget)`, "somewhereElse", "somewhereElse"); err == nil {
		t.Fatal("a concept declared only in a FOREIGN namespace bound ambiently with no import. " +
			"Uniqueness is not the rule: canonicalId derives row ids, so a " +
			"silent cross-namespace bind is a data defect, and the import discipline exists " +
			"to force the reference to be written down.")
	}

	// The explicit import remains the working spelling.
	got, err := r.ResolveCanonicalIdConceptRefsInNamespace(
		"use zcluster.concepts.{ widget }\ncanonicalId(args.x, widget)", "somewhereElse", "somewhereElse")
	if err != nil {
		t.Fatalf("the explicit cross-namespace import must still work: %v", err)
	}
	if !strings.Contains(got, `"v1:zcluster:widget"`) {
		t.Errorf("wrong canonical id for the imported name.\n  got: %s", got)
	}
}
