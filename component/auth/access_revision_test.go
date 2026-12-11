package auth

import (
	"regexp"
	"testing"
)

// access_revision_test.go -- what moves a person's access revision and what
// does not.

func held(verb, resource string) Decision {
	return Decision{Verb: verb, Resource: resource, Held: true, Source: SourceRole, SourceId: "writer"}
}

func notHeld(verb, resource string) Decision {
	return Decision{Verb: verb, Resource: resource, Source: SourceRole, SourceId: "writer"}
}

func baseAccess() AccessFacts {
	return AccessFacts{
		Role:            RoleWriter,
		RevocationEpoch: 3,
		Decisions:       []Decision{held("read", "app:first"), held("execute", "app:first/use"), notHeld("read", "app:second")},
		InAccounts: map[string][]Decision{
			"acct-one": {held("read", "app:first"), held("update", "data"), notHeld("delete", "data")},
		},
	}
}

// THE SAME ACCESS, THE SAME REVISION. Two reads of an unchanged person give
// the same answer, whatever order the resolver listed its pairs in and
// whatever it said about where an answer came from.
func TestTheSameAccessHasTheSameRevision(t *testing.T) {
	first := AccessRevision(baseAccess())
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(first) {
		t.Fatalf("revision %q is not 64 hex digits", first)
	}
	if again := AccessRevision(baseAccess()); again != first {
		t.Fatalf("an unchanged person read %q, then %q", first, again)
	}

	reordered := baseAccess()
	reordered.Decisions = []Decision{reordered.Decisions[2], reordered.Decisions[1], reordered.Decisions[0], reordered.Decisions[0]}
	reordered.Role = " Writer "
	if got := AccessRevision(reordered); got != first {
		t.Fatalf("the same pairs in another order, or the role in another case, moved the revision: %q, want %q", got, first)
	}

	provenance := baseAccess()
	provenance.Decisions[0].Source, provenance.Decisions[0].SourceId = SourceGroup, "group-one"
	if got := AccessRevision(provenance); got != first {
		t.Fatal("an answer now coming from a group instead of the role moved the revision, though access is the same")
	}

	refused := baseAccess()
	refused.Decisions = append(refused.Decisions, Decision{Verb: "delete", Resource: "app:first", Barred: true})
	refused.InAccounts["acct-two"] = []Decision{notHeld("read", "app:first")}
	if got := AccessRevision(refused); got != first {
		t.Fatal("a pair the person does not hold, or an organization where they hold nothing, moved the revision")
	}
}

// ANY CHANGE IN WHAT THE PERSON MAY DO MOVES IT: their role, their counter, a
// pair gained or lost, and the same in any organization.
func TestAChangeInAccessMovesTheRevision(t *testing.T) {
	base := AccessRevision(baseAccess())
	changes := map[string]func(*AccessFacts){
		"another role":     func(a *AccessFacts) { a.Role = RoleAdmin },
		"a raised counter": func(a *AccessFacts) { a.RevocationEpoch++ },
		"a pair gained":    func(a *AccessFacts) { a.Decisions[2].Held = true },
		"a pair lost":      func(a *AccessFacts) { a.Decisions[1].Held = false },
		"a pair gained in an organization": func(a *AccessFacts) {
			a.InAccounts["acct-one"] = append(a.InAccounts["acct-one"], held("create", "data"))
		},
		"a pair lost in an organization": func(a *AccessFacts) { a.InAccounts["acct-one"][1].Held = false },
		"a new organization": func(a *AccessFacts) {
			a.InAccounts["acct-two"] = []Decision{held("read", "app:first")}
		},
		"the same pairs in another organization": func(a *AccessFacts) {
			a.InAccounts = map[string][]Decision{"acct-two": a.InAccounts["acct-one"]}
		},
		"an organization's pairs held across the instance instead": func(a *AccessFacts) {
			a.InAccounts = nil
			a.Decisions = append(a.Decisions, held("read", "app:first"), held("update", "data"))
		},
		"no organization": func(a *AccessFacts) { a.InAccounts = nil },
	}
	seen := map[string]string{base: "the base"}
	for name, change := range changes {
		facts := baseAccess()
		change(&facts)
		got := AccessRevision(facts)
		if earlier, dup := seen[got]; dup {
			t.Errorf("%s gave the same revision as %s", name, earlier)
		}
		seen[got] = name
	}
}

// A PAIR'S PARTS CANNOT RUN TOGETHER. Each verb, resource and account is a
// field of its own in what is hashed, so no split of the same characters into
// other fields gives the same revision.
func TestTheFieldsOfAPairDoNotRunTogether(t *testing.T) {
	a := AccessFacts{Role: RoleWriter, Decisions: []Decision{held("read", "app:x y")}}
	b := AccessFacts{Role: RoleWriter, Decisions: []Decision{held("read app:x", "y")}}
	if AccessRevision(a) == AccessRevision(b) {
		t.Fatal("two different pairs that run together into the same text share a revision")
	}
	c := AccessFacts{Role: RoleWriter, InAccounts: map[string][]Decision{"acct": {held("read x", "data")}}}
	d := AccessFacts{Role: RoleWriter, InAccounts: map[string][]Decision{"acct read": {held("x", "data")}}}
	if AccessRevision(c) == AccessRevision(d) {
		t.Fatal("an account id and a verb ran together")
	}
}
