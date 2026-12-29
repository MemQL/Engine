package memql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// rowauthz_pii_unbound_test.go -- unbound-read PII admission.
//
// A bundle may bring a concept of people that declares @pii fields and no
// `@rowAuthz` tier. An undeclared concept is admitted unconditionally, so a
// generic keyset browse over it, which any client may issue, would return
// every person's row -- the @pii fields included -- to any authenticated
// caller whatever their role.
//
// A `reader` must not read another person's row through the GENERIC browse,
// not only through the named reads. The rest of this file exists so that
// rule cannot hold for the wrong reason -- a browse that is accidentally
// bound, a gate that also breaks the named reads, or a cache that serves an
// admin's result to a reader.

// loadConcepts makes the unified concept registry available. Every test
// here resolves @pii and @rowAuthz off the LOADED concept rather than a
// hand-built fixture, so a change to the .memql source moves the tests.
func loadConcepts(t *testing.T) {
	t.Helper()
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
}

// piiConcept is the concept of loadGuests.
const piiConcept = "v1:guests:guest"

// loadGuests loads the concepts of a node whose operator mounted a bundle: a
// concept of people with @pii fields that does not say who reads it. Every
// concept of the engine's own tree does (TestPIIBearingConceptPopulation).
func loadGuests(t *testing.T) {
	t.Helper()
	loadConcepts(t)
	before := memorynodes.All()
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	mountBundle(t, "guests", map[string]string{"concepts.memql": `/// Somebody who is expected, with how to reach them.
@belongsTo(cluster)
concept guest {
  active        bool
  displayName   string!  @pii
  primaryEmail  string!  @pii
  role          string
}
`})
	loadConcepts(t)
	c, err := memorynodes.Get(piiConcept)
	if err != nil || c == nil {
		t.Fatalf("the bundle's concept %s is not loaded: %v", piiConcept, err)
	}
	if c.RowAuthz != nil || len(c.PIIFields()) == 0 {
		t.Fatalf("%s is here to declare @pii fields and no tier; it declares %v and %v", piiConcept, c.PIIFields(), c.RowAuthz)
	}
}

func piiActorCtx(userId string, role auth.Role) context.Context {
	return auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: userId,
		Role:   role,
	})
}

// THE ACCEPTANCE TEST.
//
// A reader, through the GENERIC browse, must not receive another user's
// row. Asserted against rowAuthzAdmits -- the row gate the unbound path
// actually runs -- rather than against a hand-rolled predicate.
func TestReaderCannotBrowseAnotherUsersRow(t *testing.T) {
	loadGuests(t)
	id, payload := userRow(t, piiConcept+":person-a")

	ctx := unboundCtx(piiActorCtx("person-b", auth.RoleReader))

	if got := rowAuthzAdmits(ctx, piiConcept, id, payload); got != rowAuthzDeny {
		t.Fatalf(`a reader was admitted another user's %s row through the GENERIC browse.

  row:      %s
  caller:   person-b (role=reader)
  verdict:  %v, wanted rowAuthzDeny

A browse sends a RAW query string, so it carries no declared binding,
filter injection resolves nothing for it, and the row gate is the ONLY
enforcement it gets. It projects no shape either: what comes back is the
full payload, including every @pii field.`, piiConcept, id, got)
	}
}

// The subject still reads their OWN row. A gate that denied this would
// break every self-service read.
func TestSubjectCanBrowseTheirOwnRow(t *testing.T) {
	loadGuests(t)
	id, payload := userRow(t, piiConcept+":person-a")

	ctx := unboundCtx(piiActorCtx("person-a", auth.RoleReader))

	if got := rowAuthzAdmits(ctx, piiConcept, id, payload); got != rowAuthzAdmit {
		t.Fatalf("the subject was refused their own %s row: %v, wanted rowAuthzAdmit", piiConcept, got)
	}
}

// The subject match survives the canonical-vs-bare id split.
//
// A stored id is canonical (`v1:guests:guest:person-a`) while the actor
// envelope carries the BARE `person-a`. A raw `==` is false for every row.
// This gate delegates to sameRowAuthzOwner for that reason; the test pins
// the delegation.
func TestSubjectMatchNormalizesIdSpelling(t *testing.T) {
	loadGuests(t)
	_, payload := userRow(t, "")

	for _, tc := range []struct{ name, rowId, caller string }{
		{"canonical row, bare caller", piiConcept + ":person-a", "person-a"},
		{"canonical row, canonical caller", piiConcept + ":person-a", "v1:identity:user:person-a"},
		{"bare row, bare caller", "person-a", "person-a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := unboundCtx(piiActorCtx(tc.caller, auth.RoleReader))
			if got := rowAuthzAdmits(ctx, piiConcept, tc.rowId, payload); got != rowAuthzAdmit {
				t.Fatalf("subject refused their own row (row=%q caller=%q): %v",
					tc.rowId, tc.caller, got)
			}
		})
	}
}

// Owner and admin keep the cross-user read: whoever runs the node looks
// after what its bundles hold.
func TestOwnerAndAdminCanBrowseAnyUserRow(t *testing.T) {
	authtest.RolesDecide(t)
	loadGuests(t)
	id, payload := userRow(t, piiConcept+":person-a")

	for _, role := range []auth.Role{auth.RoleOwner, auth.RoleAdmin} {
		t.Run(string(role), func(t *testing.T) {
			ctx := unboundCtx(piiActorCtx("operator", role))
			if got := rowAuthzAdmits(ctx, piiConcept, id, payload); got != rowAuthzAdmit {
				t.Fatalf("role %q was refused another person's row on the generic browse: %v", role, got)
			}
		})
	}
}

// Every role beside the owner/admin pair is denied, not just reader.
// `developer` is the interesting one: it is engineering power, ranks above
// admin, and is still not on the PII read.
func TestNonAdminRolesAreAllDeniedAnotherUsersRow(t *testing.T) {
	loadGuests(t)
	id, payload := userRow(t, piiConcept+":person-a")

	for _, role := range []auth.Role{auth.RoleDeveloper, auth.RoleWriter, auth.RoleReader} {
		t.Run(string(role), func(t *testing.T) {
			ctx := unboundCtx(piiActorCtx("person-b", role))
			if got := rowAuthzAdmits(ctx, piiConcept, id, payload); got != rowAuthzDeny {
				t.Fatalf("role %q was admitted another user's row on the generic browse: %v, "+
					"wanted rowAuthzDeny", role, got)
			}
		})
	}
}

// An unauthenticated caller gets nothing. The row gate's ambient rule
// (a missing AccessContext DENIES) has to hold here too -- an anonymous
// browse is the worst case, not an exempt one.
func TestAnonymousCallerIsDeniedPIIRows(t *testing.T) {
	loadGuests(t)
	id, payload := userRow(t, piiConcept+":person-a")

	ctx := unboundCtx(context.Background())
	if got := rowAuthzAdmits(ctx, piiConcept, id, payload); got != rowAuthzDeny {
		t.Fatalf("an anonymous caller was admitted a %s row on the generic browse: %v", piiConcept, got)
	}
}

// A BOUND read is untouched.
//
// This is the property that lets the gate exist at all. A query that
// answers with a person's name is how one name reaches another. It is a
// named construct, so it carries a binding, and this gate must have no
// opinion about it.
func TestBoundReadsAreUnaffected(t *testing.T) {
	loadGuests(t)
	id, payload := userRow(t, piiConcept+":person-a")

	ctx := boundCtx(piiActorCtx("person-b", auth.RoleReader), piiConcept)
	if got := rowAuthzAdmits(ctx, piiConcept, id, payload); got != rowAuthzAdmit {
		t.Fatalf(`a BOUND read of another user's row was denied: %v.

The gate is scoped to unbound (raw-query) reads on purpose. A bound read
went through a named construct with a filter and a shape chosen by an
author; re-deciding it here would be a second authorization opinion
competing with the first.`, got)
	}
}

// An UNSTAMPED context is not treated as unbound.
//
// Nothing stamps outside the engine's plan seam, so an unstamped context
// is a read that never came through it -- graph expansion re-entering the
// gate, or an in-process caller. Treating those as unbound would apply a
// rule about the client browse to reads that are not it.
func TestUnstampedContextIsNotTreatedAsUnbound(t *testing.T) {
	loadGuests(t)
	id, payload := userRow(t, piiConcept+":person-a")

	ctx := piiActorCtx("person-b", auth.RoleReader) // deliberately not stamped
	if got := rowAuthzAdmits(ctx, piiConcept, id, payload); got != rowAuthzAdmit {
		t.Fatalf("an unstamped context was treated as unbound: %v", got)
	}
}

// Trusted server-side Go passes, mirroring clause 1 of
// rowAuthzWriteEscape: it stamps internal origin from an allow-listed
// package.
func TestInternalOriginIsNotGated(t *testing.T) {
	loadGuests(t)
	id, payload := userRow(t, piiConcept+":person-a")

	ctx := unboundCtx(auth.ContextWithInternalOrigin(piiActorCtx("person-b", auth.RoleReader)))
	if got := rowAuthzAdmits(ctx, piiConcept, id, payload); got != rowAuthzAdmit {
		t.Fatalf("internal origin was gated on the unbound read path: %v", got)
	}
}

// A concept with NO @pii fields is untouched on the unbound path.
// The gate is keyed off the annotation, not off a concept allow-list, so
// browsing an ordinary concept must behave exactly as before.
func TestNonPIIConceptIsUnaffectedOnUnboundReads(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	mountCatalogKinds(t)

	const plain = catalogCategory
	c, err := memorynodes.Get(plain)
	if err != nil || c == nil {
		t.Fatalf("fixture concept %s not loaded", plain)
	}
	if len(c.PIIFields()) != 0 {
		t.Fatalf("fixture %s now declares @pii fields (%v) -- pick a different plain concept",
			plain, c.PIIFields())
	}

	ctx := unboundCtx(piiActorCtx("person-b", auth.RoleReader))
	if got := rowAuthzAdmits(ctx, plain, plain+":n1", []byte(`{"name":"node-1"}`)); got != rowAuthzAdmit {
		t.Fatalf("a non-PII concept was gated on the unbound read path: %v", got)
	}
}

// A DECLARED tier wins outright; this gate never fires for one.
//
// A declaration is a deliberate authorization statement. If a concept
// ever declares BOTH a tier and @pii fields, the tier decides -- one
// authorization opinion per concept.
func TestDeclaredTierTakesPrecedence(t *testing.T) {
	withDeclaredTierConcepts(t)
	loadConcepts(t)

	// The fixture's owned concept declares @rowAuthz(owner="ownerUserId")
	// and no @pii. The owner tier must still be what answers, on the
	// unbound path too.
	payload := []byte(`{"ownerUserId":"person-a"}`)
	ctx := unboundCtx(piiActorCtx("person-a", auth.RoleReader))
	if got := rowAuthzAdmits(ctx, declaredOwnedConcept, declaredOwnedConcept+":n1", payload); got != rowAuthzAdmit {
		t.Fatalf("the declared owner tier did not admit the owner on an unbound read: %v", got)
	}
	ctxOther := unboundCtx(piiActorCtx("person-b", auth.RoleReader))
	if got := rowAuthzAdmits(ctxOther, declaredOwnedConcept, declaredOwnedConcept+":n1", payload); got != rowAuthzDeny {
		t.Fatalf("the declared owner tier did not deny a non-owner on an unbound read: %v", got)
	}
}

// THE POPULATION, pinned.
//
// Every concept in the tree that declares a @pii field is listed here, and
// each states who reads it. Its tier decides then, on every read, and this
// gate never fires for it (TestDeclaredTierTakesPrecedence). Because the
// answer is asked of the declaration, a concept that grows a @pii field is
// asked the moment it does.
//
// This test fails when that population changes, which is the signal to
// re-ask the question for the newcomer rather than to edit the constant.
func TestPIIBearingConceptPopulation(t *testing.T) {
	loadConcepts(t)

	// Each entry is an ANSWERED question, not a suppression.
	//
	// v1:identity:user DECLARES @rowAuthz(owner="id", gatedQueries): a person
	// reads their own row, and everything about another person is asked with a
	// query that states who may call it.
	//
	// v1:identity:account DECLARES @rowAuthz(owner="ownerUserId"): the engine
	// ANDs the owner predicate into every read of it.
	want := map[string]bool{
		"v1:identity:user":    true,
		"v1:identity:account": true,
	}

	got := map[string][]string{}
	for name, c := range memorynodes.All() {
		if c == nil {
			continue
		}
		if fields := c.PIIFields(); len(fields) > 0 {
			got[name] = fields
		}
	}

	for id, fields := range got {
		if !want[id] {
			t.Errorf(`%s now declares @pii fields %v and is NOT accounted for here.

Read what its @rowAuthz says with those fields in mind, then add it here: who is
shown a row is shown each of them.`,
				id, fields)
		}
		if c, err := memorynodes.Get(id); err != nil || c.RowAuthz == nil || c.RowAuthz.Tier == langparser.RowAuthzPublic {
			t.Errorf("%s holds personal data (%v) and its @rowAuthz holds nobody back: declare whose the rows are, "+
				"or who may read them", id, fields)
		}
	}
	for id := range want {
		if _, ok := got[id]; !ok {
			t.Errorf("%s declares no @pii field. If its PII was removed, drop it from this "+
				"test, and re-read what its declaration in dsl/identity/concepts.memql says "+
				"guards its rows.", id)
		}
	}
}

// The fields of a person that tell others who they are and how to reach them
// are declared @pii. The hard-delete scrub erases by the same annotation. If
// the set shrinks silently, the next reader cannot tell what was protected.
func TestUserPIIFieldsAreDeclared(t *testing.T) {
	loadConcepts(t)

	const user = "v1:identity:user"
	c, err := memorynodes.Get(user)
	if err != nil || c == nil {
		t.Fatalf("concept %q is not loaded: %v", user, err)
	}
	have := map[string]bool{}
	for _, f := range c.PIIFields() {
		have[f] = true
	}
	for _, want := range []string{"displayName", "firstName", "lastName", "primaryEmail"} {
		if !have[want] {
			t.Errorf("%s.%s is not @pii, and it says who somebody is", user, want)
		}
	}
}

// A PERSON'S OWN ROW, AND NOBODY ELSE'S, on the generic browse of the people
// of the node. The tier of v1:identity:user decides it, so no role is let in
// for running the node: an administrator asks about others with a query that
// states who may call it, and those rows come back.
func TestAGenericBrowseOfPeopleAnswersTheCallerAlone(t *testing.T) {
	loadConcepts(t)
	const user = "v1:identity:user"
	id, payload := userRow(t, user+":person-a")

	for _, role := range []auth.Role{auth.RoleOwner, auth.RoleDeveloper, auth.RoleAdmin, auth.RoleWriter, auth.RoleReader} {
		t.Run(string(role), func(t *testing.T) {
			if got := rowAuthzAdmits(unboundCtx(piiActorCtx("person-b", role)), user, id, payload); got != rowAuthzDeny {
				t.Errorf("another person's row: %v, wanted rowAuthzDeny", got)
			}
			if got := rowAuthzAdmits(unboundCtx(piiActorCtx("person-a", role)), user, id, payload); got != rowAuthzAdmit {
				t.Errorf("one's own row: %v, wanted rowAuthzAdmit", got)
			}
			if got := rowAuthzAdmits(contextWithGatedRead(piiActorCtx("person-b", role), user), user, id, payload); got != rowAuthzAdmit {
				t.Errorf("another person's row, from a query that states who may call it: %v, wanted rowAuthzAdmit", got)
			}
		})
	}
	if got := rowAuthzAdmits(unboundCtx(context.Background()), user, id, payload); got != rowAuthzDeny {
		t.Errorf("a caller with no identity: %v, wanted rowAuthzDeny", got)
	}
}

// The generic browse really is UNBOUND.
//
// Everything above rests on it. If the generic browse's query string ever
// resolved a declared binding, the gate would silently stop applying and
// every test here would still pass. Parse the exact string a client sends
// and assert the plan carries no binding.
func TestGenericBrowseIsStamped(t *testing.T) {
	loadGuests(t)

	e := &MemQLEngine{initialized: true, functions: newFunctionRegistry()}

	// The string a generic browse sends.
	const browse = `sort(paginate(concept==` + piiConcept + `, 200), "createdAt", "asc")`

	plan, err := e.parseWithFunctions(browse, e.functions)
	if err != nil {
		t.Fatalf("parse the generic browse string: %v", err)
	}
	if strings.TrimSpace(plan.BoundConcept) != "" {
		t.Fatalf(`the generic browse resolves a declared binding (%q).

If that is deliberate, this gate does not apply to it -- filter
injection does, and enforceRowAuthzOnPlan would AND the concept's tier
into the browse instead. Re-derive which mechanism guards the browse
before assuming it is guarded.`, plan.BoundConcept)
	}
	if !planIsUnbound(plan) {
		t.Fatal("planIsUnbound disagrees with plan.BoundConcept; the cache key and the row gate " +
			"would then disagree about which reads are unbound")
	}
}

// The cache cannot serve one caller's browse page to another.
//
// The row gate drops rows per caller, so an unbound read is
// actor-dependent. Of the cache-key conditions its boundness alone says so
// here: an unbound plan never sets RowAuthzInjected, the raw browse string
// references no actor, and the concept declares no tier. Without it an
// admin's full list of people would be cached and handed to the next reader.
func TestUnboundPlansAreActorKeyedInTheCache(t *testing.T) {
	loadGuests(t)

	e := &MemQLEngine{initialized: true, functions: newFunctionRegistry()}
	const browse = `sort(paginate(concept==` + piiConcept + `, 200), "createdAt", "asc")`

	plan, err := e.parseWithFunctions(browse, e.functions)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	admin := keyOf(e, piiActorCtx("operator", auth.RoleAdmin), plan)
	reader := keyOf(e, piiActorCtx("bob", auth.RoleReader), plan)

	if admin == reader {
		t.Fatalf(`the generic browse produces ONE cache signature for an admin and a reader:

  %q

The row gate drops rows per caller, so the cached result is the FIRST
caller's view. An admin's browse would populate the entry and a reader
would then be served every person's row from cache, past the gate.`, admin)
	}
	if !strings.Contains(admin, "actor:operator|") {
		t.Fatalf("unbound plan signature is not actor-keyed: %q", admin)
	}
}

// userRow builds a stored row about a person for the row gate.
func userRow(t *testing.T, id string) (string, []byte) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"displayName":  "Person A",
		"primaryEmail": "person-a@example.com",
		"role":         "reader",
		"active":       true,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return id, payload
}

// unboundCtx is a read that resolved NO declared concept binding -- what
// the engine stamps for a raw client-supplied query string.
func unboundCtx(ctx context.Context) context.Context {
	return contextWithRowAuthzBinding(ctx, "")
}

// boundCtx is a read through a named construct bound to conceptName.
func boundCtx(ctx context.Context, conceptName string) context.Context {
	return contextWithRowAuthzBinding(ctx, conceptName)
}
