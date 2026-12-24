package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// renderArgsObject is the materializer's mutation-arg renderer.
// MemQL mutation calls require bare-identifier keys, not JSON-style
// quoted keys; the engine's mutation parser rejects quoted keys, and
// the materializer would log success with no rows landing. These tests
// pin the bare-key format + nested-block handling.

func TestRenderArgsObject_BareKeysScalarValues(t *testing.T) {
	got, err := renderArgsObject(map[string]any{
		"itemId":      "starter-user-abc",
		"name":        "Starter",
		"active":      true,
		"deleted":     false,
		"description": "Has a \"quote\" in it",
	})
	if err != nil {
		t.Fatalf("renderArgsObject: %v", err)
	}
	// Keys are sorted alphabetically for log-diff stability.
	want := `{active: true, deleted: false, description: "Has a \"quote\" in it", itemId: "starter-user-abc", name: "Starter"}`
	if got != want {
		t.Errorf("got:  %s\nwant: %s", got, want)
	}
}

func TestRenderArgsObject_NestedBlocks(t *testing.T) {
	got, err := renderArgsObject(map[string]any{
		"itemId": "item-sample",
		"settings": map[string]any{
			"visible":  true,
			"archived": false,
			"tags":     []any{"general", "featured"},
			"labels":   []any{},
		},
		"limits": map[string]any{
			"quota": map[string]any{
				"policyName": "standard",
				"ratio":      0.7,
				"maxCount":   int64(4000),
			},
		},
	})
	if err != nil {
		t.Fatalf("renderArgsObject: %v", err)
	}
	// Verify the key invariants rather than the whole string (sort
	// order pins it but the assertion is more readable this way).
	mustContain(t, got, `itemId: "item-sample"`)
	mustContain(t, got, `settings: {`)
	mustContain(t, got, `visible: true`)
	mustContain(t, got, `archived: false`)
	mustContain(t, got, `tags: ["general", "featured"]`)
	mustContain(t, got, `labels: []`)
	mustContain(t, got, `limits: {`)
	mustContain(t, got, `quota: {`)
	mustContain(t, got, `policyName: "standard"`)
	mustContain(t, got, `ratio: 0.7`)
	mustContain(t, got, `maxCount: 4000`)

	// Bare identifier keys ONLY -- no quoted keys allowed (json.Marshal
	// would produce `"itemId":`, which the mutation parser rejects).
	for _, badKey := range []string{`"itemId"`, `"settings"`, `"quota"`, `"policyName"`} {
		if strings.Contains(got, badKey) {
			t.Errorf("output contains JSON-style quoted key %q -- MemQL mutation parser rejects this:\n%s", badKey, got)
		}
	}
}

func TestRenderArgsObject_EmptyMap(t *testing.T) {
	got, err := renderArgsObject(map[string]any{})
	if err != nil {
		t.Fatalf("renderArgsObject: %v", err)
	}
	if got != "{}" {
		t.Errorf("empty map should render as `{}`, got %q", got)
	}
}

func TestRenderArgsObject_NilValue(t *testing.T) {
	got, err := renderArgsObject(map[string]any{
		"id":      "x",
		"missing": nil,
	})
	if err != nil {
		t.Fatalf("renderArgsObject: %v", err)
	}
	mustContain(t, got, "missing: null")
	mustContain(t, got, `id: "x"`)
}

func TestBuildArgsFromBody_PerUserStampsConceptIdAndOwner(t *testing.T) {
	body := seedBlock{
		fields: map[string]seedValue{
			"name": {kind: seedString, str: "Starter"},
			"kind": {kind: seedString, str: "starter"},
		},
	}
	body.keys = []string{"name", "kind"}

	args := buildArgsFromBody(body, "item", "starter-user-sample", "user-sample")

	// The synthetic id field uses the conceptName+Id convention.
	if args["itemId"] != "starter-user-sample" {
		t.Errorf("itemId = %v, want starter-user-sample", args["itemId"])
	}
	// ownerUserId is stamped from the user context.
	if args["ownerUserId"] != "user-sample" {
		t.Errorf("ownerUserId = %v, want user-sample", args["ownerUserId"])
	}
	// Body fields pass through by name.
	if args["name"] != "Starter" {
		t.Errorf("name = %v, want Starter", args["name"])
	}
	if args["kind"] != "starter" {
		t.Errorf("kind = %v, want starter", args["kind"])
	}
}

// TestDeterministicPerUserSeedId_MatchesDocumentedContract pins the
// materializer's documented contract: perUser seeds materialize at
// `<seedName>-<userId>`. A fresh UUID minted in `lookupOrMintPerUserId`
// when no prior row exists would make cluster boot produce N distinct
// rows per user (one per node racing the startup sweep).
func TestDeterministicPerUserSeedId_MatchesDocumentedContract(t *testing.T) {
	def := &SeedDefinition{
		Name:         "starter",
		UseNamespace: "catalog",
		UseConcept:   "item",
	}

	cases := []struct {
		name   string
		userId string
		want   string
	}{
		{
			name:   "canonical-prefixed userId (the form Execute returns)",
			userId: "v1:identity:user:395e4e72-3097-4371-b9be-18da56eb8d5a",
			want:   "starter-395e4e72-3097-4371-b9be-18da56eb8d5a",
		},
		{
			name:   "bare userId (some event payloads carry the shortId only)",
			userId: "395e4e72-3097-4371-b9be-18da56eb8d5a",
			want:   "starter-395e4e72-3097-4371-b9be-18da56eb8d5a",
		},
		{
			name:   "short alias used in adjacent existing tests",
			userId: "user-sample",
			want:   "starter-user-sample",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := deterministicPerUserSeedId(def, tc.userId)
			if got != tc.want {
				t.Errorf("deterministicPerUserSeedId = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDeterministicPerUserSeedId_ConvergesUnderConcurrentRacers
// asserts the load-bearing cluster-boot invariant: N callers
// running the deterministic-id path concurrently for the same
// (seed, user) pair all land on the SAME id. Without this, every
// node's startup sweep would write a separate row and the user would
// see N duplicates. The deterministic-id function itself is
// pure string manipulation so this is over-specified -- the test
// exists to keep random-id generation out of this path.
func TestDeterministicPerUserSeedId_ConvergesUnderConcurrentRacers(t *testing.T) {
	def := &SeedDefinition{
		Name:         "starter",
		UseNamespace: "catalog",
		UseConcept:   "item",
	}
	userId := "v1:identity:user:racer-test-user"

	const racers = 16
	out := make(chan string, racers)
	for i := 0; i < racers; i++ {
		go func() { out <- deterministicPerUserSeedId(def, userId) }()
	}

	want := "starter-racer-test-user"
	for i := 0; i < racers; i++ {
		got := <-out
		if got != want {
			t.Fatalf("racer %d: got %q, want %q", i, got, want)
		}
	}
}

func TestBuildArgsFromBody_GlobalUsesBodyIdNotOwner(t *testing.T) {
	body := seedBlock{
		fields: map[string]seedValue{
			"partitionType": {kind: seedString, str: "standard"},
			"displayName":   {kind: seedString, str: "Default"},
		},
	}
	body.keys = []string{"partitionType", "displayName"}

	// For @scope("global"), the materializer passes idVal from
	// body.fields["id"] and ownerUserId="" (no user context).
	args := buildArgsFromBody(body, "partition", "default", "")

	if args["partitionId"] != "default" {
		t.Errorf("partitionId = %v, want default", args["partitionId"])
	}
	if _, hasOwner := args["ownerUserId"]; hasOwner {
		t.Errorf("global seed must not stamp ownerUserId, got %v", args["ownerUserId"])
	}
}

// TestBuildPerUserDedupQuery_ParsesWithColonBearingUserId: the
// dedup-lookup query is built with the userId value
// (`v1:identity:user:<uuid>`, which carries colons) on a comparison RHS.
// Dropped onto the RHS unquoted, the embedded `:` trips the expression
// parser with "unexpected token after expression: \":\"" -- the dedup
// lookup would always error and the materializer would fall back to the
// deterministic id while logging a WARN on every user creation. This pins
// that the built query (a) quotes the colon-bearing id literal and (b)
// actually parses through the engine's parse path with no error and no
// fallback.
func TestBuildPerUserDedupQuery_ParsesWithColonBearingUserId(t *testing.T) {
	cases := []struct {
		name string
		def  *SeedDefinition
		user string
	}{
		{
			name: "starter seed, canonical v1:identity:user:<uuid>",
			def:  &SeedDefinition{Name: "starter", UseNamespace: "catalog", UseConcept: "item"},
			user: "v1:identity:user:807f4b13-1234-5678-9abc-def012345678",
		},
		{
			name: "sample seed, canonical v1:identity:user:<uuid>",
			def:  &SeedDefinition{Name: "sample", UseNamespace: "catalog", UseConcept: "item"},
			user: "v1:identity:user:395e4e72-3097-4371-b9be-18da56eb8d5a",
		},
		{
			name: "welcome seed, canonical v1:identity:user:<uuid>",
			def:  &SeedDefinition{Name: "welcome", UseNamespace: "catalog", UseConcept: "item"},
			user: "v1:identity:user:00000000-0000-0000-0000-000000000001",
		},
		{
			name: "extra-colon-bearing id stays robust",
			def:  &SeedDefinition{Name: "starter", UseNamespace: "catalog", UseConcept: "item"},
			user: "v1:identity:user:a:b:c:weird-but-colon-heavy",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := buildPerUserDedupQuery(tc.def, tc.user, "v1:"+tc.def.UseNamespace+":"+tc.def.UseConcept)

			// (a) The colon-bearing id literal is quoted, not bare.
			mustContain(t, q, `payload.ownerUserId=="`+tc.user+`"`)
			// The concept RHS is quoted too, so it can't trip the lexer
			// on any concept-id shape whose colon is followed by a
			// non-letter.
			mustContain(t, q, `concept=="v1:catalog:item"`)
			// provenance.name RHS is quoted too.
			mustContain(t, q, `provenance.name=="`+tc.def.Name+`"`)

			// (b) It parses through the engine's parse path with no
			// error -- i.e. the dedup lookup will not fall back.
			if _, err := parseViaLangparser(q); err != nil {
				t.Fatalf("dedup query failed to parse (would trigger fallback WARN): %v\nquery: %s", err, q)
			}
		})
	}
}

// TestBuildPerUserDedupQuery_AllSeedsExactStringsParse pins the EXACT
// built query string for each of three per-user seeds (starter / sample
// / welcome) and asserts every one parses through the same parser path
// the materializer's engine.Execute uses (parseViaLangparser). Every
// colon-bearing comparison RHS -- including the concept id -- is quoted,
// so no bare colon can leak into the expression grammar and surface as
// "unexpected token after expression: \":\"".
//
// The concept ids deliberately exercise the lexer's colon-folding
// edge: a bare RHS only parses when every concept-id segment starts
// with a letter (lexer.go scanIdentifier). The "digit-leading
// concept segment" case below would split a BARE RHS into stray `:`
// tokens -- it parses only because the RHS is quoted.
func TestBuildPerUserDedupQuery_AllSeedsExactStringsParse(t *testing.T) {
	const user = "v1:identity:user:807f4b13-1234-5678-9abc-def012345678"

	cases := []struct {
		name string
		def  *SeedDefinition
		want string
	}{
		{
			name: "starter",
			def:  &SeedDefinition{Name: "starter", UseNamespace: "catalog", UseConcept: "item"},
			want: `concept=="v1:catalog:item" && payload.ownerUserId=="` + user + `" && provenance.name=="starter"`,
		},
		{
			name: "sample",
			def:  &SeedDefinition{Name: "sample", UseNamespace: "catalog", UseConcept: "item"},
			want: `concept=="v1:catalog:item" && payload.ownerUserId=="` + user + `" && provenance.name=="sample"`,
		},
		{
			name: "welcome",
			def:  &SeedDefinition{Name: "welcome", UseNamespace: "catalog", UseConcept: "item"},
			want: `concept=="v1:catalog:item" && payload.ownerUserId=="` + user + `" && provenance.name=="welcome"`,
		},
		{
			// Defensive: a concept id with a colon followed by a NON-letter
			// (a digit-leading segment). A BARE RHS would split into stray
			// `:` tokens here; the quoted RHS keeps it intact + parseable.
			name: "digit-leading concept segment (bare would trip the lexer)",
			def:  &SeedDefinition{Name: "weirdSeed", UseNamespace: "catalog", UseConcept: "2item"},
			want: `concept=="v1:catalog:2item" && payload.ownerUserId=="` + user + `" && provenance.name=="weirdSeed"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildPerUserDedupQuery(tc.def, user, "v1:"+tc.def.UseNamespace+":"+tc.def.UseConcept)
			if got != tc.want {
				t.Fatalf("built query mismatch\n got: %s\nwant: %s", got, tc.want)
			}
			if _, err := parseViaLangparser(got); err != nil {
				t.Fatalf("dedup query failed to parse (would trigger fallback WARN): %v\nquery: %s", err, got)
			}
		})
	}
}

func mustContain(t *testing.T, haystack, needle string) {
	t.Helper()
	if !strings.Contains(haystack, needle) {
		t.Errorf("expected output to contain %q\nfull output:\n%s", needle, haystack)
	}
}

// TestCanonicalSeedConceptID: a signature-form per-user seed binding
// leaves UseNamespace empty, and composing the id from it gives the
// malformed "v1::item" (doubled colon), whose registry lookup always
// fails -- silently disabling the dedup guard. canonicalSeedConceptID
// resolves the bare concept name to its real canonical id via the
// registry, and fails LOUDLY (never returns a malformed id) when it
// can't.
func TestCanonicalSeedConceptID(t *testing.T) {
	reg := &memoryNodes.MemoryRegistry{}
	reg.ReplaceAll(map[string]*memoryNodes.Concept{
		"v1:catalog:item":  {Name: "v1:catalog:item"},
		"v1:identity:user": {Name: "v1:identity:user"},
	})
	m := &SeedMaterializer{engine: &MemQLEngine{concepts: reg}}

	// Empty namespace (the signature-form case) resolves to the
	// canonical id instead of "v1::item".
	t.Run("empty namespace resolves via registry", func(t *testing.T) {
		id, err := m.canonicalSeedConceptID(&SeedDefinition{Name: "welcome", UseConcept: "item"})
		if err != nil {
			t.Fatalf("canonicalSeedConceptID: %v", err)
		}
		if id != "v1:catalog:item" {
			t.Fatalf("conceptId = %q, want v1:catalog:item", id)
		}
		if strings.Contains(id, "::") {
			t.Fatalf("resolved id %q is malformed (doubled colon)", id)
		}
	})

	// Explicit namespace is honoured directly (Form B binding).
	t.Run("explicit namespace honoured", func(t *testing.T) {
		id, err := m.canonicalSeedConceptID(&SeedDefinition{Name: "starter", UseNamespace: "catalog", UseConcept: "item"})
		if err != nil || id != "v1:catalog:item" {
			t.Fatalf("conceptId = %q, err = %v; want v1:catalog:item", id, err)
		}
	})

	// Two domains may each have a concept of the name: the row is where the
	// seed's own mutation writes it.
	t.Run("a name two domains have is the one the mutation writes", func(t *testing.T) {
		two := &memoryNodes.MemoryRegistry{}
		two.ReplaceAll(map[string]*memoryNodes.Concept{
			"v1:catalog:item": {Name: "v1:catalog:item"},
			"v1:shop:item":    {Name: "v1:shop:item"},
		})
		functions := newFunctionRegistry()
		if err := functions.Upsert(&Function{Name: "createItem", FunctionKind: "mutation", BoundConcept: "v1:shop:item"}); err != nil {
			t.Fatal(err)
		}
		m := &SeedMaterializer{engine: &MemQLEngine{concepts: two, functions: functions}}
		id, err := m.canonicalSeedConceptID(&SeedDefinition{Name: "welcome", UseConcept: "item"})
		if err != nil || id != "v1:shop:item" {
			t.Fatalf("conceptId = %q, err = %v; want v1:shop:item", id, err)
		}
	})

	// Unresolvable concept fails loudly (error), so the seed counts as one
	// that could not be done rather than firing a malformed lookup.
	t.Run("unresolvable concept errors loudly", func(t *testing.T) {
		_, err := m.canonicalSeedConceptID(&SeedDefinition{Name: "ghost", UseConcept: "doesNotExist"})
		if err == nil {
			t.Fatal("expected an error resolving an unregistered concept, got nil")
		}
	})

	// The end-to-end dedup query built from the resolved id targets the
	// real concept -- never the malformed v1::item.
	t.Run("dedup query uses canonical id", func(t *testing.T) {
		id, _ := m.canonicalSeedConceptID(&SeedDefinition{Name: "welcome", UseConcept: "item"})
		q := buildPerUserDedupQuery(&SeedDefinition{Name: "welcome", UseConcept: "item"}, "v1:identity:user:abc", id)
		if !strings.Contains(q, `concept=="v1:catalog:item"`) {
			t.Fatalf("query does not target canonical concept: %s", q)
		}
		if strings.Contains(q, "v1::") {
			t.Fatalf("query contains malformed concept id: %s", q)
		}
	})
}

// TestSeedMaterializerActorCanReseedAClusterOwnerTierConcept: the seed
// materializer's own actor context passes the row-authz write guard of a
// clusterOwner-tier concept.
//
// RE-materializing an existing seed row (every boot after the first) walks
// guardRowAuthzWrite with existed=true -- the SAME path update/delete take,
// regardless of whether the mutation was authored as insert{} or update{}
// (executor_mutation.go's executeWrite). rowAuthzIsClusterOwner reads the
// AccessContext only, so a materializer context carrying a TokenInfo but no
// AccessContext is refused every time. A seed of an UNDECLARED concept goes
// through guardRowAuthzWrite's `decl == nil` branch whatever the actor, which
// is why only a declared tier shows the gap.
//
// Uses the declared-clusterOwner-tier fixture (writeGuardClusterOwnerConcept,
// rowauthz_write_guard_test.go) rather than standing up an engine to reach a
// real concept of that tier, because the property under test -- does the
// materializer's own actor context satisfy this guard -- is concept-agnostic
// once a tier is declared.
func TestSeedMaterializerActorCanReseedAClusterOwnerTierConcept(t *testing.T) {
	// withDeclaredTierConcepts registers the fixture, and declFor asserts it
	// really does declare a tier -- without them this test would false-pass
	// whenever run in isolation (rowAuthzDeclFor reads a registry no other test
	// in this file happens to have populated first), which is exactly the kind
	// of run-order-dependent false green this test must not rest on.
	withDeclaredTierConcepts(t)
	declFor(t, writeGuardClusterOwnerConcept)

	ctx := systemActorContext(context.Background())
	err := guardRowAuthzWrite(ctx, writeGuardClusterOwnerConcept,
		writeGuardClusterOwnerConcept+":a-call", map[string]any{"disposition": "completed"},
		priorExists, isInsert)
	if err != nil {
		t.Fatalf("the seed materializer's own actor context was refused re-materializing "+
			"an existing row of a clusterOwner-tier concept: %v\n"+
			"Every boot after the first re-inserts the SAME seed id, so a seed of a "+
			"clusterOwner-tier concept depends on this to re-seed at boot.", err)
	}
}

// TestSeedMaterializerActorContextIsAdditive: the AccessContext stamp must
// not REPLACE the TokenInfo/claims surface isSystemActor and every
// validator built on it (rbac_role_immutable_validation.go, ...) read to
// recognize the materializer as trusted. Constructed with a zero-value
// auth.UserIdentity so the assertion exercises ONLY the
// actor-string-prefix half of isSystemActor.
func TestSeedMaterializerActorContextIsAdditive(t *testing.T) {
	if !isSystemActor(auth.UserIdentity{}, seedMaterializerActor) {
		t.Fatal("seedMaterializerActor does not satisfy isSystemActor's actor-string-prefix " +
			"check -- the AccessContext in systemActorContext must be purely additive")
	}

	ctx := systemActorContext(context.Background())
	if !rowAuthzIsClusterOwner(ctx) {
		t.Fatal("systemActorContext did not stamp a cluster-owner AccessContext onto ctx")
	}
}
