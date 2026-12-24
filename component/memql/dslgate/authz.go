package dslgate

// authz.go carries the two authorization contract gates:
//
//   - GateUserScopeSelection -- the hard-failing bucket of the per-row authz
//     classification: a construct that SELECTS rows by a user-scope column
//     while checking nothing about the caller.
//   - GateAdminGateComposition -- an admin gate composed so that a FALSE gate
//     does not zero the result set. The engine primitive is correct; whether
//     the false leaf actually empties the row set is a property of how the
//     author composed it, and nothing else checks that.
//
// Both are contract gates in the strict sense: what they protect is not a
// convention but who can read which rows.

import (
	"fmt"
	"regexp"
	"strings"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// construct is one row-accessing declaration located in a file's source.
type construct struct {
	Kind     string // query / mutation / seed
	Name     string
	Line     int // 1-based line of the header
	Preamble string
	Body     string
}

// eachConstructIn walks every `query` / `mutation` / `seed` declaration in src
// and calls fn with its header line, annotation preamble and body. The gates
// read its result once per text (sourceFacts.constructList).
//
// The preamble is the shared walk UPWARD from the header over contiguous `@`-
// and `//`-prefixed lines, a multi-line annotation whole (languageParser.
// PreambleWalker), stopping at the first blank or other line, which is where a
// construct's own annotations live and where a preceding construct's do not.
// A multi-line annotation does not end the walk, so a @public or a
// @requiresRank above one is read.
func eachConstructIn(src string, fn func(construct)) {
	preambles := languageParser.NewPreambleWalker(src)
	for _, m := range ConstructHeaderRe.FindAllStringSubmatchIndex(src, -1) {
		openIdx := m[1] - 1
		closeIdx := MatchingClose(src, openIdx)
		if closeIdx < 0 {
			continue
		}
		preambleStart := preambles.StartOf(m[0])
		fn(construct{
			Kind:     src[m[2]:m[3]],
			Name:     src[m[4]:m[5]],
			Line:     strings.Count(src[:m[0]], "\n") + 1,
			Preamble: src[preambleStart:m[0]],
			Body:     src[m[1]:closeIdx],
		})
	}
}

// Bucket is one construct's per-row authorization classification. Only
// BucketFlagged is a failure; the rest are reported for the audit table.
//
// A construct granted through a relationship has no bucket of its own here --
// it would need relationship-spec resolution -- so it lands in BucketOwned or
// BucketOther.
type Bucket string

const (
	// BucketServerOnly -- carries @serverOnly; not client-callable, so no
	// caller check applies. Checked FIRST.
	BucketServerOnly Bucket = "serverOnly"
	// BucketPublic -- carries @public; the author has acknowledged the read.
	BucketPublic Bucket = "public"
	// BucketOwned -- the filter's structure guarantees caller ownership, or a
	// write stamps the owner from actor.userId.
	BucketOwned Bucket = "owned"
	// BucketAdmin -- an admin gate holds on every path through the filter.
	BucketAdmin Bucket = "admin"
	// BucketFlagged -- none of the above AND the construct selects rows by a
	// user-scope column. The only failing bucket.
	BucketFlagged Bucket = "flagged"
	// BucketOther -- none of the above and no user-scope selection (concept
	// catalogs, cluster topology, system metadata reads).
	BucketOther Bucket = "other"
)

// Classification is one construct's bucket, for the audit table.
type Classification struct {
	Kind   string
	Name   string
	Line   int
	Bucket Bucket
}

// ClassifySource classifies every row-accessing construct in one file.
//
// The audit table and the gate read the SAME function, so a construct the table
// reports as `owned` cannot be one the gate flags, and vice versa. Two
// switches over the same variables would drift, and a correctly admin-gated
// query could read as gated in one and ungated in the other.
func ClassifySource(path, src string, opts Options) []Classification {
	var out []Classification
	for _, c := range factsOf(src).constructList() {
		out = append(out, Classification{Kind: c.Kind, Name: c.Name, Line: c.Line, Bucket: classifyConstruct(path, c, opts)})
	}
	return out
}

// scanConstructAuthz reports the two authorization violations for every
// construct in one file.
//
// What the text decides about each construct is read once per process
// (source_facts.go); @serverOnly and the exemption table -- the caller's
// verdict and the file's path -- are applied here, on every scan.
func scanConstructAuthz(path, src string, opts Options) []Violation {
	var out []Violation
	for _, c := range factsOf(src).constructList() {
		bucket := classifyConstruct(path, c, opts)
		if c.hasComposition {
			v := c.composition
			v.File = path
			out = append(out, v)
		}
		if bucket != BucketFlagged {
			continue
		}
		out = append(out, Violation{
			Gate:      GateUserScopeSelection,
			File:      path,
			Line:      c.Line,
			Kind:      c.Kind,
			Construct: c.Name,
			Detail: "selects rows by a user-scope column with no caller check, no admin gate, and no @public or @serverOnly annotation. " +
				"Resolve by (1) adding a caller-scope filter (`args.X == actor.userId`), (2) naming an admin gate as a top-level " +
				"affirmative conjunct (`actor.isClusterOwner==true`, `requiresClusterOwner`, `requiresOwner`) or declaring an " +
				"admin-or-above floor with @requiresRank or a right over people with @requiresCapability, (3) annotating @public " +
				"with a comment explaining why no caller check applies, or (4) annotating @serverOnly if no client may call it.",
		})
	}
	return out
}

// classifyConstruct places one construct in its authorization bucket: the
// caller's @serverOnly verdict first, then what the construct's text decided
// (constructFactsOf), then the exemption table for the file's path. The order
// is the classification's, and every step returns on its first answer.
func classifyConstruct(path string, c constructFacts, opts Options) Bucket {
	// @serverOnly resolves the same question @public does, from the other
	// direction: not callable by a client at all, so a
	// caller-scope filter is neither present nor meaningful. Unlike @public it
	// is ENFORCED at every dispatch point against auth.CallOrigin, so accepting
	// it here rests on a runtime guarantee rather than on a promise.
	if opts.serverOnly(path, c.Name) {
		return BucketServerOnly
	}
	switch {
	case c.public:
		return BucketPublic
	case c.adminRank:
		return BucketAdmin
	case c.owned:
		return BucketOwned
	case c.adminGate:
		return BucketAdmin
	case !c.selectsUser:
		return BucketOther
	}
	if _, exempt := UserScopeSelectionExemptions[path+" "+c.Name]; exempt {
		return BucketOther
	}
	return BucketFlagged
}

// constructFactsOf is every part of c's classification its text decides, and
// its admin-gate-composition finding (File unset).
func constructFactsOf(c construct) constructFacts {
	// A QUERY's scoping lives in its filter's boolean STRUCTURE, so the
	// classification evaluates the clause rather than substring-matching the
	// body. A substring test reads
	// `ownerUserId==actor.userId || visibility=="public"` as owned, even
	// though the right arm returns rows the caller does not own -- and since
	// `owned` is checked before the hard-failing bucket, one permissive
	// disjunct made the gate unreachable while reporting that authz had been
	// classified.
	//
	// A MUTATION is not a filter: `actor.userId` there appears as a stamped
	// VALUE (`ownerUserId: actor.userId`), which is exactly what makes the
	// write caller-scoped, so the substring test is the right question for
	// that kind.
	isQuery := c.Kind == "query"
	f := constructFacts{construct: c}
	if isQuery {
		// Cloned: the clause is cut from a comment-blanked copy of the body,
		// which the memo would otherwise hold whole for as long as it holds
		// this construct (source_facts.go).
		f.clause = strings.Clone(FilterClauseOf(c.Body))
	}

	f.public = strings.Contains(c.Preamble, "@public")
	// `@requiresRank("<slug>")` at an admin-or-above floor IS a caller check,
	// even though no filter term spells it.
	//
	// It refuses the CALL rather than narrowing the rows -- enforced at
	// execution by refusePlanBelowRequiredRank and validated at LOAD by
	// validateRequiresRankSlugs -- so a construct carrying it has already
	// answered "who may ask", which is the question the flagged bucket exists
	// to raise. Without it, an admin-floored read of an unowned concept would
	// have no legal resolution: a caller-scope filter is meaningless on rows
	// nobody owns, a spec comparing role names would NARROW the surface below
	// the floor (a custom role ranked above admin passes @requiresRank and
	// fails such a spec, silently getting zero rows), and @public /
	// @serverOnly are both false statements about it.
	//
	// THE FLOOR MUST BE ADMIN OR ABOVE, and an unrecognised slug does not
	// satisfy this. A rank is resolved from the role catalog at RUNTIME, so a
	// source scan cannot know where a custom slug sits -- and reading an
	// unknown floor as "probably high enough" is the fail-open direction on a
	// gate whose whole purpose is to notice a missing caller check.
	//
	// `@requiresCapability` for a right over people is a caller check in the
	// same way (rightOverPeopleRe).
	f.adminRank = requiresAdminRankFloor(c.Preamble) || rightOverPeopleRe.MatchString(c.Preamble)

	// Presence test over the SAME leaf vocabulary AdminGateLeaf uses, so the
	// classification and the composition gate cannot drift about what counts
	// as a gate term.
	hasAdmin := AdminGateMentionRe.MatchString(c.Body)
	hasOwner := strings.Contains(c.Body, "actor.userId")
	if isQuery {
		// An empty filter guarantees nothing, so a query with no clause can
		// never classify as owned/admin on this path.
		hasAdmin = hasAdmin && ClauseGuarantees(f.clause, AdminGateLeaf)
		// The COMPOSITE row-authz tier is spelled
		// `<owner>==actor.userId || actor.isClusterOwner==true`, on which
		// neither leaf holds across both arms while their DISJUNCTION holds on
		// every one. Without the second test that shape falls through to the
		// flagged bucket -- so the one filter an author adjudicating a
		// composite-declared read is asked to write would be reported ungated,
		// which trains a reader to ignore the bucket.
		hasOwner = hasOwner && (ClauseGuarantees(f.clause, OwnerScopeLeaf) ||
			ClauseGuarantees(f.clause, CallerScopeLeaf))
	}
	f.owned, f.adminGate = hasOwner, hasAdmin
	f.selectsUser = SelectsByUserScopeField(c.Body)
	f.composition, f.hasComposition = adminCompositionViolation("", c, f.clause)
	return f
}

// requiresAdminRankFloor reports whether a construct's annotations declare a
// `@requiresRank` floor at admin or above.
//
// THE SLUG SET IS A LITERAL, and deliberately so. Rank is data -- the ladder
// lives in v1:rbac:role and a custom role may sit anywhere in it -- so a
// SOURCE SCAN cannot resolve a slug it has not been told about. The three
// named here are the shipped rungs at or above admin (admin 200, developer
// 300, owner 400); anything else, including a custom slug that genuinely
// outranks admin, falls through to the ordinary classification and is flagged
// if it selects by a user-scope column. That is the conservative direction:
// the cost is a construct that must state its gate another way, and the
// alternative cost is a gate that stops noticing missing caller checks.
func requiresAdminRankFloor(preamble string) bool {
	for _, slug := range []string{"admin", "developer", "owner"} {
		if strings.Contains(preamble, `@requiresRank("`+slug+`")`) {
			return true
		}
	}
	return false
}

// rightOverPeopleRe finds a `@requiresCapability` for a right over people: any
// verb on `principal`, or `create` on `admission`. It refuses the CALL as a rank
// floor does, so it answers the same question.
//
// THE TWO RESOURCES ARE A LITERAL for the reason the slugs above are. By the role
// catalog (dsl/rbac/seeds.memql) the owner, developers and admins hold them, and
// another role does when somebody grants it one. The rights over `data` and the
// catalogs are held by people who manage nobody, so asking for one says nothing
// about who may ask.
var rightOverPeopleRe = regexp.MustCompile(`@requiresCapability\("(?:(?:create|read|update|delete)", *"principal|create", *"admission)"\)`)

// adminCompositionViolation reports a filter whose admin gate would not zero
// the result set when the gate is false:
//
//	filter  externalRef==args.ref && actor.isClusterOwner==true   // gate holds
//	filter  externalRef==args.ref || actor.isClusterOwner==true   // gate is OFF
//
// On the second, a false gate zeroes nothing -- the left term alone admits
// rows, so the construct reads as gated while serving any caller who supplies
// `externalRef`. That is a fail-open COMPOSITION of a correct primitive, and it is
// invisible to everything else: the term is well-formed, the field resolves,
// and the engine tests assert the leaf's value rather than its placement.
//
// Selection is polarity-BLIND (any mention) and the assertion is strict, which
// is what turns an inverted spelling (`!=true`, `==false`) into an error rather
// than a silence -- see AdminGateMentionRe.
func adminCompositionViolation(path string, c construct, clause string) (Violation, bool) {
	if clause == "" || !MentionsAdminGate(clause) {
		return Violation{}, false
	}
	if ClauseGuarantees(clause, AdminGateLeaf) {
		return Violation{}, false
	}
	// The COMPOSITE row-authz tier's own predicate. Every arm is
	// either the ownership term or the admin gate, so a false gate leaves the
	// caller's own rows rather than everybody's -- the floor, not a way around
	// it. See CallerScopeLeaf for why this does not readmit the fail-open
	// shape this gate was written for.
	if ClauseGuarantees(clause, CallerScopeLeaf) {
		return Violation{}, false
	}
	return Violation{
		Gate:      GateAdminGateComposition,
		File:      path,
		Line:      c.Line,
		Kind:      c.Kind,
		Construct: c.Name,
		Detail: fmt.Sprintf("the admin gate does not hold on every path through its filter -- a false gate would NOT zero the result set.\n    filter  %s\n"+
			"    The gate must be a top-level conjunct in the affirmative form (`<predicate> && actor.isClusterOwner==true`). "+
			"A gate inside a disjunction is switched off by the other arm; an inverted one (`!=true`, `==false`) admits exactly the callers it should refuse.",
			clause),
	}, true
}
