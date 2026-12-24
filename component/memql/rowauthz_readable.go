package memql

// WHAT A READ BRINGS BACK FOR ITS READER.
//
// A read is bounded: it brings back so many rows, and the reader asks for the
// rows that follow. The number counts rows the reader is shown, so the rule of a
// row's kind belongs in the condition the number bounds.
//
// A construct over one kind carries the rule in its plan (enforceRowAuthzOnPlan).
// Every other read gets it here, where the read is built: a statement of a
// client's own, which can ask for several kinds or name none; each part of a
// statement that is read by itself; and the rows a relationship leads to.
//
// THE CONDITION ON A KIND says what the row gate says of its rows
// (rowAuthzAdmitsMode), with this reader's answers in place of the symbolic
// nodes. The row gate judges every row as well, so the condition decides what is
// counted and never what is shown. Where it says less than the gate, as for a
// tier that follows a relationship, a row is missing.
//
// AN EARLIER TIME. What a row held then is for whoever is shown the row as it was
// and as it stands now, so a read of another time than the present asks the row gate
// of both versions (shownAsItStands). The condition knows the first of them alone,
// and such a read goes on until its page is full (readUntilFull).
//
// WHICH KINDS A READ CAN REACH is taken from its filter (kindsReached), as a set
// that may be larger than it needs to be and is never too small. That does not
// let the filter decide whether a rule applies: a kind that is not in the set is
// not in the read.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// ruledTreeKey carries the one condition of a read that has its kind's rule in
// it already: the root of a plan over one kind.
type ruledTreeKey struct{}

// contextWithRuledPlan marks the plan's root as a condition that carries the
// rule of every kind it can reach. It does when the plan is over one kind, its
// root reaches no other, and nothing decides about the whole kind before its
// tier is asked. A root that is not marked gets the rule where it is read, which
// costs time and changes no row.
func (e *MemQLEngine) contextWithRuledPlan(ctx context.Context, plan *QueryPlan) context.Context {
	concept := strings.TrimSpace(plan.BoundConcept)
	if concept == "" {
		return ctx
	}
	if only, ok := kindsReached(plan.Root, e.specBody).only(); !ok || only != concept {
		return ctx
	}
	if _, decided := e.wholeKind(ctx, concept); decided {
		return ctx
	}
	return contextWithRuledTree(ctx, plan.Root)
}

func contextWithRuledTree(ctx context.Context, root ExpressionNode) context.Context {
	return context.WithValue(ctx, ruledTreeKey{}, root)
}

// carriesItsRule reports whether expr is the condition that was marked.
func carriesItsRule(ctx context.Context, expr ExpressionNode) bool {
	marked, _ := ctx.Value(ruledTreeKey{}).(ExpressionNode)
	return marked != nil && marked == expr
}

// kindReach is the kinds whose rows a condition can admit. every is all of them.
type kindReach struct {
	every bool
	names []string
}

// only is the kind of a condition that can admit the rows of one kind alone.
func (r kindReach) only() (string, bool) {
	if r.every || len(r.names) != 1 {
		return "", false
	}
	return r.names[0], true
}

// kindsReached reads the kinds of rows a condition can admit. `concept == K`
// admits rows of K, and a list of kinds rows of those. Both sides of an AND have
// to admit a row, and one side of an OR has to. Anything else, an id or a field
// or a NOT or a relationship, says nothing about the kind and can admit any.
func kindsReached(expr ExpressionNode, specBody func(name string) ExpressionNode) kindReach {
	var reach func(expr ExpressionNode, inSpec int) kindReach
	reach = func(expr ExpressionNode, inSpec int) kindReach {
		switch n := expr.(type) {
		case *constantBoolExpression:
			if !n.value {
				return kindReach{}
			}
		case *LogicalExpression:
			left, right := reach(n.Left, inSpec), reach(n.Right, inSpec)
			switch {
			case n.Op == LogicalAnd && left.every:
				return right
			case n.Op == LogicalAnd && right.every:
				return left
			case n.Op == LogicalAnd:
				return kindReach{names: slices.DeleteFunc(left.names, func(name string) bool { return !slices.Contains(right.names, name) })}
			case n.Op == LogicalOr && !left.every && !right.every:
				return kindReach{names: sortedOnce(append(left.names, right.names...))}
			}
		case *SpecReferenceExpression:
			if specBody != nil && inSpec < maxSpecExpansion {
				if body := specBody(n.Name); body != nil {
					return reach(body, inSpec+1)
				}
			}
		case *ComparisonExpression:
			if names, ok := kindsCompared(n); ok {
				return kindReach{names: names}
			}
		}
		return kindReach{every: true}
	}
	return reach(expr, 0)
}

// kindsCompared is the kinds that a comparison on the kind of a row names, as
// compileConceptComparisonIn reads them. ok is false for any other comparison.
func kindsCompared(n *ComparisonExpression) (names []string, ok bool) {
	if n.TextConcat != nil || len(n.Field.Parts) != 1 {
		return nil, false
	}
	if field, known := resolveIntrinsicField(n.Field.Parts[0]); !known || field.kind != intrinsicFieldConcept {
		return nil, false
	}
	switch n.Operator {
	case OpEq:
		name, isText := n.Value.(string)
		if !isText {
			return nil, false
		}
		names = []string{name}
	case OpIn:
		listed, err := ensureStringSlice(n.Value)
		if err != nil {
			return nil, false
		}
		names = listed
	default:
		return nil, false
	}
	for i := range names {
		names[i] = strings.TrimSpace(names[i])
	}
	return sortedOnce(names), true
}

func sortedOnce(names []string) []string {
	slices.Sort(names)
	return slices.Compact(names)
}

// kindRegistries is where this engine finds the kinds of record it can read.
func (e *MemQLEngine) kindRegistries() []memorynodes.Registry {
	return slices.DeleteFunc([]memorynodes.Registry{e.concepts, memorynodes.DefaultRegistry()}, func(r memorynodes.Registry) bool { return r == nil })
}

// knownKinds is every kind of record this engine can read, by name.
func (e *MemQLEngine) knownKinds() []string {
	var names []string
	for _, registry := range e.kindRegistries() {
		for _, kind := range registry.List() {
			names = append(names, kind.Name)
		}
	}
	return sortedOnce(names)
}

func (e *MemQLEngine) knowsKind(name string) bool {
	return slices.ContainsFunc(e.kindRegistries(), func(registry memorynodes.Registry) bool {
		kind, err := registry.Get(name)
		return err == nil && kind != nil
	})
}

// forItsReader is a read's condition with the rule of each kind it can reach.
//
// A read over one kind gets the rule as a term beside its own, the way a plan
// over the kind carries it, so that it is planned like one. For several kinds the
// term is the database's alone, and the newest version of each row it finds is
// judged by the row gate.
func (e *MemQLEngine) forItsReader(ctx context.Context, expr ExpressionNode, filter compiledExpression) (ExpressionNode, compiledExpression) {
	reach := kindsReached(expr, e.specBody)
	if concept, ok := reach.only(); ok {
		rule := e.readableKind(ctx, concept)
		if rule.always(true) {
			return expr, filter
		}
		return &LogicalExpression{Op: LogicalAnd, Left: expr, Right: rule.expr}, bothOf(filter, rule.filter)
	}
	if reach.every {
		reach.names = e.knownKinds()
	}
	return expr, bothOf(filter, e.readableKinds(ctx, reach.names))
}

func bothOf(a, b compiledExpression) compiledExpression {
	return compiledExpression{sql: fmt.Sprintf("(%s AND %s)", a.sql, b.sql), args: slices.Concat(a.args, b.args)}
}

// readableKinds is the condition on the rows of several kinds, each on its own
// kind's condition, and admits no row of another kind. The kinds whose condition
// is the same share one term: a list of people below the reader can be long, and
// many kinds ask for it.
func (e *MemQLEngine) readableKinds(ctx context.Context, concepts []string) compiledExpression {
	type term struct {
		readable
		concepts []string
	}
	var terms []*term
	for _, concept := range concepts {
		kind := e.readableKind(ctx, concept)
		if kind.always(false) {
			continue
		}
		at := slices.IndexFunc(terms, func(t *term) bool { return t.said == kind.said })
		if at < 0 {
			at, terms = len(terms), append(terms, &term{readable: kind})
		}
		terms[at].concepts = append(terms[at].concepts, concept)
	}
	if len(terms) == 0 {
		return readsNone.filter
	}
	parts, args := make([]string, 0, len(terms)), []any{}
	for _, t := range terms {
		parts = append(parts, fmt.Sprintf("(concept IN (?) AND %s)", t.filter.sql))
		args = append(append(args, bun.In(t.concepts)), t.filter.args...)
	}
	return compiledExpression{sql: "(" + strings.Join(parts, " OR ") + ")", args: args}
}

// readable is the condition on the rows of one kind, with what it compiles to.
type readable struct {
	expr   ExpressionNode
	filter compiledExpression
	// said is the filter with its arguments written out: what tells the
	// conditions of two kinds apart.
	said string
}

var (
	readsAll  = readable{expr: &constantBoolExpression{value: true}, filter: compiledExpression{sql: "TRUE"}}
	readsNone = readable{expr: &constantBoolExpression{value: false}, filter: compiledExpression{sql: "FALSE"}}
)

// always reports whether the condition is this answer for every row.
func (r readable) always(answer bool) bool {
	constant, ok := r.expr.(*constantBoolExpression)
	return ok && constant.value == answer
}

// readableKindKey names one answer of readableKind within a request. A context
// carries more than one actor in the course of a request (borrowed authority),
// and the same actor reads a kind differently through a query the kind leaves
// its rows to.
type readableKindKey struct {
	actor      *auth.AccessContext
	concept    string
	unattended string
	binding    rowAuthzBinding
	bound      bool
	internal   bool
	asksWho    bool
}

type readableKindEntry struct {
	once answerOnce
	kind readable
}

// readableKind is the condition on a row of the kind under which this reader is
// shown it. It is resolved once for a request.
func (e *MemQLEngine) readableKind(ctx context.Context, concept string) readable {
	ctx = contextWithAccountScopeMemo(contextWithRankScopeMemo(ctx, e), e)
	memo, _ := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo)
	if memo == nil {
		return e.resolveReadableKind(ctx, concept)
	}
	key := readableKindKey{concept: concept, internal: auth.OriginFromContext(ctx).IsInternal(), asksWho: asksWhatItIsNotTold(ctx, concept)}
	key.actor, _ = auth.AccessFromContext(ctx)
	key.unattended, _ = auth.UnattendedAccountFromContext(ctx)
	key.binding, key.bound = ctx.Value(rowAuthzBindingKey{}).(rowAuthzBinding)
	cached, _ := memo.access.LoadOrStore(key, &readableKindEntry{})
	entry := cached.(*readableKindEntry)
	entry.once.read(ctx, func(ctx context.Context) { entry.kind = e.resolveReadableKind(ctx, concept) })
	return entry.kind
}

func (e *MemQLEngine) resolveReadableKind(ctx context.Context, concept string) readable {
	expr, err := e.readableCondition(ctx, concept)
	if err != nil {
		return e.unreadable(concept, err.Error())
	}
	expr = foldConstants(expr)
	if constant, ok := expr.(*constantBoolExpression); ok {
		if constant.value {
			return readsAll
		}
		return readsNone
	}
	filter, ok := e.tryCompileCombinedFilter(ctx, expr, concept)
	if !ok {
		return e.unreadable(concept, "the database cannot be asked for "+e.notCompiled(ctx, expr, concept))
	}
	kind := readable{expr: expr, filter: filter, said: concept}
	if db := e.database(); db != nil {
		kind.said = db.QueryGen().FormatQuery(filter.sql, filter.args...)
	}
	return kind
}

// unreadable is the condition on a kind whose rule did not become one: no row of
// it. To the reader that looks like a kind without rows, so the log says what
// went wrong. It names the kind and no value, which can be somebody's id.
func (e *MemQLEngine) unreadable(concept, wrong string) readable {
	if e.Component != nil && e.Logger != nil {
		e.Logger.Error("the rule of a kind did not become a condition, and a read finds none of its rows",
			slog.String("concept", concept), slog.String("error", wrong))
	}
	return readsNone
}

// notCompiled names the first part of a condition that does not compile, without
// the value it compares with.
func (e *MemQLEngine) notCompiled(ctx context.Context, expr ExpressionNode, concept string) string {
	var parts []ExpressionNode
	switch n := expr.(type) {
	case *LogicalExpression:
		parts = []ExpressionNode{n.Left, n.Right}
	case *NotExpression:
		parts = []ExpressionNode{n.Target}
	case *ComparisonExpression:
		return fmt.Sprintf("%s %s", strings.Join(n.Field.Parts, "."), n.Operator)
	}
	for _, part := range parts {
		if _, ok := e.tryCompileCombinedFilter(ctx, part, concept); !ok {
			return e.notCompiled(ctx, part, concept)
		}
	}
	return fmt.Sprintf("%T", expr)
}

// wholeKind is what is decided about every row of a kind for this reader before
// the kind's tier is asked, where something is: the row gate's own first answers.
func (e *MemQLEngine) wholeKind(ctx context.Context, concept string) (admitted, decided bool) {
	if admitted, isConnector := connectorAdmission(ctx, concept); isConnector {
		return admitted, true
	}
	if admitted, isAnonymous := anonymousAdmission(ctx, concept); isAnonymous {
		return admitted, true
	}
	if organizationOperator(ctx) && HasOrganizationBoundary(concept) && !organizationReadAllowsRow(ctx, "", "") {
		return false, true
	}
	return false, false
}

// readableCondition is the kind's rule for this reader, as a condition that
// names nobody else and holds no symbolic node. A row of a kind that this engine
// did not load is for nobody: nothing says what it holds or whose it is.
func (e *MemQLEngine) readableCondition(ctx context.Context, concept string) (ExpressionNode, error) {
	nobody := &constantBoolExpression{value: false}
	if !e.knowsKind(concept) || asksWhatItIsNotTold(ctx, concept) {
		return nobody, nil
	}
	decl := rowAuthzDeclFor(concept)
	caller := strings.TrimSpace(rowAuthzActorUserId(ctx))
	var terms []ExpressionNode
	if admitted, decided := e.wholeKind(ctx, concept); decided {
		if !admitted {
			return nobody, nil
		}
		if unplacedRuleConcept(concept) {
			terms = append(terms, &AccountScopeExpression{UnplacedConcept: concept})
		}
	} else {
		untiered := decl != nil && decl.AdmitsGatedQueries() && rowAuthzReadIsGated(ctx, concept)
		if decl != nil && !untiered {
			switch {
			case decl.Tier == langparser.RowAuthzOwned && caller == "":
				return nobody, nil
			case decl.Tier == langparser.RowAuthzGranted:
				// The tier follows a relationship, and a plan over the kind
				// reads that by itself. No other read can ask it.
				if untiered = rowAuthzReadIsBoundTo(ctx, concept); !untiered {
					return nobody, nil
				}
			}
		}
		var err error
		if terms, _, err = rowAuthzReadTerms(concept, untiered); err != nil {
			return nil, err
		}
		if decl == nil && rowAuthzPIIUnboundDenies(ctx, concept, "") {
			// Somebody's personal fields, on a kind that states no reader: the
			// row is for the person it is about.
			own, err := rowAuthzPredicateExpr(&langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: langparser.RowAuthzSelfOwnedField})
			if err != nil || caller == "" {
				return nobody, err
			}
			stampRowAuthzConcept(own, concept)
			terms = append(terms, own)
		}
	}
	var expr ExpressionNode = &constantBoolExpression{value: true}
	for _, term := range terms {
		expr = &LogicalExpression{Op: LogicalAnd, Left: expr, Right: term}
	}
	owner := ""
	if decl != nil {
		owner = strings.TrimSpace(decl.Owner)
	}
	return e.resolveReadable(ctx, concept, owner, caller, expr)
}

// resolveReadable takes a kind's terms through the steps that the filter of a
// plan over the kind goes through on its way to the database. The reader's own id
// is put in the forms it is stored in, as the row gate reads it
// (sameRowAuthzOwner): a row that is the person has the name of its kind in
// front, and an owner field holds the id bare or with the name of the kind of
// people.
func (e *MemQLEngine) resolveReadable(ctx context.Context, concept, owner, caller string, expr ExpressionNode) (ExpressionNode, error) {
	isTheReader := func(n *ComparisonExpression) bool {
		value, ok := n.Value.(string)
		return ok && n.Operator == OpEq && sameRowAuthzOwner(value, caller)
	}
	if err := rewriteFilterFieldRefs(expr); err != nil {
		return nil, err
	}
	expr, err := resolveActorReferences(ctx, expr)
	if err != nil {
		return nil, err
	}
	expr = withComparisons(expr, func(n *ComparisonExpression) {
		if comparesTheRowsId(n) && isTheReader(n) {
			n.Value = concept + ":" + BareShortId(caller)
		}
	})
	expr = e.resolveCanonicalIdComparisons(ctx, expr)
	expr = e.canonicalizeRelationshipComparisons(ctx, expr, concept)
	expr = e.lowerAccountScope(ctx, e.lowerRankScope(ctx, expr))
	if expr, err = resolveExpressionForExecution(expr, concept); err != nil {
		// What it says repeats the id.
		return nil, errors.New("the rule compares with an id that is no id of this kind")
	}
	if expr, err = resolveActorComparisonsToConstants(ctx, expr); err != nil {
		return nil, err
	}
	if expr, err = e.expandSpecReferences(expr); err != nil {
		return nil, err
	}
	return withComparisons(expr, func(n *ComparisonExpression) {
		if owner != "" && slices.Equal(n.Field.Parts, []string{"payload", owner}) && isTheReader(n) {
			n.Operator, n.Value = OpIn, ownerSpellings(caller)
		}
	}), nil
}

func comparesTheRowsId(n *ComparisonExpression) bool {
	if len(n.Field.Parts) != 1 {
		return false
	}
	field, known := resolveIntrinsicField(n.Field.Parts[0])
	return known && field.kind == intrinsicFieldId
}

// withComparisons is a condition with each of its comparisons changed.
func withComparisons(expr ExpressionNode, change func(n *ComparisonExpression)) ExpressionNode {
	switch n := expr.(type) {
	case *LogicalExpression:
		return &LogicalExpression{Op: n.Op, Left: withComparisons(n.Left, change), Right: withComparisons(n.Right, change)}
	case *NotExpression:
		return &NotExpression{Target: withComparisons(n.Target, change)}
	case *ComparisonExpression:
		changed := *n
		change(&changed)
		return &changed
	}
	return expr
}

// foldConstants takes the terms out of a condition that decide nothing, and
// takes the condition down to a constant where one of them decides it.
func foldConstants(expr ExpressionNode) ExpressionNode {
	switch n := expr.(type) {
	case *LogicalExpression:
		left, right := foldConstants(n.Left), foldConstants(n.Right)
		for _, side := range [][2]ExpressionNode{{left, right}, {right, left}} {
			if constant, ok := side[0].(*constantBoolExpression); ok {
				if constant.value == (n.Op == LogicalAnd) {
					return side[1]
				}
				return constant
			}
		}
		return &LogicalExpression{Op: n.Op, Left: left, Right: right}
	case *NotExpression:
		target := foldConstants(n.Target)
		if constant, ok := target.(*constantBoolExpression); ok {
			return &constantBoolExpression{value: !constant.value}
		}
		return &NotExpression{Target: target}
	}
	return expr
}

// rowAuthzReadIsBoundTo reports whether the executing plan is over this kind.
func rowAuthzReadIsBoundTo(ctx context.Context, concept string) bool {
	binding, _ := ctx.Value(rowAuthzBindingKey{}).(rowAuthzBinding)
	return binding.Concept != "" && binding.Concept == strings.TrimSpace(concept)
}

// readerIsShown reports whether a row that a read found counts for its reader:
// the row gate, where it cannot leave its answer to the plan. A tier that the
// gate cannot decide on one row is decided by a plan over the kind, which asks it
// beside the rest, and by nothing else.
func readerIsShown(ctx context.Context, node memorynodes.MemoryNode) bool {
	if asksWhatItIsNotTold(ctx, node.Concept) {
		return false
	}
	switch rowAuthzAdmits(ctx, node.Concept, node.ID, node.Payload) {
	case rowAuthzDeny:
		return false
	case rowAuthzUndecided:
		if !rowAuthzReadIsBoundTo(ctx, node.Concept) {
			return false
		}
	}
	return unplacedRowAllowed(ctx, node)
}

// shownAsItStands says of each of these rows whether the reader is shown it as it
// stands now. A read of an earlier time asks this beside the version of that time.
// A read of the present has asked it already and loads nothing here.
//
// A tier that the gate cannot decide on one row was asked of the version of then, by
// the plan, and nothing asks it of this one. So such a row is not shown.
func (e *MemQLEngine) shownAsItStands(ctx context.Context, ids []string, timestamp *time.Time) (func(id string) bool, error) {
	if timestamp == nil || len(ids) == 0 {
		return func(string) bool { return true }, nil
	}
	newest, err := e.loadLatestNodes(ctx, ids, nil)
	if err != nil {
		return nil, err
	}
	return func(id string) bool {
		node, ok := newest[id]
		return ok && admitRowAuthzTraversal(ctx, node)
	}, nil
}
