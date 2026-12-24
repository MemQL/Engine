package memql

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"math/rand"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/component"
)

func parsedFilter(t testing.TB, filter string) ExpressionNode {
	t.Helper()
	expr, err := parseViaLangparser(filter)
	require.NoError(t, err, filter)
	require.NotNil(t, expr, filter)
	return expr
}

func TestTheKindsAReadCanReach(t *testing.T) {
	specs := map[string]ExpressionNode{
		"isRole":   parsedFilter(t, `concept==v1:rbac:role`),
		"isActive": parsedFilter(t, `payload.active==true`),
	}
	body := func(name string) ExpressionNode { return specs[name] }
	every := kindReach{every: true}
	only := func(names ...string) kindReach { return kindReach{names: names} }
	for _, tc := range []struct {
		filter ExpressionNode
		want   kindReach
	}{
		{parsedFilter(t, `concept==v1:rbac:role`), only("v1:rbac:role")},
		{parsedFilter(t, `concept in ["v1:rbac:role", "v1:rbac:grant", "v1:rbac:role"]`), only("v1:rbac:grant", "v1:rbac:role")},
		{parsedFilter(t, `concept==v1:rbac:role && payload.slug=="owner"`), only("v1:rbac:role")},
		{parsedFilter(t, `payload.slug=="owner" && concept==v1:rbac:role`), only("v1:rbac:role")},
		{parsedFilter(t, `concept==v1:rbac:role || concept==v1:rbac:grant`), only("v1:rbac:grant", "v1:rbac:role")},
		{parsedFilter(t, `(concept==v1:rbac:role || concept==v1:rbac:grant) && concept==v1:rbac:role`), only("v1:rbac:role")},
		{parsedFilter(t, `concept==v1:rbac:role && concept==v1:rbac:grant`), only()},
		{parsedFilter(t, `concept==v1:rbac:role && parentOf(id=="x")`), only("v1:rbac:role")},
		{&LogicalExpression{Op: LogicalAnd, Left: &SpecReferenceExpression{Name: "isRole"}, Right: &SpecReferenceExpression{Name: "isActive"}}, only("v1:rbac:role")},
		{&constantBoolExpression{value: false}, only()},

		{parsedFilter(t, `id=="v1:rbac:role:owner"`), every},
		{parsedFilter(t, `payload.slug=="owner"`), every},
		{parsedFilter(t, `concept!=v1:rbac:role`), every},
		{&NotExpression{Target: parsedFilter(t, `concept==v1:rbac:role`)}, every},
		{parsedFilter(t, `concept==v1:rbac:role || payload.slug=="owner"`), every},
		{parsedFilter(t, `concept==v1:rbac:role || id=="v1:rbac:grant:x"`), every},
		{parsedFilter(t, `parentOf(concept==v1:rbac:role)`), every},
		{&SpecReferenceExpression{Name: "isActive"}, every},
		{&SpecReferenceExpression{Name: "nobodyWroteIt"}, every},
		{&constantBoolExpression{value: true}, every},
	} {
		got := kindsReached(tc.filter, body)
		require.Equal(t, tc.want.every, got.every, canonicalExpression(tc.filter))
		require.ElementsMatch(t, tc.want.names, got.names, canonicalExpression(tc.filter))
	}
}

// The kinds a filter is taken to reach can be more than it finds rows of, and
// never less: a kind that is left out is not read.
func TestAFilterFindsNoRowOfAKindItIsNotTakenToReach(t *testing.T) {
	kinds := []string{"v1:rbac:role", "v1:rbac:grant", "v1:identity:user"}
	var rows []memorynodes.MemoryNode
	for _, kind := range kinds {
		for _, id := range []string{"a", "b"} {
			for _, slug := range []string{"owner", "other"} {
				rows = append(rows, memorynodes.MemoryNode{ID: kind + ":" + id, Concept: kind, Payload: []byte(fmt.Sprintf(`{"slug": %q}`, slug))})
			}
		}
	}
	terms := []ExpressionNode{
		parsedFilter(t, `concept==v1:rbac:role`), parsedFilter(t, `concept==v1:rbac:grant`),
		parsedFilter(t, `concept in ["v1:rbac:role", "v1:identity:user"]`), parsedFilter(t, `concept!=v1:rbac:role`),
		parsedFilter(t, `id=="v1:rbac:grant:a"`), parsedFilter(t, `payload.slug=="owner"`),
		&constantBoolExpression{value: true}, &constantBoolExpression{value: false},
	}
	draw := rand.New(rand.NewSource(1))
	var filter func(depth int) ExpressionNode
	filter = func(depth int) ExpressionNode {
		if depth == 0 || draw.Intn(4) == 0 {
			return terms[draw.Intn(len(terms))]
		}
		switch draw.Intn(5) {
		case 0:
			return &NotExpression{Target: filter(depth - 1)}
		case 1, 2:
			return &LogicalExpression{Op: LogicalOr, Left: filter(depth - 1), Right: filter(depth - 1)}
		default:
			return &LogicalExpression{Op: LogicalAnd, Left: filter(depth - 1), Right: filter(depth - 1)}
		}
	}
	narrowed := 0
	for range 20000 {
		expr := filter(4)
		reach := kindsReached(expr, nil)
		if reach.every {
			continue
		}
		narrowed++
		for _, row := range rows {
			found, err := nodeMatchesExpression(row, expr, map[string]map[string]any{})
			require.NoError(t, err)
			require.False(t, found && !slices.Contains(reach.names, row.Concept), "%s finds a row of %s, and is taken to reach %v", canonicalExpression(expr), row.Concept, reach.names)
		}
	}
	require.Greater(t, narrowed, 1000)
}

// A kind whose rule does not become a condition shows a read none of its rows.
// To whoever asks, that looks like a kind without any, so the log names the kind
// and says what went wrong. It repeats no value: one can be somebody's id.
func TestTheLogNamesAKindWhoseRuleIsNoCondition(t *testing.T) {
	const reader = "somebody"
	var log bytes.Buffer
	e := &MemQLEngine{Component: &component.Component{Logger: slog.New(slog.NewTextHandler(&log, nil))}}
	for _, tc := range []struct {
		name, kind, owner, says string
	}{
		{"a rule that is not whole", "v1:probe:unfinished", "", "names no owner field"},
		{"a person who is a row of a kind that has no such ids", "v1:probe:deep:kind", langparser.RowAuthzSelfOwnedField, "compares with an id"},
		{"a field the database is not asked for", "v1:probe:whole", "payload", "payload =="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log.Reset()
			registerProbeConcept(t, tc.kind, &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: tc.owner})
			require.True(t, e.readableKind(callerCtx(reader), tc.kind).always(false))
			require.Contains(t, log.String(), "level=ERROR")
			require.Contains(t, log.String(), "concept="+tc.kind+" ")
			require.Contains(t, log.String(), tc.says)
			require.NotContains(t, log.String(), reader)
		})
	}

	// Being shown nothing is an answer as well, and nothing went wrong.
	log.Reset()
	kinds := append(e.knownKinds(), "v1:probe:nobodyLoadedIt")
	require.Greater(t, len(kinds), 30)
	for _, kind := range kinds {
		for _, ctx := range []context.Context{context.Background(), callerCtx(reader), adminCtx()} {
			e.readableKind(ctx, kind)
		}
	}
	require.Empty(t, log.String())
}
