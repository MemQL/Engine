package memql

// query_required_arguments_gate_test.go -- a query answers what it was asked
// about. It needs no database: it reads what a call becomes.
//
// An optional argument narrows a list, and the query has an arm for a call
// without it (`args.status == nil || row.status == args.status`). An argument that
// a query requires says what the query is about, so a call that gives nothing else
// finds only what it names. An empty one names nothing, so nothing is what it finds,
// and with an arm for it the query would find every row. So would a query that finds
// a row by its id and does not require one.
//
// Such an arm can be written in many ways, and all of them come to the same: with
// an empty argument, the comparison with it is gone. So a query is called with a
// value and with an empty one, and the condition that the database is asked has
// to be the same but for the value.
//
// This holds for texts, times and lists of them. A number, a yes or no and one of a
// few named values are never empty, because a call without one is refused. Whether
// every arm asks for such an argument is not looked at. Neither is an arm that this
// call leaves shut: for an optional argument, for another caller, for a word in the
// place of an id. In the queries that show a client the rows of others those arms ask
// for it too, and the list has every field they compare with it.
// rowauthz_kinds_gate_test.go reads them in the filter as it is written (whoseRows).

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql/rowauthztest"
)

// askedFor is given for the text that is looked at, and besides for every other.
// They are times as well, for the arguments that want one.
const askedFor, besides = "2030-01-01T00:00:00Z", "2031-01-01T00:00:00Z"

// aValue finds a value in a condition, and theRowsId a comparison with the row's
// own id once the values are taken out.
var (
	aValue    = regexp.MustCompile(`\[[^\]]*\]|"[^"]*"`)
	theRowsId = regexp.MustCompile(`[(,]id(==|in)`)
)

// calledWith is the condition on its rows that a call of a query becomes. The
// owner of the instance calls, whom no rule of a kind keeps from asking.
func calledWith(engine *MemQLEngine, name string, args map[string]any) (ExpressionNode, error) {
	call, err := langparser.RenderCall(name, args)
	if err != nil {
		return nil, err
	}
	plan, err := engine.parseWithFunctionsAmbient("query "+call, engine.Functions(), auth.OriginInternal, engine.AmbientEnvelope(ownerRoleCtx("somebody")))
	if err != nil {
		return nil, err
	}
	return plan.Root, nil
}

// inEveryArm gathers what a condition asks of a row, which asks says for each
// comparison. It is nil if the condition finds a row that it asks nothing of.
func inEveryArm(condition ExpressionNode, negated bool, asks func(comparison ExpressionNode, negated bool) []string) []string {
	switch n := condition.(type) {
	case *NotExpression:
		return inEveryArm(n.Target, !negated, asks)
	case *LogicalExpression:
		left, right := inEveryArm(n.Left, negated, asks), inEveryArm(n.Right, negated, asks)
		if (n.Op == LogicalOr) != negated && (left == nil || right == nil) {
			return nil
		}
		return append(left, right...)
	}
	return asks(condition, negated)
}

// comparesWithIt says whether a comparison has the text in it that a call asks for.
func comparesWithIt(comparison ExpressionNode, _ bool) []string {
	if strings.Contains(canonicalExpression(comparison), askedFor) {
		return []string{askedFor}
	}
	return nil
}

// valueFor is a value for an argument with the text in it, and an empty one, or nil
// for an argument that is never empty.
func valueFor(arg *FunctionArgsField, text string) (value, empty any) {
	switch {
	case len(arg.Enum) > 0:
		return arg.Enum[0], nil
	case arg.Type == "array":
		return []any{text}, []any{}
	case arg.Type == "string", arg.Type == "datetime":
		return text, ""
	case strings.HasPrefix(arg.Type, "bool"):
		return true, nil
	}
	return 1, nil
}

// requiredArguments is what a call says at least: something besides what is asked
// for, in each argument that the query requires.
func requiredArguments(fn *Function) map[string]any {
	args := map[string]any{}
	for _, arg := range fn.ArgsSchema.Fields {
		if !arg.Optional {
			args[arg.Name], _ = valueFor(arg, besides)
		}
	}
	return args
}

// calledForNothing calls a query with each argument that it takes and then with
// an empty one, or without it where the query does not require it. It says what
// is wrong with that, and counts the arguments that narrow a list.
func calledForNothing(engine *MemQLEngine, name string, fn *Function) (narrowed int, problems []string) {
	if fn.ArgsSchema == nil {
		return 0, nil
	}
	for _, arg := range fn.ArgsSchema.Fields {
		value, empty := valueFor(arg, askedFor)
		if !arg.Optional && empty == nil {
			continue
		}
		args := requiredArguments(fn)
		args[arg.Name] = value
		asked, err := calledWith(engine, name, args)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s cannot be called with %s: %v", name, arg.Name, err))
			continue
		}
		if args[arg.Name] = empty; arg.Optional {
			delete(args, arg.Name)
		}
		left, err := calledWith(engine, name, args)
		if err != nil {
			continue // it is refused, and finds nothing
		}
		with, without := aValue.ReplaceAllString(canonicalExpression(asked), "…"), aValue.ReplaceAllString(canonicalExpression(left), "…")
		switch {
		case !arg.Optional && inEveryArm(asked, false, comparesWithIt) == nil:
			problems = append(problems, fmt.Sprintf("%s requires %s, and finds rows that it does not name. Ask for it in every arm of the filter", name, arg.Name))
		case with == without:
		case !arg.Optional:
			problems = append(problems, fmt.Sprintf("%s requires %s, and finds every row when it is empty. Take the arm for an empty one out", name, arg.Name))
		case theRowsId.MatchString(with) && !theRowsId.MatchString(without) && rowauthztest.NarrowedByIds[name] != arg.Name:
			problems = append(problems, fmt.Sprintf("%s finds a row by its id, and every row without %s. Require it, and take the arm for an empty one out", name, arg.Name))
		default:
			narrowed++
		}
	}
	return narrowed, problems
}

func TestAQueryHasNoArmForAnEmptyArgumentThatItRequires(t *testing.T) {
	engine := newQuietEngine(t)
	require.NoError(t, engine.Init(loadedConceptRegistry(t)))
	narrowed := 0
	engine.Functions().Range(func(name string, fn *Function) bool {
		if fn.FunctionKind == "query" {
			lists, problems := calledForNothing(engine, name, fn)
			narrowed += lists
			for _, problem := range problems {
				t.Error(problem)
			}
		}
		return true
	})
	// Lists are narrowed in this way, so a walk that finds no such arm in them
	// finds none anywhere.
	require.NotZero(t, narrowed)
	for name, ids := range rowauthztest.NarrowedByIds {
		fn, err := engine.Functions().Get(name)
		require.NoError(t, err)
		require.True(t, slices.ContainsFunc(fn.ArgsSchema.Fields, func(arg *FunctionArgsField) bool { return arg.Name == ids && arg.Optional }),
			"%s does not take %s, or requires it. Take it off the list", name, ids)
	}
}

// aQuery is one that is made up for a test, with its arguments and its filter.
type aQuery struct{ args, filter string }

func (aQuery) name(i int) string { return fmt.Sprintf("arms.found%d", i) }

// loadQueries is an engine with these queries in it. They read a kind of their
// own, so they stand whatever the engine's kinds say of their readers.
func loadQueries(t *testing.T, queries []aQuery) *MemQLEngine {
	t.Helper()
	var body strings.Builder
	for i, q := range queries {
		if !strings.Contains(q.filter, "paginate") {
			q.filter += "\n  paginate 50"
		}
		says := "@serverOnly"
		if strings.Contains(q.filter, "actor.") {
			says += "\n@actor"
		}
		fmt.Fprintf(&body, "/// Finds notes.\n%s\nquery note found%d {\n  args {\n    %s\n  }\n  filter row => %s\n  shape noteCard\n}\n\n",
			says, i, strings.ReplaceAll(q.args, ", ", "\n    "), q.filter)
	}
	loadedConceptRegistry(t) // so that what is put back at the end holds the tree
	before := memorynodes.All()
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	registerPack(t, "arms", map[string]string{
		"concepts.memql": "/// A note.\n@rowAuthz(clusterOwner)\n@belongsTo(cluster)\nconcept note {\n" +
			"  accountId string\n  inviterId string\n  inviteeId string\n  status    string\n}\n",
		"shapes.memql":  "/// What is shown of a note.\n@row\nshape note noteCard {\n  row.id\n  row.status\n}\n",
		"queries.memql": body.String(),
	})
	engine := newQuietEngine(t)
	require.NoError(t, engine.Init(loadedConceptRegistry(t)))
	return engine
}

func TestAnArmForAnEmptyArgumentIsFoundHoweverItIsWritten(t *testing.T) {
	const required, optional, others = "finds every row when it is empty", "every row without id", "finds rows that it does not name"
	queries := []struct{ args, filter, wrong string }{
		{"id string!", `row.id == args.id`, ""},
		{"ids []string!", `row.id in args.ids`, ""},
		{"accountId string!", `args.accountId == row.accountId && row.status == "pending"`, ""},
		{"accountId string!, status string", `row.accountId == args.accountId && (args.status == nil || row.status == args.status)`, ""},
		{"userId string!", `row.inviterId == args.userId || row.inviteeId == args.userId`, ""},
		{"accountId string!", `!(row.accountId != args.accountId || row.status == "pending")`, ""},

		{"id string!", `args.id == nil || row.id == args.id`, required},
		{"id string!", `nil == args.id || args.id == row.id`, required},
		{"id string!", `args.id == "" || row.id == args.id`, required},
		{"id string!", `!(args.id != nil) || row.id == args.id`, required},
		{"id string!", `!(args.id != nil && row.id != args.id)`, required},
		{"id string!", `args.id != nil ? row.id == args.id : true`, required},
		{"id string!", `trim(args.id) == "" || row.id == args.id`, required},
		{"id string!", `args.id in [""] || row.id == args.id`, required},
		{"id string!", `args.id.count() == 0 || row.id == args.id`, required},
		{"ids []string!", `args.ids.empty() || row.id in args.ids`, required},
		{"accountId string!", `nil == args.accountId || row.accountId == args.accountId`, required},
		{"accountId string!, status string!", `row.status == args.status && ("" == args.accountId || args.accountId == row.accountId)`, required},

		{"id string", `args.id == nil || row.id == args.id`, optional},
		{"id string", `nil == args.id || args.id == row.id`, optional},

		{"id string!", `row.id == args.id || row.status == "pending"`, others},
		{"accountId string!", `!(row.accountId != args.accountId && row.status == "pending")`, others},
		{"id string!", "row.status == \"pending\"\n  paginate 50\n  refine row => args.id == nil || row.id == args.id", others},
	}
	made := make([]aQuery, len(queries))
	for i, q := range queries {
		made[i] = aQuery{q.args, q.filter}
	}
	engine := loadQueries(t, made)
	for i, q := range queries {
		name := made[i].name(i)
		fn, err := engine.Functions().Get(name)
		require.NoError(t, err)
		_, problems := calledForNothing(engine, name, fn)
		if q.wrong == "" {
			require.Empty(t, problems, q.filter)
			continue
		}
		require.Len(t, problems, 1, q.filter)
		require.Contains(t, problems[0], q.wrong, q.filter)
	}
}
