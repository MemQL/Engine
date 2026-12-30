package memql

// rowauthz_kinds_gate_test.go -- who reads each kind of record, written down a
// second time, and what no answer shows. It needs no database: it reads
// declarations.
//
// The tests that ask who reads a record go by what its kind declares, so they
// agree with whatever that is. Here each kind stands by name with its tier, the
// way the kinds the server writes stand in server_written_kinds_gate_test.go. A
// tier that lets somebody else in is a decision, and so is a kind that is new,
// and each is made in two places.

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql/rowauthztest"
)

// readByWhom is every kind, with the annotation as it stands above its concept.
// The words of a reason are left out: they may change with nobody reading more.
var readByWhom = map[string]string{
	"v1:accounts:account":           `@rowAuthz(owner="ownerUserId", rankVisible, unowned="admin", clusterOwner)`,
	"v1:cluster:cluster":            `@rowAuthz(clusterOwner, rankFloor="admin")`,
	"v1:cluster:database":           `@rowAuthz(clusterOwner)`,
	"v1:cluster:identityProvider":   `@rowAuthz(clusterOwner)`,
	"v1:cluster:license":            `@rowAuthz(clusterOwner)`,
	"v1:cluster:node":               `@rowAuthz(clusterOwner, rankFloor="admin")`,
	"v1:cluster:nodeType":           `@rowAuthz(clusterOwner, rankFloor="admin")`,
	"v1:cluster:spawnEvent":         `@rowAuthz(clusterOwner, rankFloor="admin")`,
	"v1:common:attachment":          `@rowAuthz(owner="uploadedBy")`,
	"v1:identity:accessRequest":     `@rowAuthz(gatedQueries)`,
	"v1:identity:approvalLink":      `@rowAuthz(gatedQueries)`,
	"v1:identity:approvalRequest":   `@rowAuthz(gatedQueries)`,
	"v1:identity:account":           `@rowAuthz(owner="ownerUserId")`,
	"v1:identity:auditEvent":        `@rowAuthz(clusterOwner)`,
	"v1:identity:authActivity":      `@rowAuthz(owner="actorUserId", gatedQueries)`,
	"v1:identity:authCode":          `@rowAuthz(gatedQueries)`,
	"v1:identity:authSession":       `@rowAuthz(owner="userId", gatedQueries)`,
	"v1:identity:clusterSettings":   `@rowAuthz(gatedQueries)`,
	"v1:identity:connectTicket":     `@rowAuthz(gatedQueries)`,
	"v1:identity:deviceCode":        `@rowAuthz(gatedQueries)`,
	"v1:identity:enrolmentToken":    `@rowAuthz(gatedQueries)`,
	"v1:identity:group":             `@rowAuthz(owner="ownerUserId", rankVisible, unowned="admin", account="accountId", clusterOwner)`,
	"v1:identity:groupMembership":   `@rowAuthz(owner="ownerUserId", rankVisible, unowned="admin", account="accountId", clusterOwner)`,
	"v1:identity:identity":          `@rowAuthz(owner="userId", gatedQueries)`,
	"v1:identity:invitation":        `@rowAuthz(gatedQueries)`,
	"v1:identity:magicLinkRequest":  `@rowAuthz(gatedQueries)`,
	"v1:identity:oauthClient":       `@rowAuthz(gatedQueries)`,
	"v1:identity:user":              `@rowAuthz(owner="id", gatedQueries)`,
	"v1:platform:automationNode":    `@rowAuthz(public, requiresIdentity, reason="…")`,
	"v1:platform:dataOrigin":        `@rowAuthz(clusterOwner)`,
	"v1:platform:globalSecret":      `@rowAuthz(clusterOwner)`,
	"v1:platform:globalVariable":    `@rowAuthz(public, requiresIdentity, reason="…")`,
	"v1:platform:inboundRequest":    `@rowAuthz(clusterOwner)`,
	"v1:platform:outboundRequest":   `@rowAuthz(clusterOwner)`,
	"v1:platform:partitionSecret":   `@rowAuthz(clusterOwner)`,
	"v1:platform:partitionVariable": `@rowAuthz(public, requiresIdentity, reason="…")`,
	"v1:rbac:capability":            `@rowAuthz(public, requiresIdentity, reason="…")`,
	"v1:rbac:grant":                 `@rowAuthz(clusterOwner, rankFloor="admin")`,
	"v1:rbac:permissionSet":         `@rowAuthz(clusterOwner, rankFloor="admin")`,
	"v1:rbac:personSet":             `@rowAuthz(clusterOwner, rankFloor="admin")`,
	"v1:rbac:role":                  `@rowAuthz(public, requiresIdentity, reason="…")`,
	"v1:rbac:tick":                  `@rowAuthz(clusterOwner, rankFloor="admin")`,
}

var readers = kindList{"readByWhom", readByWhom, rowAuthzAsDeclared,
	"so nothing says who reads its rows. Put it back above the concept",
	"It says who reads the kind, and who writes it where the server does not",
	"so nothing says who reads its rows. Say it above the concept with @rowAuthz, and add the kind to readByWhom"}

// rowAuthzAsDeclared is the annotation of a kind, or "" for a kind that has
// none.
func rowAuthzAsDeclared(c *concept.Concept) string {
	if c.RowAuthz == nil {
		return ""
	}
	says := *c.RowAuthz
	if says.Reason != "" {
		says.Reason = "…"
	}
	text, err := langparser.FormatRowAuthz(says)
	if err != nil {
		return err.Error()
	}
	return text
}

func TestEveryKindSaysWhoReadsItAsListed(t *testing.T) {
	loadedConceptRegistry(t)
	for _, problem := range readers.problems(concept.All()) {
		t.Error(problem)
	}
}

func TestTheListOfWhoReadsAKindNoticesAChange(t *testing.T) {
	tier := func(change func(*langparser.RowAuthzDecl)) func(*concept.Concept) {
		return func(c *concept.Concept) {
			says := *c.RowAuthz
			change(&says)
			c.RowAuthz = &says
		}
	}
	readers.notices(t, []aChange{
		{"nothing is changed", "v1:identity:user", func(*concept.Concept) {}, ""},
		{"a reason is worded otherwise", "v1:rbac:role",
			tier(func(says *langparser.RowAuthzDecl) { says.Reason = "Another one." }), ""},
		{"a kind says nothing any more", "v1:identity:auditEvent",
			func(c *concept.Concept) { c.RowAuthz = nil }, "has lost @rowAuthz(clusterOwner), so"},
		{"a kind is opened", "v1:identity:invitation",
			func(c *concept.Concept) {
				c.RowAuthz = &langparser.RowAuthzDecl{Tier: langparser.RowAuthzPublic, Reason: "It is no secret."}
			}, `says @rowAuthz(public, reason="…"), and readByWhom has @rowAuthz(gatedQueries)`},
		{"a role is let in", "v1:cluster:database",
			tier(func(says *langparser.RowAuthzDecl) { says.RankFloor = "reader" }), `says @rowAuthz(clusterOwner, rankFloor="reader"), and`},
		{"whoever outranks a person is let in", "v1:identity:identity",
			tier(func(says *langparser.RowAuthzDecl) { says.RankVisible = true }), `says @rowAuthz(owner="userId", rankVisible, gatedQueries), and`},
		{"a public kind forgets that a reader is signed in", "v1:platform:globalVariable",
			tier(func(says *langparser.RowAuthzDecl) { says.RequiresIdentity = false }), `says @rowAuthz(public, reason="…"), and`},
		{"a kind is gone", "v1:identity:deviceCode", nil, "and there is no such kind"},
	})
	t.Run("a kind is new", func(t *testing.T) {
		kinds := concept.All()
		kinds["v1:identity:note"] = &concept.Concept{Name: "v1:identity:note", RowAuthz: &langparser.RowAuthzDecl{Tier: langparser.RowAuthzOwned, Owner: "userId"}}
		require.Equal(t, []string{`v1:identity:note says @rowAuthz(owner="userId") and is not in readByWhom. Add it there, with the annotation as it stands`}, readers.problems(kinds))
		kinds["v1:identity:note"] = &concept.Concept{Name: "v1:identity:note"}
		require.Equal(t, []string{`v1:identity:note is new and says nothing, so nothing says who reads its rows. ` +
			`Say it above the concept with @rowAuthz, and add the kind to readByWhom`}, readers.problems(kinds))
		require.Empty(t, writers.problems(kinds), "a kind that is not the server's to write says so by saying nothing")
	})
}

// rowauthztest.Reads is the rest of readByWhom. A kind that says gatedQueries leaves
// its rows to what its queries say: who may call one, whose rows it answers with and
// how much of a row it shows.

func TestEveryQueryThatDecidesWhoReadsAKindIsListed(t *testing.T) {
	engine := newQuietEngine(t)
	require.NoError(t, engine.Init(loadedConceptRegistry(t)))
	says, shows := map[string]rowauthztest.Read{}, map[string]string{}
	engine.Functions().Range(func(name string, fn *Function) bool {
		tier := rowAuthzDeclFor(fn.BoundConcept)
		if fn.FunctionKind == "query" && tier != nil && tier.AdmitsGatedQueries() && statesWhoMayCall(fn) && !fn.ServerOnly {
			read, shown := ofOthers(t, engine, name, fn)
			if says[name] = read; shown != "" {
				shows[read.Shape] = shown
			}
		}
		return true
	})
	require.Equal(t, rowauthztest.Reads, says, "what each query says is who reads which rows. If a change is meant, make it in rowauthztest.Reads too, "+
		"ask for the right that the operation beside the query asks for, and for the row or the person that the query is about in every arm of its filter, "+
		"with == or in")
	require.Equal(t, rowauthztest.Shapes, shows, "what each shape shows is shown to whoever may call a query of rowauthztest.Reads that answers in it. If a "+
		"change is meant, make it in rowauthztest.Shapes too, and show no more of a row than they have a use for")
}

// ofOthers is what a query says of the rows it shows, and what it shows of one.
func ofOthers(t *testing.T, engine *MemQLEngine, name string, fn *Function) (says rowauthztest.Read, shows string) {
	t.Helper()
	c, err := concept.Get(fn.BoundConcept)
	require.NoError(t, err, name)
	says = rowauthztest.Read{Who: whoMayCall(fn), Whose: whoseRows(t, engine, name, fn), Shape: "every field of " + c.Name}
	switch answer := fn.Expr.(type) {
	case *CountExpression:
		says.Shape = "a number"
	case *ShapeExpression:
		says.Shape = answer.TemplateName
	}
	fields := slices.Clone(shownBy(t, engine, fn, c))
	slices.Sort(fields)
	return says, strings.Join(slices.Compact(fields), " ")
}

// whoseRows is what the rows have in common that a query answers with: by argument
// that it requires, the fields of which one holds what a call says there.
//
// The condition that a call becomes says which fields these are. What the call does
// not open is gone from it by then: an arm for another argument, for somebody else who
// calls, or for a word in the place of an id. So the filter is read as it is written
// as well. There every arm compares the row with the argument, and the fields it does
// that with count too.
func whoseRows(t *testing.T, engine *MemQLEngine, name string, fn *Function) map[string]string {
	t.Helper()
	if fn.ArgsSchema == nil || fn.V1Filter == nil {
		return nil
	}
	var whose map[string]string
	for _, arg := range fn.ArgsSchema.Fields {
		args, written := requiredArguments(fn), everyArmAsksFor(fn.V1Filter.Params[0], arg.Name, fn.V1Filter.Body, false)
		if args[arg.Name] == nil || written == nil {
			continue
		}
		args[arg.Name], _ = valueFor(arg, askedFor)
		condition, err := calledWith(engine, name, args)
		require.NoError(t, err, name)
		if fields := inEveryArm(condition, false, fieldHoldingIt); fields != nil {
			if whose == nil {
				whose = map[string]string{}
			}
			fields = append(fields, written...)
			slices.Sort(fields)
			whose[arg.Name] = strings.Join(slices.Compact(fields), " ")
		}
	}
	return whose
}

// everyArmAsksFor is the fields of a row that a filter, as it is written, compares with
// an argument, with == or in. It is nil if the filter finds a row without that.
func everyArmAsksFor(row, arg string, filter ast.ExpressionNode, negated bool) []string {
	asks := func(part ast.ExpressionNode, negated bool) []string { return everyArmAsksFor(row, arg, part, negated) }
	both := func(one, other []string) []string {
		if one == nil || other == nil {
			return nil
		}
		return append(one, other...)
	}
	switch n := ast.Unparen(filter).(type) {
	case *ast.UnaryExpr:
		if n.Op == "!" {
			return asks(n.Operand, !negated)
		}
	case *ast.TernaryExpr:
		return both(append(asks(n.Condition, false), asks(n.Then, negated)...), append(asks(n.Condition, true), asks(n.Else, negated)...))
	case *ast.BinaryExpr:
		left, right := ast.Unparen(n.Left), ast.Unparen(n.Right)
		switch {
		case n.Op == "&&" && !negated, n.Op == "||" && negated:
			return append(asks(left, negated), asks(right, negated)...)
		case n.Op == "&&", n.Op == "||":
			return both(asks(left, negated), asks(right, negated))
		case n.Op == "==" && !negated, n.Op == "!=" && negated:
			if isTheArgument(arg, left) {
				left, right = right, left
			}
			return fieldComparedWith(row, arg, left, right)
		case n.Op == "in" && !negated:
			return fieldComparedWith(row, arg, left, right)
		}
	}
	return nil
}

// fieldComparedWith is the field on the one side, by its path in the row, where the
// argument stands on the other.
func fieldComparedWith(row, arg string, side, given ast.ExpressionNode) []string {
	member, ok := side.(*ast.MemberExpr)
	if !ok || !isTheArgument(arg, given) {
		return nil
	}
	root, path, ok := memberChain(member)
	if !ok || root.Name != row {
		return nil
	}
	names := make([]string, len(path))
	for i, part := range path {
		names[i] = part.name
	}
	return []string{strings.TrimPrefix(strings.Join(names, "."), "payload.")}
}

// isTheArgument is true of an argument as a call gives it, and of the long or the
// short form of an id that it gives.
func isTheArgument(arg string, side ast.ExpressionNode) bool {
	if id, ok := side.(*ast.CallExpr); ok && id.Receiver == nil && (id.Name == "canonicalId" || id.Name == "shortId") && len(id.Args) > 0 {
		side = ast.Unparen(id.Args[0])
	}
	given, ok := side.(*ast.MemberExpr)
	if !ok {
		return false
	}
	root, path, ok := simpleRootPath(given)
	return ok && root == "args" && slices.Equal(path, []string{arg})
}

// fieldHoldingIt is the field of a row that a comparison finds only where it holds
// what a call asks for.
func fieldHoldingIt(comparison ExpressionNode, negated bool) []string {
	is, ok := comparison.(*ComparisonExpression)
	if !ok || is.TextConcat != nil {
		return nil
	}
	values := []any{is.Value}
	switch {
	case is.Operator == OpEq && !negated, is.Operator == OpNe && negated:
	case is.Operator == OpIn && !negated, is.Operator == OpOut && negated:
		values, _ = is.Value.([]any)
	default:
		return nil
	}
	if len(values) == 0 || slices.ContainsFunc(values, func(value any) bool { return !strings.Contains(fmt.Sprint(value), askedFor) }) {
		return nil
	}
	return []string{strings.TrimPrefix(strings.Join(is.Field.Parts, "."), "payload.")}
}

func TestWhoseRowsAQueryAnswersWithIsReadFromWhatItAsks(t *testing.T) {
	type asked = map[string]string
	queries := []struct {
		args, filter string
		whose        asked
	}{
		{"id string!", `row.id == args.id`, asked{"id": "id"}},
		{"ids []string!", `row.status == "pending" && row.id in args.ids`, asked{"ids": "id"}},
		{"accountId string!", `!(args.accountId != row.accountId || row.status == "pending")`, asked{"accountId": "accountId"}},
		{"accountId string!", `row.accountId == canonicalId(args.accountId, "v1:arms:note") || row.accountId == shortId(args.accountId)`, asked{"accountId": "accountId"}},
		{"userId string!", `row.inviterId == args.userId || row.inviteeId == args.userId`, asked{"userId": "inviteeId inviterId"}},
		{"userId string!, accountId string!", `row.inviterId == args.userId && row.accountId == args.accountId`, asked{"userId": "inviterId", "accountId": "accountId"}},
		{"accountId string!, status string", `row.accountId == args.accountId && (args.status == nil || row.status == args.status)`, asked{"accountId": "accountId"}},
		{"userId string!, open bool", `args.open == true ? row.inviterId == args.userId && row.status == "open" : args.userId == row.inviterId`, asked{"userId": "inviterId"}},
		// An arm that something else opens may compare another field with the argument.
		{"userId string!, byStatus bool", `(args.byStatus == true && row.status == args.userId) || row.inviterId == args.userId`, asked{"userId": "inviterId status"}},
		{"userId string!, made bool", `row.inviterId == args.userId || args.made == true && args.userId == row.createdBy`, asked{"userId": "createdBy inviterId"}},
		{"userId string!, byStatus bool", `args.byStatus == true ? row.status == args.userId : row.inviterId == args.userId`, asked{"userId": "inviterId status"}},
		{"ids []string!, byAccount bool", `!((args.byAccount != true || !(row.accountId in args.ids)) && !(row.id in args.ids))`, asked{"ids": "accountId id"}},
		{"userId string!", `args.userId == "all" && row.status == args.userId || row.inviterId == canonicalId(args.userId, "v1:arms:note")`, asked{"userId": "inviterId status"}},
		{"userId string!", `actor.role == "reader" && row.accountId == shortId(args.userId) || row.inviterId == args.userId`, asked{"userId": "accountId inviterId"}},

		{"id string!", `row.status == "pending" && args.id != ""`, nil},
		{"id string!", `row.id == args.id || row.status == "pending"`, nil},
		{"id string!", `row.id != args.id`, nil},
		{"id string!", `!(row.id == args.id)`, nil},
		{"accountId string!", `row.accountId >= args.accountId`, nil},
		{"status string!", `row.status in ["pending", args.status]`, nil},
		{"status string!", `row.status.includes(args.status, true)`, nil},
		{"id string", `args.id == nil || row.id == args.id`, nil},

		// Something else that a caller says opens an arm.
		{"userId string!, all bool", `args.all == true || row.inviterId == args.userId`, nil},
		{"userId string!, rank int", `args.rank == 400 || row.inviterId == args.userId`, nil},
		{"userId string!, search string", `args.search != nil && row.status.includes(args.search, true) || row.inviterId == args.userId`, nil},
		{"userId string!, status string", `args.status != nil && row.status == args.status || row.inviterId == args.userId`, nil},
		{"userId string!, scope enum(\"one\",\"all\")", `args.scope == "all" || row.inviterId == args.userId`, nil},
		{"userId string!, since datetime", `args.since != nil || row.inviterId == args.userId`, nil},
		{"userId string!, word string", `args.word == "everybody" || row.inviterId == args.userId`, nil},
		{"userId string!, other string", `args.other != nil && row.inviteeId == args.other || row.inviterId == args.userId`, nil},
		{"userId string!, other string", `row.inviterId == (args.other ?? args.userId)`, nil},
		{"userId string!, ids []string", `args.ids != nil && row.id in args.ids || row.inviterId == args.userId`, nil},
		// So does a word in the place of an id.
		{"userId string!", `args.userId == "*" || row.inviterId == args.userId`, nil},
		{"userId string!", `args.userId in ["*", "all"] || row.inviterId == args.userId`, nil},
		{"userId string!", `args.userId == "all" ? true : row.inviterId == args.userId`, nil},
		// So does who is calling.
		{"userId string!", `actor.role == "reader" || row.inviterId == args.userId`, nil},
		{"userId string!", `actor.role == "server" || row.inviterId == args.userId`, nil},
		{"userId string!", `actor.userId == "v1:identity:user:one" || row.inviterId == args.userId`, nil},
		{"userId string!", `args.userId == actor.userId || row.inviterId == args.userId`, nil},
		{"userId string!", `args.userId == shortId(actor.userId) || row.inviterId == args.userId`, nil},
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
		assert.Equal(t, q.whose, whoseRows(t, engine, name, fn), q.filter)
	}
}

// A query shows more when it answers with the rows of somebody who was not asked
// about, when it answers in another shape, and when its shape gains a field. Each is
// a change of what stands on the lists.
func TestTheListOfReadsOfOthersNoticesAChange(t *testing.T) {
	const name, card = "identity.userDisplayById", "identity.userDisplayCard"
	listed := rowauthztest.Reads[name]
	loadedConceptRegistry(t)
	user, err := concept.Get(conceptIdentityUser)
	require.NoError(t, err)
	everyField := slices.Sorted(slices.Values(user.DeclaredFields()))
	for _, tc := range []struct {
		what   string
		change func(t *testing.T, engine *MemQLEngine, fn *Function)
		is     rowauthztest.Read
		shows  string
	}{
		{"nothing is changed", func(*testing.T, *MemQLEngine, *Function) {}, listed, rowauthztest.Shapes[card]},
		{"it answers in another shape", func(_ *testing.T, _ *MemQLEngine, fn *Function) {
			whole := *fn.Expr.(*ShapeExpression)
			whole.TemplateName = "identity.userFull"
			fn.Expr = &whole
		}, rowauthztest.Read{Who: listed.Who, Whose: listed.Whose, Shape: "identity.userFull"}, rowauthztest.Shapes["identity.userFull"]},
		{"its shape gains a field", func(t *testing.T, engine *MemQLEngine, fn *Function) {
			shape, ok := engine.shapes.Get(card)
			require.True(t, ok)
			more := *shape
			more.Template = maps.Clone(shape.Template)
			more.Template["suspendedAt"] = `node(\"payload.suspendedAt\")` // not marked @pii
			more.Template["createdBy"] = `node(\"createdBy\")`
			require.NoError(t, engine.shapes.Upsert(&more))
		}, listed, "createdBy displayName id suspendedAt"},
		{"it has no shape", func(_ *testing.T, _ *MemQLEngine, fn *Function) {
			fn.Expr = fn.Expr.(*ShapeExpression).Target
		}, rowauthztest.Read{Who: listed.Who, Whose: listed.Whose, Shape: "every field of " + conceptIdentityUser}, strings.Join(everyField, " ")},
		{"it answers with everybody who is active", func(t *testing.T, engine *MemQLEngine, fn *Function) {
			everybody, err := engine.Functions().Get("identity.userCount")
			require.NoError(t, err)
			cards := *fn.Expr.(*ShapeExpression)
			cards.Target = everybody.Expr.(*CountExpression).Target
			fn.Expr = &cards
		}, rowauthztest.Read{Who: listed.Who, Shape: card}, rowauthztest.Shapes[card]},
		{"whoever reads the catalogs may call it", func(_ *testing.T, _ *MemQLEngine, fn *Function) {
			fn.RequiresCapability.Resource = "role"
		}, rowauthztest.Read{Who: `@requiresCapability("read", "role")`, Whose: listed.Whose, Shape: card}, rowauthztest.Shapes[card]},
	} {
		t.Run(tc.what, func(t *testing.T) {
			engine := newQuietEngine(t)
			require.NoError(t, engine.Init(loadedConceptRegistry(t)))
			fn, err := engine.Functions().Get(name)
			require.NoError(t, err)
			changed := *fn
			tc.change(t, engine, &changed)
			require.NoError(t, engine.functions.Upsert(&changed))
			says, shows := ofOthers(t, engine, name, &changed)
			require.Equal(t, tc.is, says)
			require.Equal(t, tc.shows, shows)
		})
	}
}

// whoMayCall is what a construct says of who may call it, as it stands above it.
func whoMayCall(fn *Function) string {
	var says []string
	if right := fn.RequiresCapability; right.declared() {
		says = append(says, fmt.Sprintf(`@requiresCapability(%q, %q)`, right.Verb, right.Resource))
	}
	if fn.RequiresRank != "" {
		says = append(says, fmt.Sprintf(`@requiresRank(%q)`, fn.RequiresRank))
	}
	return strings.Join(says, " ")
}

// A public kind of this tree is public to whoever is signed in. The public kinds
// are all that a caller who has not signed in may read, so one that does not ask
// for more is read by everybody who reaches the node.
func TestAPublicKindIsReadByNobodyWhoHasNotSignedIn(t *testing.T) {
	loadedConceptRegistry(t)
	kinds := concept.All()
	open, problems := readBeforeSigningIn(kinds)
	require.NotZero(t, open, "no kind is public, so this asked nothing")
	for _, problem := range problems {
		t.Error(problem)
	}

	forgetful := *kinds["v1:rbac:role"]
	forgetful.RowAuthz = &langparser.RowAuthzDecl{Tier: langparser.RowAuthzPublic, Reason: "It is no secret."}
	kinds["v1:rbac:role"] = &forgetful
	_, problems = readBeforeSigningIn(kinds)
	require.Equal(t, []string{`v1:rbac:role is read by somebody who has not signed in. Say @rowAuthz(public, requiresIdentity, reason="...")`}, problems)
}

// readBeforeSigningIn counts the public kinds, and names those that do not ask
// for a reader who is signed in.
func readBeforeSigningIn(kinds map[string]*concept.Concept) (public int, problems []string) {
	for name, c := range kinds {
		if c.RowAuthz == nil || c.RowAuthz.Tier != langparser.RowAuthzPublic {
			continue
		}
		public++
		if !c.RowAuthz.RequiresIdentity {
			problems = append(problems, name+` is read by somebody who has not signed in. Say @rowAuthz(public, requiresIdentity, reason="...")`)
		}
	}
	return public, problems
}

// What is stored of a token, a code or a key is a digest, and the row it belongs
// to is found by it. `credentials` holds them. Nobody has a use for one in an
// answer, the person whose it is no more than anybody else, so no query a client
// may call shows one, and none shows a value that is kept encrypted.

func TestNoAnswerToAClientShowsADigestOrASecret(t *testing.T) {
	engine := newQuietEngine(t)
	require.NoError(t, engine.Init(loadedConceptRegistry(t)))
	toTheServer := 0
	engine.Functions().Range(func(name string, fn *Function) bool {
		if fn.FunctionKind != "query" {
			return true
		}
		c, err := concept.Get(fn.BoundConcept)
		require.NoError(t, err, name)
		for _, field := range shownBy(t, engine, fn, c) {
			switch {
			case !isADigestOrASecret(c, field):
			case fn.ServerOnly:
				toTheServer++
			default:
				t.Errorf("%s answers a client with %s of %s. Take the field out of its shape, or say @serverOnly on the query", name, field, c.Name)
			}
		}
		return true
	})
	// The server looks up what somebody signs in with, so its own queries show
	// some, and a walk that finds none there finds none anywhere.
	require.NotZero(t, toTheServer)
}

// ofTheRow finds what a shape shows of a row: a field, or something that the row
// says of itself.
var ofTheRow = regexp.MustCompile(`node\(\\"(?:payload\.)?([\w.]+)\\"\)`)

// shownBy is what a query answers with of a row: what its shape shows, or every
// field of its kind for a query that has no shape. A count shows no row.
func shownBy(t *testing.T, engine *MemQLEngine, fn *Function, c *concept.Concept) []string {
	t.Helper()
	switch answer := fn.Expr.(type) {
	case *CountExpression:
		return nil
	case *ShapeExpression:
		shape, ok := engine.shapes.Get(answer.TemplateName)
		require.True(t, ok, "%s names the shape %q, which is not loaded", fn.Name, answer.TemplateName)
		var fields []string
		var look func(value any)
		look = func(value any) {
			switch value := value.(type) {
			case string:
				found := ofTheRow.FindAllStringSubmatch(value, -1)
				require.NotEmpty(t, found, "the shape %s shows %s, which is not read here", answer.TemplateName, value)
				for _, one := range found {
					if one[1] == "payload" {
						fields = append(fields, c.DeclaredFields()...)
					} else {
						fields = append(fields, one[1])
					}
				}
			case map[string]any:
				for _, inner := range value {
					look(inner)
				}
			case []any:
				for _, inner := range value {
					look(inner)
				}
			}
		}
		look(shape.Template)
		return fields
	}
	return c.DeclaredFields()
}

// isADigestOrASecret goes by what the field is called, and by @secret. The
// prevEventHash of an audit event is the digest of the event before it, by which
// a reader sees that none is missing.
func isADigestOrASecret(c *concept.Concept, path string) bool {
	field := path[strings.LastIndex(path, ".")+1:]
	if c.Name == "v1:identity:auditEvent" && field == "prevEventHash" {
		return false
	}
	for _, secret := range c.SecretFields() {
		if path == secret {
			return true
		}
	}
	return path == "credentials" || strings.HasSuffix(field, "Hash")
}
