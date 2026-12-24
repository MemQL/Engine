package memql

// WHO MADE A ROW.
//
// A row says who wrote it (`createdBy`), and the event of a change says who made
// the change (`actor`). Where people share a record, that is part of the record. A
// kind that is open to everybody signed in (`public`) holds what is the
// deployment's own and no person's, and the name of its writer would be the one
// thing in such a row that is about somebody. So the row is told without the name,
// and the name is for whoever may read people: `read` on `principal`.
//
// A QUESTION ABOUT THE NAME tells as much as an answer that holds it. For whoever
// is not told the name, a read whose condition or order goes by it finds no row of
// such a kind, so what is counted, paged and left out is the same whatever the name
// is.
//
// Both are decided where a read decides which rows its reader is shown
// (rowauthz_readable.go). Everything that is made of the rows afterwards, a
// relationship that leads to the writer, a shape, a cursor, has rows that name
// nobody.

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// openToEverybody reports whether the kind says that everybody signed in reads
// its rows.
func openToEverybody(concept string) bool {
	decl := rowAuthzDeclFor(concept)
	return decl != nil && decl.Tier == langparser.RowAuthzPublic
}

// toldWhoMade reports whether this reader is told who made the rows of the kind.
func toldWhoMade(ctx context.Context, concept string) bool {
	return !openToEverybody(concept) || mayReadPeople(ctx)
}

// asTold is a row as this reader is told it.
func asTold(ctx context.Context, node memorynodes.MemoryNode) memorynodes.MemoryNode {
	if node.CreatedBy != "" && !toldWhoMade(ctx, node.Concept) {
		node.CreatedBy = ""
	}
	return node
}

type mayReadPeopleKey struct{ actor *auth.AccessContext }

type mayReadPeopleEntry struct {
	once  answerOnce
	reads bool
}

// mayReadPeople reports whether this reader holds the right to read people, as the
// gate of a query that asks for it would find. The server's own reads do. It is
// resolved once for a request.
func mayReadPeople(ctx context.Context) bool {
	if auth.OriginFromContext(ctx).IsInternal() {
		return true
	}
	resolve := func(ctx context.Context) bool {
		subject, ok := auth.SubjectFromContext(ctx)
		return ok && auth.CapableFor(ctx, subject, auth.VerbRead, auth.ResourcePrincipal)
	}
	memo, _ := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo)
	if memo == nil {
		return resolve(ctx)
	}
	key := mayReadPeopleKey{}
	key.actor, _ = auth.AccessFromContext(ctx)
	cached, _ := memo.access.LoadOrStore(key, &mayReadPeopleEntry{})
	entry := cached.(*mayReadPeopleEntry)
	entry.once.read(ctx, func(ctx context.Context) { entry.reads = resolve(ctx) })
	return entry.reads
}

type asksWhoMadeKey struct{}

// contextAskingWhoMade marks a read that goes by who made its rows.
func contextAskingWhoMade(ctx context.Context) context.Context {
	return context.WithValue(ctx, asksWhoMadeKey{}, true)
}

func asksWhoMade(ctx context.Context) bool {
	asks, _ := ctx.Value(asksWhoMadeKey{}).(bool)
	return asks
}

// asksWhatItIsNotTold reports whether the read goes by who made its rows, and its
// reader is not told that of this kind.
func asksWhatItIsNotTold(ctx context.Context, concept string) bool {
	return asksWhoMade(ctx) && !toldWhoMade(ctx, concept)
}

// goesByWhoMade reports whether the condition compares who made a row. It is asked
// of what the database is given: a comparison of the name is made of this column,
// however it was written, and values are never part of the text.
func (c compiledExpression) goesByWhoMade() bool {
	return strings.Contains(c.sql, `"createdBy"`)
}

// goesByWhoMade reports whether the order compares who made a row.
func (c *compiledSort) goesByWhoMade() bool {
	return c != nil && slices.ContainsFunc(c.fields, func(field compiledSortField) bool { return field.kind == sortFieldCreatedBy })
}

// AN ANSWER THAT IS KEPT for the next reader (planCacheSignature) is one for those
// who are told and another for those who are not, and who is told changes with a
// right that is given or taken. So the key says which it is, for a plan that names
// a kind that is open to everybody and for one that names no kind and can reach
// any. A relationship can lead any other plan to such a row, and that answer is
// not kept.

func keyedByWhoIsTold(plan *QueryPlan) bool {
	keyed := planIsUnbound(plan) || openToEverybody(plan.BoundConcept)
	collectConceptLiterals(plan.Root, func(concept string) { keyed = keyed || openToEverybody(concept) })
	return keyed
}

func holdsWhatItsKeyDoesNotSay(plan *QueryPlan, bundle *memqlv1.GraphBundle) bool {
	return !keyedByWhoIsTold(plan) && slices.ContainsFunc(bundle.GetNodes(), func(node *memqlv1.MemoryNode) bool { return openToEverybody(node.GetConcept()) })
}

// SubscriptionTellsWhoMade reports whether the event of a change to a row of this
// kind says who made it on this stream. ctx is the stream's own
// (SubscriptionRankContext). What a stream keeps for its life would outlast a right
// that is taken away, so this is asked of its memo's child, at most two seconds old.
func SubscriptionTellsWhoMade(ctx context.Context, access *auth.AccessContext, concept string) bool {
	if !openToEverybody(concept) {
		return true
	}
	ctx = subscriptionReadContext(ctx, access)
	if memo, _ := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo); memo != nil {
		ctx = context.WithValue(ctx, accountScopeMemoKey{}, recentAccountScopeMemo(memo, time.Now()))
	}
	return mayReadPeople(auth.ContextWithGrantMemo(ctx))
}
