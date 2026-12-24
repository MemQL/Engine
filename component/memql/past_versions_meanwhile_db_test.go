package memql

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// WHAT HAPPENS WHILE A READ GOES ON. A read sends one statement after another, and
// between them rows are written, handed on and deleted. Every row that nothing happens
// to is on one page of what its reader reads, and in its place.

type (
	meanwhileKey struct{}
	failsKey     struct{}
)

// meanwhile tells of each statement to whoever waits for one under its context, and
// lets the statements fail that somebody there says are to.
type meanwhile struct{}

func (meanwhile) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	if fails, _ := ctx.Value(failsKey{}).(func() bool); fails != nil && fails() {
		over, end := context.WithCancel(ctx)
		end()
		return over
	}
	return ctx
}

func (meanwhile) AfterQuery(ctx context.Context, event *bun.QueryEvent) {
	if do, _ := ctx.Value(meanwhileKey{}).(func(statement string)); do != nil {
		do(event.Query)
	}
}

// scansTheBooks tells a statement that looks for books from one that loads them, which
// names each by its id.
func scansTheBooks(statement string) bool { return strings.Contains(statement, "'"+bookKind+"'") }

// afterEachScan is a context in which something is done after each scan of the books. It
// is told how many there have been.
func afterEachScan(ctx context.Context, do func(n int)) context.Context {
	n := 0
	return context.WithValue(ctx, meanwhileKey{}, func(statement string) {
		if scansTheBooks(statement) {
			n++
			do(n)
		}
	})
}

// eachPage reads a statement to its last page.
func eachPage(t *testing.T, e *MemQLEngine, ctx context.Context, statement string, do func(ids []string)) {
	t.Helper()
	cursor := ""
	for n := 0; n == 0 || cursor != ""; n++ {
		require.Less(t, n, 50, "%s has no last page", statement)
		page, err := e.Execute(ContextWithFreshRead(ContextWithCursor(ctx, cursor)), statement)
		require.NoError(t, err, statement)
		var ids []string
		for _, id := range page.Bundle.GetRootIds() {
			ids = append(ids, BareShortId(id))
		}
		do(ids)
		cursor = page.Meta.Cursor
	}
}

// Eighteen books are read in fours, in each order that there is. After a scan something
// happens to one of the books that it has found: after the first scan alone, or after
// every one.
func TestNoRowIsPassedOverWhateverHappensMeanwhile(t *testing.T) {
	e := lendingEngine(t)
	e.database().AddQueryHook(meanwhile{})
	e.config.MaxResults, e.config.MaxWindow = 4, 4
	reader := ownSession(t, e, "wri", auth.RoleWriter)

	// The older versions of the books stand the other way round.
	const many, shelf = 18, shelfKind + ":one"
	began := time.Now().Add(-10 * time.Hour)
	minute := func(n int) time.Time { return began.Add(time.Duration(n) * time.Minute) }
	name := func(n int) string { return fmt.Sprintf("book-%02d", n) }
	forward, back := func(n int) int { return n }, func(n int) int { return -n }
	label := func(n int) int { return 7 * n % many }
	version := func(n int, at time.Time, person string) memorynodes.MemoryNode {
		return aVersion(t, bookKind, name(n), at, aHolder{person: person}.of(map[string]any{
			"title": "a book", "label": string(rune('a' + label(n))), "shelfId": shelf}))
	}
	write := func(versions ...memorynodes.MemoryNode) { writeVersions(t, e, versions) }
	deleted := func(books string, since time.Time) {
		_, err := e.database().ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id LIKE ? AND "createdAt" > ?`, bookKind+":"+books, since)
		require.NoError(t, err)
	}
	var versions []memorynodes.MemoryNode
	for n := range many {
		versions = append(versions, version(n, minute(n), "wri"), version(n, minute(100-n), "wri"))
	}
	write(aVersion(t, shelfKind, "one", began, map[string]any{"label": "a shelf"}))

	then, ahead := minute(200), time.Now().Add(2*time.Hour)
	happenings := []struct {
		name  string
		asked time.Time
		to    func(n int)
		stays bool // the book is the reader's afterwards as well
	}{
		{"handed on", ahead, func(n int) { write(version(n, time.Now(), "primary-owner")) }, false},
		{"written again", ahead, func(n int) { write(version(n, time.Now(), "wri")) }, true},
		{"deleted", then, func(n int) { deleted(name(n), time.Time{}) }, false},
		{"its last version deleted", then, func(n int) { deleted(name(n), minute(50)) }, true},
	}
	for _, order := range []struct {
		name  string
		asks  string
		place func(n int) int
		pages bool // a cursor goes on from each page
	}{
		{"the newest first", `paginate(asOf(concept==` + bookKind + `, %q), 4)`, forward, true},
		{"the oldest first", `sort(paginate(asOf(concept==` + bookKind + `, %q), 4), "createdAt", "asc")`, back, true},
		{"by id", `sort(paginate(asOf(concept==` + bookKind + `, %q), 4), "id", "asc")`, forward, true},
		{"by id, backwards", `sort(paginate(asOf(concept==` + bookKind + `, %q), 4), "id", "desc")`, back, true},
		{"by who wrote them", `sort(paginate(asOf(concept==` + bookKind + `, %q), 4), "createdBy", "asc")`, forward, true},
		{"by a text of theirs", `sort(paginate(query booksOn(shelfId: "` + shelf + `", at: %q), 4), "payload.label", "asc")`, label, true},
		{"by a text of theirs, backwards", `sort(paginate(query booksOn(shelfId: "` + shelf + `", at: %q), 4), "payload.label", "desc")`, func(n int) int { return -label(n) }, true},
		{"by what may be no text", `sort(paginate(asOf(concept==` + bookKind + `, %q), 4), "payload.label", "asc")`, label, false},
		{"what a shelf leads to", `paginate(asOf(childOf(concept==` + shelfKind + `), %q), 4)`, forward, false},
		{"whatever kind it is", `paginate(asOf(payload.title=="a book", %q), 4)`, forward, true},
		{"whatever kind it is, the oldest first", `sort(paginate(asOf(payload.title=="a book", %q), 4), "createdAt", "asc")`, back, true},
	} {
		var inOrder []int
		for n := range many {
			inOrder = append(inOrder, n)
		}
		slices.SortFunc(inOrder, func(a, b int) int { return order.place(a) - order.place(b) })
		for _, happens := range happenings {
			for often, when := range []string{"once", "after every scan"} {
				t.Run(order.name+"/"+happens.name+"/"+when, func(t *testing.T) {
					deleted("%", time.Time{})
					write(versions...)
					var pages [][]string
					touched := map[string]bool{}
					read := afterEachScan(reader, func(n int) {
						// Every third book is there for it: the first that is on no page yet.
						for i := 0; i < many && (often == 1 || n == 1); i += 3 {
							if book := inOrder[i]; !touched[name(book)] && !slices.Contains(slices.Concat(pages...), name(book)) {
								touched[name(book)] = true
								happens.to(book)
								return
							}
						}
					})
					eachPage(t, e, read, fmt.Sprintf(order.asks, happens.asked.UTC().Format(time.RFC3339Nano)), func(ids []string) { pages = append(pages, ids) })

					var want, got []string
					for _, book := range inOrder {
						if !touched[name(book)] {
							want = append(want, name(book))
						}
					}
					for _, book := range slices.Concat(pages...) {
						if !touched[book] {
							got = append(got, book)
						}
					}
					if !order.pages {
						require.Len(t, pages[0], 4)
						want = want[:len(got)]
					}
					require.Equal(t, want, got, "on the pages %v, while something happened to %v", pages, touched)
					for book := range touched {
						require.Equal(t, happens.stays, slices.Contains(slices.Concat(pages...), book), "%s, on the pages %v", book, pages)
					}
				})
			}
		}
	}
}

// The time that a client names may lie ahead. A row that is written while such a read
// looks for a page comes first from then on. The page begins with all that were
// written, and goes on with what was found before.
func TestAPageIsFullWhateverIsWrittenMeanwhile(t *testing.T) {
	e := lendingEngine(t)
	e.database().AddQueryHook(meanwhile{})
	began := time.Now().Add(-time.Hour)
	book := func(id string, minute int, person string) memorynodes.MemoryNode {
		return aVersion(t, bookKind, id, began.Add(time.Duration(minute)*time.Minute), aHolder{person: person}.of(map[string]any{"title": "a book"}))
	}
	var versions []memorynodes.MemoryNode
	went := func(minutes ...int) { // to somebody else
		for _, minute := range minutes {
			id := fmt.Sprintf("went-%d", minute)
			versions = append(versions, book(id, minute, "wri"), book(id, 50, "primary-owner"))
		}
	}
	went(40, 39)
	versions = append(versions, book("kept-1", 38, "wri"), book("kept-2", 37, "wri"))
	went(36, 35, 34, 33, 32, 31, 30, 29)
	for i := range 4 {
		versions = append(versions, book(fmt.Sprintf("kept-%d", i+3), 20-i, "wri"))
	}
	writeVersions(t, e, versions)

	ctx := afterEachScan(ownSession(t, e, "wri", auth.RoleWriter), func(n int) {
		switch n {
		case 1:
			writeVersions(t, e, []memorynodes.MemoryNode{book("kept-6", 51, "wri")})
		case 2:
			writeVersions(t, e, []memorynodes.MemoryNode{book("kept-5", 52, "wri"), book("kept-4", 53, "wri")})
		}
	})
	var pages [][]string
	eachPage(t, e, ctx, "paginate("+asOfThen(`title=="a book"`, began.Add(2*time.Hour))+", 4)", func(ids []string) { pages = append(pages, ids) })
	require.Equal(t, [][]string{{"kept-4", "kept-5", "kept-6", "kept-1"}, {"kept-2", "kept-3"}}, pages)
}

// Any one statement of a read can fail. What it was to tell of a row is no yes then:
// the read ends with an error, or without the row.
func TestAStatementThatFailsShowsNoRowThatIsNotTheirs(t *testing.T) {
	e := lendingEngine(t)
	e.database().AddQueryHook(meanwhile{})
	began := time.Now().Add(-time.Hour)
	book := func(id string, minute int, person string) memorynodes.MemoryNode {
		return aVersion(t, bookKind, id, began.Add(time.Duration(minute)*time.Minute), aHolder{person: person}.of(
			map[string]any{"title": "a book", "shelfId": shelfKind + ":one", "followsId": bookKind + ":went"}))
	}
	writeVersions(t, e, []memorynodes.MemoryNode{aVersion(t, shelfKind, "one", began, map[string]any{"label": "a shelf"}),
		book("follows", 1, "wri"), book("went", 2, "wri"), book("went", 40, "primary-owner")})
	reader := ContextWithFreshRead(ownSession(t, e, "wri", auth.RoleWriter))
	for _, asks := range []string{
		`concept==` + bookKind,
		`concept==` + bookKind + ` && id=="went"`,
		`references(concept==` + bookKind + ` && id=="follows")`,
		`childOf(concept==` + shelfKind + `)`,
	} {
		sent, failed := 1, 0
		for n := 1; n <= sent; n++ {
			sent = 0
			got, err := e.Execute(context.WithValue(reader, failsKey{}, func() bool {
				sent++
				return sent == n
			}), asOfThen(asks, began.Add(30*time.Minute)))
			if err != nil {
				require.ErrorIs(t, err, context.Canceled, asks)
				failed++
				sent = max(sent, n+1) // what comes after it was not sent
				continue
			}
			for _, node := range got.Bundle.GetNodes() {
				require.NotEqual(t, bookKind+":went", node.GetId(), "%s, when its %d. statement failed", asks, n)
			}
		}
		require.GreaterOrEqual(t, failed, 3, "%s ends without a scan or a load of its own", asks)
	}
}

// A read of the present begins at the front each time as well. Its last scan is as wide
// as the widest window, and each is the first with more room and nothing else.
func TestAReadOfThePresentIsTheSameScanWithMoreRoom(t *testing.T) {
	e := lendingEngine(t)
	logStatements(e.database())
	began := time.Now().Add(-time.Hour)
	var versions []memorynodes.MemoryNode
	for i := range 3 * e.config.MaxWindow { // theirs once, and more than a read looks at
		for n, person := range []string{"wri", "primary-owner"} {
			versions = append(versions, aVersion(t, bookKind, fmt.Sprintf("went-%d", i), began.Add(time.Duration(i+30*n)*time.Second), aHolder{person: person}.of(map[string]any{"title": "a book"})))
		}
	}
	writeVersions(t, e, versions)
	reader := ContextWithFreshRead(ownSession(t, e, "wri", auth.RoleWriter))
	for _, asks := range []string{`payload.title=="a book"`, `asOf(payload.title=="a book", latest)`, `sort(paginate(payload.title=="a book", 4), "createdAt", "asc")`} {
		log := &statementLog{}
		_, err := e.Execute(context.WithValue(reader, statementLogKey{}, log), asks)
		require.NoError(t, err, asks)
		scans := slices.DeleteFunc(log.statements, func(statement string) bool { return !scansTheBooks(statement) })
		require.Len(t, scans, 2, asks)
		first, ok := strings.CutSuffix(scans[0], " LIMIT 4")
		require.True(t, ok, scans[0])
		require.Equal(t, first+" LIMIT 8", scans[1], asks)
	}
}
