package identity

import (
	"context"
	"errors"
	"testing"

	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/baseregistry"
)

// doorEngine answers `query accountFrontDoorsOpen()` from a fixture.
type doorEngine struct {
	rows  []map[string]any
	cut   bool // there are more rows than these, and no way on to them
	calls int
	err   error
}

// Execute answers through memql.NewResultWithOutput -- the shape
// MemQLEngine.Execute really returns for a SHAPED query, which
// accountFrontDoorsOpen is. A bare &ExecuteResult{} has a nil OutputPayload
// and would read as zero rows, which is the false green this stub exists to
// avoid.
func (e *doorEngine) Execute(_ context.Context, _ string) (*memqlengine.ExecuteResult, error) {
	e.calls++
	if e.err != nil {
		return nil, e.err
	}
	out := make([]any, 0, len(e.rows))
	for _, r := range e.rows {
		out = append(out, r)
	}
	res := memqlengine.NewResultWithOutput(out)
	res.SetHasMore(e.cut)
	return res, nil
}

func liveDoorRows(names ...string) []map[string]any {
	out := make([]map[string]any, 0, len(names))
	for _, n := range names {
		out = append(out, map[string]any{"reservedName": n, "status": "live"})
	}
	return out
}

// ===========================================================================
// The Host header is a claim; the row is the fact
// ===========================================================================

// THE HEADLINE PROPERTY. A Host nobody has a live door for resolves to
// nothing, so nothing downstream is scoped to it -- which is the whole reason
// this resolver exists rather than a string operation on r.Host.
func TestAHostWithNoLiveDoorResolvesToNothing(t *testing.T) {
	d := NewDoorResolver(&doorEngine{rows: liveDoorRows("memql.acme.com")})

	for _, host := range []string{
		"id.memql.attacker.example",  // a domain the attacker owns
		"app.memql.attacker.example", // ...and its sibling
		"id.memql.acme.com.evil.net", // a name that merely contains a real one
	} {
		if name, ok := d.ReservedNameFor(context.Background(), host); ok {
			t.Errorf("%q resolved to the door %q; only a LIVE row may make a name real", host, name)
		}
	}
}

func TestALiveDoorResolvesFromTheCeremonyHost(t *testing.T) {
	d := NewDoorResolver(&doorEngine{rows: liveDoorRows("memql.acme.com")})

	for _, host := range []string{
		"id.memql.acme.com",     // where the ceremony runs
		"ID.MEMQL.ACME.COM",     // case
		"id.memql.acme.com:443", // a Host header carries a port
		"id.memql.acme.com.",    // a trailing dot is legal in a Host
	} {
		name, ok := d.ReservedNameFor(context.Background(), host)
		if !ok || name != "memql.acme.com" {
			t.Errorf("%q resolved to (%q, %v), want (memql.acme.com, true)", host, name, ok)
		}
	}
}

// ONLY `id.` REACHES THE CEREMONY. `app.` goes to the edge and `api.` to the
// bff, both by Ingress rule, so a request arriving at THIS binary under either
// label is not a door being resolved. Narrowing it means a forged `app.` Host
// cannot even reach the lookup.
func TestOnlyTheCeremonyHostResolvesForARelyingParty(t *testing.T) {
	d := NewDoorResolver(&doorEngine{rows: liveDoorRows("memql.acme.com")})
	for _, host := range []string{"app.memql.acme.com", "api.memql.acme.com"} {
		if name, ok := d.ReservedNameFor(context.Background(), host); ok {
			t.Errorf("%q resolved to %q; only the id. host may scope a relying party", host, name)
		}
	}
}

// A door that is not `live` is not a door. `live` is reached only after all
// three hosts pointed at this cluster AND the certificate came back Ready.
func TestOnlyLiveDoorsResolve(t *testing.T) {
	rows := []map[string]any{
		{"reservedName": "memql.acme.com", "status": "issuing"},
		{"reservedName": "memql.other.com", "status": "removing"},
	}
	d := NewDoorResolver(&doorEngine{rows: rows})
	for _, host := range []string{"id.memql.acme.com", "id.memql.other.com"} {
		if _, ok := d.ReservedNameFor(context.Background(), host); ok {
			t.Errorf("%q resolved through a door that is not serving", host)
		}
	}
}

// The set is read WHOLE and cached. A per-name read would be a database round
// trip driven by an unauthenticated caller's choice of Host header.
func TestTheDoorSetIsReadOnceAndCached(t *testing.T) {
	eng := &doorEngine{rows: liveDoorRows("memql.acme.com")}
	d := NewDoorResolver(eng)

	for range 5 {
		d.ReservedNameFor(context.Background(), "id.memql.acme.com")
		d.ReservedNameFor(context.Background(), "id.nobody.example")
	}
	if eng.calls != 1 {
		t.Errorf("the door set was read %d times for 10 lookups; a Host-driven database read is a lookup a stranger can drive", eng.calls)
	}
}

// A FAILED REFRESH KEEPS THE LAST GOOD SET. Clearing it would take every
// client's sign-in down for as long as the database was unreachable.
func TestAFailedRefreshKeepsTheLastGoodSet(t *testing.T) {
	eng := &doorEngine{rows: liveDoorRows("memql.acme.com")}
	d := NewDoorResolver(eng)
	if _, ok := d.ReservedNameFor(context.Background(), "id.memql.acme.com"); !ok {
		t.Fatal("the door did not resolve before the failure")
	}

	eng.err = context.DeadlineExceeded
	d.loaded = d.loaded.Add(-2 * doorCacheTTL) // force the refresh

	if _, ok := d.ReservedNameFor(context.Background(), "id.memql.acme.com"); !ok {
		t.Error("a live door stopped resolving because a refresh failed; the last good set must survive a transient outage")
	}
}

// ===========================================================================
// The account behind a door
// ===========================================================================

// What is done through a door is done in its account, so a door is answered
// with it: by the reserved name as written, for a live row that names one.
func TestALiveDoorIsAnsweredWithItsAccount(t *testing.T) {
	eng := &doorEngine{rows: []map[string]any{
		{"reservedName": "memql.acme.com", "status": "live", "accountId": "v1:accounts:account:acme"},
		{"reservedName": "memql.bare.com", "status": "live", "accountId": "bare"},
		{"reservedName": "memql.new.com", "status": "issuing", "accountId": "v1:accounts:account:new"},
		{"reservedName": "memql.nameless.com", "status": "live"},
	}}
	d := NewDoorResolver(eng)

	for name, want := range map[string]string{
		"memql.acme.com":     "acme", // the bare id, whichever form the row holds
		"memql.bare.com":     "bare",
		"memql.new.com":      "", // not serving yet
		"memql.nameless.com": "", // serving, for no account anybody can name
		"memql.nobody.com":   "",
		"MEMQL.ACME.COM":     "",
		"":                   "",
	} {
		account, ok := d.LiveDoor(context.Background(), name)
		if account != want || ok != (want != "") {
			t.Errorf("LiveDoor(%q) = %q, %v; want %q, %v", name, account, ok, want, want != "")
		}
	}

	// A door whose row names no account still scopes a ceremony.
	if _, ok := d.ReservedNameFor(context.Background(), "id.memql.nameless.com"); !ok {
		t.Error("a live door without an account stopped resolving for its ceremony host")
	}
	if eng.calls != 1 {
		t.Errorf("the door set was read %d times; the name and the account come from one read a minute", eng.calls)
	}
}

func TestALiveDoorKeepsItsAccountThroughAFailedRefresh(t *testing.T) {
	eng := &doorEngine{rows: []map[string]any{
		{"reservedName": "memql.acme.com", "status": "live", "accountId": "v1:accounts:account:acme"},
	}}
	d := NewDoorResolver(eng)
	if account, ok := d.LiveDoor(context.Background(), "memql.acme.com"); !ok || account != "acme" {
		t.Fatalf("LiveDoor = %q, %v before the failure", account, ok)
	}

	eng.err = context.DeadlineExceeded
	d.loaded = d.loaded.Add(-2 * doorCacheTTL) // force the refresh

	if account, ok := d.LiveDoor(context.Background(), "memql.acme.com"); !ok || account != "acme" {
		t.Errorf("LiveDoor = %q, %v after a failed refresh; the last good set must survive it", account, ok)
	}
}

func TestNoDoorIsLiveWhileTheSetCannotBeRead(t *testing.T) {
	for name, d := range map[string]*DoorResolver{
		"no resolver":   nil,
		"no engine":     NewDoorResolver(nil),
		"a failed read": NewDoorResolver(&doorEngine{err: context.DeadlineExceeded}),
	} {
		if account, ok := d.LiveDoor(context.Background(), "memql.acme.com"); ok {
			t.Errorf("%s: LiveDoor answered the account %q", name, account)
		}
	}
}

// NOT READ IS NOT EMPTY, and an old set is not the set of now. A resolver that
// never had the set answers like one whose set is empty, and one that could not
// read it again answers from the old one. A caller that turns somebody away for
// what is not in it asks Load first.
func TestLoadTellsAnUnreadSetFromAnEmptyOne(t *testing.T) {
	eng := &doorEngine{err: context.DeadlineExceeded}
	d := NewDoorResolver(eng)
	if err := d.Load(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Load = %v before any read worked, want the failure", err)
	}
	eng.err = nil
	if err := d.Load(context.Background()); err != nil {
		t.Errorf("Load = %v once the set could be read", err)
	}

	// For a minute it is as good as a new one.
	eng.err = context.DeadlineExceeded
	if err := d.Load(context.Background()); err != nil || eng.calls != 2 {
		t.Errorf("Load = %v after %d reads; a set of less than a minute ago is not read again", err, eng.calls)
	}
	// After that it is read again, and each failure is said.
	d.loaded = d.loaded.Add(-2 * doorCacheTTL)
	for range 2 {
		if err := d.Load(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Load = %v for an old set that could not be read again, want the failure", err)
		}
	}
	eng.err = nil
	if err := d.Load(context.Background()); err != nil || eng.calls != 5 {
		t.Errorf("Load = %v after %d reads, once the set could be read again", err, eng.calls)
	}

	for name, d := range map[string]*DoorResolver{"no resolver": nil, "no engine": NewDoorResolver(nil)} {
		if err := d.Load(context.Background()); err != nil {
			t.Errorf("%s: Load = %v, and there is nothing to read", name, err)
		}
	}
}

// The same of the host a request came to: that it is no front door's is told from a
// list that was read. A host that can be none is told so whatever the list says.
func TestAHostIsNotTurnedAwayByAListThatCannotBeRead(t *testing.T) {
	unread := context.DeadlineExceeded
	eng := &doorEngine{err: unread, rows: liveDoorRows("memql.acme.com")}
	d := NewDoorResolver(eng)
	told := func(when, host, want string, wantErr error) {
		t.Helper()
		if name, err := d.NameAt(context.Background(), host); name != want || !errors.Is(err, wantErr) {
			t.Errorf("%s: NameAt(%q) = %q, %v; want %q, %v", when, host, name, err, want, wantErr)
		}
	}
	for _, host := range []string{"", "example.test", "id.localhost", "app.memql.acme.com", "api.memql.acme.com"} {
		told("before any read worked", host, "", nil)
	}
	told("before any read worked", "id.memql.acme.com", "", unread)

	eng.err = nil
	told("once it was read", "ID.memql.acme.com.:443", "memql.acme.com", nil)
	told("once it was read", "id.memql.ghost.com", "", nil)

	eng.err, d.loaded = unread, d.loaded.Add(-2*doorCacheTTL)
	told("when it is old and cannot be read again", "id.memql.acme.com", "memql.acme.com", nil)
	told("when it is old and cannot be read again", "id.memql.ghost.com", "", unread)

	d = nil // where nothing knows of front doors there are none
	told("with no resolver", "id.memql.acme.com", "", nil)
}

// declaringEngine is a doorEngine that says what is declared on it.
type declaringEngine struct {
	*doorEngine
	declared *memqlengine.FunctionRegistry
}

func (e declaringEngine) Functions() *memqlengine.FunctionRegistry { return e.declared }

// AN APP DECLARES THE QUERY. Where none does there are no front doors, and that is
// an answer like any other. A query that somebody declares and that fails is a
// failure, also when two declare it and the engine cannot tell which is meant.
func TestAnInstanceThatDeclaresNoDoorsHasNone(t *testing.T) {
	declared := func(files ...string) *memqlengine.FunctionRegistry {
		registry := &memqlengine.FunctionRegistry{Registry: baseregistry.New[memqlengine.Function]("function", nil, nil)}
		add := func(name, file string) {
			if err := registry.Upsert(&memqlengine.Function{Name: name, Origin: file}); err != nil {
				t.Fatal(err)
			}
		}
		add("accountFrontDoors", "shop/queries.memql")
		for _, file := range files {
			add("accountFrontDoorsOpen", file)
		}
		return registry
	}
	for name, tc := range map[string]struct {
		declared *memqlengine.FunctionRegistry
		want     error
	}{
		"nobody declares it":        {declared(), nil},
		"an app declares it":        {declared("shop/queries.memql"), context.DeadlineExceeded},
		"two apps do":               {declared("shop/queries.memql", "desk/queries.memql"), context.DeadlineExceeded},
		"the engine has not loaded": {nil, context.DeadlineExceeded},
	} {
		d := NewDoorResolver(declaringEngine{&doorEngine{err: context.DeadlineExceeded}, tc.declared})
		if err := d.Load(context.Background()); !errors.Is(err, tc.want) {
			t.Errorf("%s: Load = %v, want %v", name, err, tc.want)
		}
		if account, live := d.LiveDoor(context.Background(), "memql.acme.com"); live {
			t.Errorf("%s: a front door of the account %q", name, account)
		}
		// So a connection that was made at another address is refused there for good.
		cfg := Config{AssistantDoorURL: "https://api.example.test/mcp"}
		if open, err := cfg.AssistantDoorOpen(context.Background(), d, "https://api.memql.acme.com/mcp", "a1"); open || !errors.Is(err, tc.want) {
			t.Errorf("%s: AssistantDoorOpen = %v, %v, want an error %v", name, open, err, tc.want)
		}
	}
}

type answersDoors func(ctx context.Context) *memqlengine.ExecuteResult

func (f answersDoors) Execute(ctx context.Context, _ string) (*memqlengine.ExecuteResult, error) {
	return f(ctx), nil
}

// THE ANSWER IS FROM THE LIST THAT WAS READ FOR IT. Another request may put the first
// page in its place at any moment, and that knows less.
func TestADoorIsFoundThoughAnotherRequestReadsAPart(t *testing.T) {
	doors := NewDoorResolver(answersDoors(func(ctx context.Context) *memqlengine.ExecuteResult {
		first := map[string]any{"reservedName": "memql.acme.test", "status": "live", "accountId": "a1"}
		last := map[string]any{"reservedName": "memql.ghost.test", "status": "live", "accountId": "a2"}
		if memqlengine.FreshReadFromContext(ctx) {
			return memqlengine.NewResultWithOutput([]any{first, last})
		}
		res := memqlengine.NewResultWithOutput([]any{first})
		res.SetHasMore(true)
		return res
	}))
	cfg := Config{AssistantDoorURL: "https://api.example.test/mcp"}
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-done:
				return
			default:
				_ = doors.refresh(context.Background())
			}
		}
	}()
	refused := 0
	const asked = 20000
	for range asked {
		if open, err := cfg.AssistantDoorOpen(context.Background(), doors, "https://api.memql.ghost.test/mcp", "a2"); !open || err != nil {
			refused++
		}
	}
	close(done)
	<-stopped
	if refused > 0 {
		t.Errorf("the live door was refused %d times of %d", refused, asked)
	}
}
