package identity

import (
	"context"
	"testing"

	memqlengine "github.com/MemQL/Engine/component/memql"
)

// doorEngine answers `query accountFrontDoorsOpen()` from a fixture.
type doorEngine struct {
	rows  []map[string]any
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
	return memqlengine.NewResultWithOutput(out), nil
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
