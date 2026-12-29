package memql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// The caller gate that a builtin of the tree declares, and that the engine asks.
//
// `setUserDisplayName` renames somebody, and carries no `@sdk`. Its handler is
// an integration's; the gate in front of it is the engine's
// (refuseBuiltinBelowRequiredCapability).
//
// THE CALL UNDER TEST IS THE ONE A CLIENT MAKES. It runs through Execute rather
// than through evaluateBuiltinFunctionExpression, so the parse, the top-level
// builtin branch and the gate are all the production path and only the handler
// is a fixture.
//
// THE TREE IS THE CONTROL. The requirement is read back off the loaded builtin
// before it is exercised, so a builtin that lost its annotation fails this file
// rather than passing it: an engine with no declaration admits every role
// below, and asserting against a locally-written requirement would call that a
// pass.
const displayNameBuiltin = "setUserDisplayName"

// displayNameBuiltinSourcePath is where the declaration lives, read as text so
// the annotation block above it can be inspected for a marker the engine keeps
// no record of.
const displayNameBuiltinSourcePath = "../../dsl/identity/builtins.memql"

func displayNameCall(userID string) string {
	return fmt.Sprintf(`builtin %s(userId: %s, displayName: "Renamed")`, displayNameBuiltin, langparser.QuoteString(userID))
}

// annotationsAbove reports whether `marker` opens a line in the contiguous
// annotation block directly above `builtin <name> {`.
func annotationsAbove(source, name, marker string) bool {
	i := strings.Index(source, "\nbuiltin "+name+" {")
	if i < 0 {
		return false
	}
	lines := strings.Split(source[:i], "\n")
	for j := len(lines) - 1; j >= 0; j-- {
		line := strings.TrimSpace(lines[j])
		if !strings.HasPrefix(line, "@") {
			return false
		}
		if strings.HasPrefix(line, marker) {
			return true
		}
	}
	return false
}

// emptyDatabase holds no rows, and nothing is written into it: whoever calls has no mark
// (address_not_shown.go).
func emptyDatabase(t *testing.T) *bun.DB {
	t.Helper()
	db := bun.NewDB(sql.OpenDB(emptyConn{}), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// emptyConn is that database, a connection to it and its answer to every read.
type emptyConn struct{}

func (c emptyConn) Connect(context.Context) (driver.Conn, error) { return c, nil }
func (c emptyConn) Open(string) (driver.Conn, error)             { return c, nil }
func (c emptyConn) Driver() driver.Driver                        { return c }
func (emptyConn) Prepare(string) (driver.Stmt, error)            { return nil, driver.ErrSkip }
func (emptyConn) Begin() (driver.Tx, error)                      { return nil, driver.ErrSkip }
func (emptyConn) Close() error                                   { return nil }
func (emptyConn) Columns() []string                              { return []string{"id"} }
func (emptyConn) Next([]driver.Value) error                      { return io.EOF }
func (c emptyConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return c, nil
}

// displayNameProbe builds a DB-free engine holding the embedded tree's
// builtins, with the handler answered by a count -- so "was the gate crossed"
// is observed rather than inferred from an error that could have come from
// anywhere.
func displayNameProbe(t *testing.T) (*MemQLEngine, *int) {
	t.Helper()
	installSeededCatalog(t)
	if _, err := LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	fns := newFunctionRegistry()
	if _, err := LoadUnifiedBuiltins(slog.New(slog.NewTextHandler(io.Discard, nil)), fns); err != nil {
		t.Fatalf("LoadUnifiedBuiltins: %v", err)
	}
	fn, err := fns.Get(displayNameBuiltin)
	if err != nil || fn == nil {
		t.Fatalf("%s is not in the loaded tree: %v", displayNameBuiltin, err)
	}
	if want := (CapabilityRequirement{Verb: auth.VerbUpdate, Resource: auth.ResourcePrincipal}); fn.RequiresCapability != want {
		t.Fatalf("%s declares %+v, want %+v", displayNameBuiltin, fn.RequiresCapability, want)
	}
	reached := 0
	return &MemQLEngine{
		initialized: true,
		functions:   fns,
		db:          emptyDatabase(t),
		builtinExecutorHandlers: map[string]builtinExecutorHandler{
			fn.Executor: func(context.Context, map[string]any, int) ([]memorynodes.MemoryNode, error) {
				reached++
				return nil, nil
			},
		},
	}, &reached
}

// TestABuiltinOfTheTreeRequiresTheCapabilityItDeclares: an ordinary
// authenticated person naming it is refused.
//
// `user` and `viewer` hold `read` at most. It is a capability question rather
// than a rank one: a custom role may rank above admin and hold no such grant.
func TestABuiltinOfTheTreeRequiresTheCapabilityItDeclares(t *testing.T) {
	e, reached := displayNameProbe(t)
	for _, role := range []string{"user", "viewer"} {
		_, err := e.Execute(asCaller(role), displayNameCall("somebody"))
		if err == nil {
			t.Fatalf("%s admitted a %s: a name is not every signed-in person's to change", displayNameBuiltin, role)
		}
		// The CODE is what a client reads a refusal out of; a refusal for
		// another reason would pass a looser check while leaving the gate
		// open.
		for _, part := range []string{CodeCapabilityNotHeld + ": ", auth.VerbUpdate, auth.ResourcePrincipal} {
			if !strings.Contains(err.Error(), part) {
				t.Fatalf("%s refused a %s with %q, which does not say %q", displayNameBuiltin, role, err, part)
			}
		}
		if *reached != 0 {
			t.Fatalf("%s ran its handler for a refused %s: the gate sits after the work", displayNameBuiltin, role)
		}
	}
}

// TestABuiltinOfTheTreeAdmitsTheRolesThatHoldTheCapability is the other half,
// and without it the test above passes on a builtin nobody can call.
//
// owner, developer and admin are the roles the seeds give update on principal.
func TestABuiltinOfTheTreeAdmitsTheRolesThatHoldTheCapability(t *testing.T) {
	authtest.RolesDecide(t)
	e, reached := displayNameProbe(t)
	for i, role := range []string{"owner", "developer", "admin"} {
		if _, err := e.Execute(asCaller(role), displayNameCall("somebody")); err != nil {
			t.Fatalf("%s refused a %s, who holds the capability: %v", displayNameBuiltin, role, err)
		}
		if *reached != i+1 {
			t.Fatalf("%s did not reach its handler for an admitted %s", displayNameBuiltin, role)
		}
	}
}

// TestABuiltinOfTheTreeWaitsForWhoCalls: whether whoever calls has shown their address is
// read before the handler runs, and what cannot be read is no yes. It is no refusal of
// theirs either: they are told to try again, with the code for that.
func TestABuiltinOfTheTreeWaitsForWhoCalls(t *testing.T) {
	authtest.RolesDecide(t)
	e, reached := displayNameProbe(t)
	e.db = unusedDatabase(t)
	_, err := e.Execute(asCaller("owner"), displayNameCall("somebody"))
	if err == nil || *reached != 0 {
		t.Fatalf("%s ran %d times for somebody who could not be read: %v", displayNameBuiltin, *reached, err)
	}
	if unread := (*BuiltinRefusal)(nil); !errors.As(err, &unread) || unread.Status != 14 || unread.Code != CodeAccountAccessUnavailable {
		t.Fatalf("a failed read is not told as one to try again: %v", err)
	}
}

// TestABuiltinOfTheTreeRunsForTheServer. The gate passes internal origin for
// the reason it passes @serverOnly: trusted server-side Go stamped for one call
// is not a principal.
//
// A `user` deliberately: they hold no such capability, so if the origin stamp
// were not what carries it, this is the call that would fail.
func TestABuiltinOfTheTreeRunsForTheServer(t *testing.T) {
	e, reached := displayNameProbe(t)
	if _, err := e.Execute(auth.ContextWithInternalOrigin(asCaller("user")), displayNameCall("somebody")); err != nil {
		t.Fatalf("%s refused the server itself: %v", displayNameBuiltin, err)
	}
	if *reached != 1 {
		t.Fatalf("%s did not reach its handler under internal origin", displayNameBuiltin)
	}
}

// TestABuiltinOfTheTreeRefusesACallWithNoIdentity. An unauthenticated stream
// carries no caller, and the gate fails closed on it rather than reading an
// absent role as one holding nothing in particular.
func TestABuiltinOfTheTreeRefusesACallWithNoIdentity(t *testing.T) {
	e, reached := displayNameProbe(t)
	if _, err := e.Execute(context.Background(), displayNameCall("somebody")); err == nil {
		t.Fatalf("%s admitted a call carrying no caller identity", displayNameBuiltin)
	}
	if *reached != 0 {
		t.Fatalf("%s ran its handler for a call with no identity", displayNameBuiltin)
	}
}

// TestTheRefusalOfABuiltinTellsNothingAboutItsArguments.
//
// The gate runs BEFORE the handler, so the same sentence comes back for a
// person who exists, one who does not, and one who is not named at all. That is
// the property rather than a side effect: a refusal that varied would turn the
// builtin into a directory for anybody who may not call it.
func TestTheRefusalOfABuiltinTellsNothingAboutItsArguments(t *testing.T) {
	e, reached := displayNameProbe(t)
	said := map[string]bool{}
	for _, userID := range []string{"somebody", "no-such-person", ""} {
		_, err := e.Execute(asCaller("viewer"), displayNameCall(userID))
		if err == nil {
			t.Fatalf("%s admitted a viewer naming %q", displayNameBuiltin, userID)
		}
		said[err.Error()] = true
	}
	if len(said) != 1 {
		t.Fatalf("%s answers a refused caller differently depending on whom they name: %v", displayNameBuiltin, said)
	}
	if *reached != 0 {
		t.Fatalf("%s reached its handler while refusing a viewer", displayNameBuiltin)
	}
}

// TestSdkIsAGeneratorMarkerNotAGate pins the premise the gate rests on.
//
// The builtin carries no `@sdk`. That marker decides what the generators emit
// and nothing else -- the builtin converter reads it into no field at all -- so
// its absence keeps a name out of the generated SDKs and leaves it resolvable
// by anyone who types it. The capability, and not the missing marker, is what
// refuses.
//
// The experiment is the pair: read the declaration and see no `@sdk`, then
// execute the same name and watch it run.
func TestSdkIsAGeneratorMarkerNotAGate(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	e, reached := displayNameProbe(t)
	source, err := os.ReadFile(displayNameBuiltinSourcePath)
	if err != nil {
		t.Fatalf("the identity builtins are unreadable at %s: %v", displayNameBuiltinSourcePath, err)
	}
	if !annotationsAbove(string(source), displayNameBuiltin, "@requiresCapability") || annotationsAbove(string(source), displayNameBuiltin, "@sdk") {
		t.Fatalf("%s now carries @sdk, or is declared elsewhere; this file's reasoning assumes neither", displayNameBuiltin)
	}
	if _, err := e.Execute(asCaller("owner"), displayNameCall("somebody")); err != nil {
		t.Fatalf("%s is unreachable even for an owner, so @sdk cannot be what gates it: %v", displayNameBuiltin, err)
	}
	if *reached != 1 {
		t.Fatalf("%s did not dispatch for an owner, so this file proves nothing about @sdk", displayNameBuiltin)
	}
}
