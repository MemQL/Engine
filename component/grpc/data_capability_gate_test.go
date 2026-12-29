package memql

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"

	"github.com/MemQL/Engine/core/dslfs"
	"github.com/MemQL/Engine/core/repowalk"
	memqldsl "github.com/MemQL/Engine/dsl"
	"github.com/MemQL/Engine/sdk/go/client"
)

// gateTestEngine boots a DB-less engine carrying the full embedded DSL tree.
// The coarse data-plane gate runs BEFORE the engine touches the database, so
// this is enough to drive the real handler path: a refused request never
// reaches the store, and an admitted request reaches it and fails there --
// which is exactly how the two outcomes are told apart below.
func gateTestEngine(t *testing.T) *memqlengine.MemQLEngine {
	t.Helper()
	if _, err := memqlengine.LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	registry := concept.DefaultRegistry()
	if registry == nil || len(registry.List()) == 0 {
		t.Fatal("concept registry empty after LoadUnifiedConcepts")
	}
	eng, err := memqlengine.New(nil)
	if err != nil {
		t.Fatalf("memqlengine.New(nil): %v", err)
	}
	eng.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	if err := eng.Init(registry); err != nil {
		t.Fatalf("engine.Init: %v", err)
	}
	return eng
}

func gateTestSession(t *testing.T, eng *memqlengine.MemQLEngine, role auth.Role) (*streamSession, *captureStream) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	return gateTestSessionLogging(t, eng, role, logger)
}

// gateTestSessionLogging is gateTestSession writing to logger: what a failed
// request used to be told is on the log, under the reference it got.
func gateTestSessionLogging(t *testing.T, eng *memqlengine.MemQLEngine, role auth.Role, logger *slog.Logger) (*streamSession, *captureStream) {
	t.Helper()
	svc := &service{engine: eng, logger: logger}
	cs := newCaptureStream(t)
	cs.ctx = auth.ContextWithToken(context.Background(), &auth.TokenInfo{Subject: "v1:identity:user:gate-3179"})
	return &streamSession{
		service:      svc,
		stream:       cs,
		logger:       logger,
		access:       &auth.AccessContext{UserId: "v1:identity:user:gate-3179", Role: role},
		accessLoaded: true,
	}, cs
}

func driveGateQuery(t *testing.T, s *streamSession, requestId, query string) {
	t.Helper()
	env := &memqlv1.MemqlClientMessage{
		MessageId: requestId,
		Payload: &memqlv1.MemqlClientMessage_ExecuteQuery{
			ExecuteQuery: &memqlv1.ExecuteQueryMsg{RequestId: requestId, Query: query},
		},
	}
	if err := s.handleExecuteQuery(env, env.GetExecuteQuery()); err != nil {
		t.Fatalf("handleExecuteQuery(%q): %v", query, err)
	}
}

// queryErrorFor returns the QueryError the handler emitted for requestId, or
// nil if it emitted none (the request was admitted and is running).
func queryErrorFor(cs *captureStream, requestId string) *memqlv1.QueryError {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for _, m := range cs.sent {
		if qe := m.GetQueryError(); qe != nil && qe.GetRequestId() == requestId {
			return qe.GetError()
		}
	}
	return nil
}

// awaitQueryError waits for the outcome of an ADMITTED request. The gate
// refuses synchronously inside handleExecuteQuery; execution runs in a
// goroutine and, on the DB-less engine, always ends in an error. So a request
// that got past the gate produces an error too -- a DIFFERENT one -- and
// waiting for it is what makes "admitted" an assertion rather than the absence
// of one.
func awaitQueryError(t *testing.T, cs *captureStream, requestId string) *memqlv1.QueryError {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if qe := queryErrorFor(cs, requestId); qe != nil {
			return qe
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no outcome for request %q within 5s", requestId)
	return nil
}

// A real mutation the shipped DSL exposes (dsl/identity/mutations.memql).
const gateMutationQuery = `createAccount(accountId: "gate-3179", name: "GateTest")`

// A real query the shipped DSL exposes (dsl/identity/queries.memql).
const gateReadQuery = `accountById(accountId: "gate-3179")`

// TestExecuteQueryGate_ReaderRefusedMutation: a reader is refused a
// mutation the DSL exposes, a writer is not. It drives handleExecuteQuery --
// the real request-path handler -- not the engine directly.
func TestExecuteQueryGate_ReaderRefusedMutation(t *testing.T) {
	authtest.RolesDecide(t)
	eng := gateTestEngine(t)

	// Precondition, straight from the consolidated RBAC model.
	if auth.CapableFor(context.Background(), auth.Subject{Role: auth.RoleReader}, auth.VerbCreate, auth.ResourceData) {
		t.Fatal("precondition: reader must not hold create-on-data")
	}
	if !auth.CapableFor(context.Background(), auth.Subject{Role: auth.RoleWriter}, auth.VerbCreate, auth.ResourceData) {
		t.Fatal("precondition: writer must hold create-on-data")
	}

	// The engine's words are on the log under the reference each answer
	// carries; "database" in them is what tells an admitted
	// request, which reached the DB-less engine, from a refused one.
	t.Run("reader refused", func(t *testing.T) {
		log := &logLines{}
		s, cs := gateTestSessionLogging(t, eng, auth.RoleReader, log.logger())
		driveGateQuery(t, s, "req-reader-write", gateMutationQuery)
		qe := queryErrorFor(cs, "req-reader-write")
		if qe == nil {
			t.Fatal("reader was admitted: no QueryError emitted for a mutation")
		}
		if qe.GetCode() != codes.PermissionDenied.String() {
			t.Fatalf("reader refusal code = %q, want %q (message: %s)",
				qe.GetCode(), codes.PermissionDenied.String(), qe.GetMessage())
		}
		ref := publicQueryError(t, qe, codes.PermissionDenied, "")
		loggedOnce(t, log, ref, "INFO", `role \"reader\"`)
	})

	t.Run("writer admitted", func(t *testing.T) {
		log := &logLines{}
		s, cs := gateTestSessionLogging(t, eng, auth.RoleWriter, log.logger())
		driveGateQuery(t, s, "req-writer-write", gateMutationQuery)
		qe := awaitQueryError(t, cs, "req-writer-write")
		if qe.GetCode() == codes.PermissionDenied.String() {
			t.Fatalf("writer refused a mutation: %s", qe.GetMessage())
		}
		// Positively confirm it reached EXECUTION, not just "wasn't denied".
		line := loggedOnce(t, log, qe.GetMetadata()["errorId"], "ERROR")
		if !strings.Contains(strings.ToLower(fmt.Sprint(line["message"])), "database") {
			t.Fatalf("writer's mutation did not reach the engine; outcome was %s: %v",
				qe.GetCode(), line["message"])
		}
	})

	t.Run("reader still reads", func(t *testing.T) {
		log := &logLines{}
		s, cs := gateTestSessionLogging(t, eng, auth.RoleReader, log.logger())
		driveGateQuery(t, s, "req-reader-read", gateReadQuery)
		qe := awaitQueryError(t, cs, "req-reader-read")
		if qe.GetCode() == codes.PermissionDenied.String() {
			t.Fatalf("reader refused a READ; the gate is coarse, not a lockout: %s", qe.GetMessage())
		}
		line := loggedOnce(t, log, qe.GetMetadata()["errorId"], "ERROR")
		if !strings.Contains(strings.ToLower(fmt.Sprint(line["message"])), "database") {
			t.Fatalf("reader's query did not reach the engine; outcome was %s: %v",
				qe.GetCode(), line["message"])
		}
	})
}

// TestExecuteQueryGate_UnknownRoleIsReader pins the role-resolution rule: an
// absent or unrecognised role resolves to the least-privileged VALID role
// (reader) rather than to "no capabilities at all". Reads keep working, writes
// are refused. Matters because v1:identity:user.role carries a concept-level
// @default that is NOT applied on insert (memql#2960), so an empty role on a
// user row is reachable.
func TestExecuteQueryGate_UnknownRoleIsReader(t *testing.T) {
	authtest.RolesDecide(t)
	eng := gateTestEngine(t)

	for _, role := range []auth.Role{"", "system", "nonsense"} {
		t.Run(string(role)+"/write refused", func(t *testing.T) {
			s, cs := gateTestSession(t, eng, role)
			driveGateQuery(t, s, "req-unknown-write", gateMutationQuery)
			qe := queryErrorFor(cs, "req-unknown-write")
			if qe == nil || qe.GetCode() != codes.PermissionDenied.String() {
				t.Fatalf("role %q was admitted to a mutation; want PermissionDenied (got %v)", role, qe)
			}
		})
		t.Run(string(role)+"/read admitted", func(t *testing.T) {
			s, cs := gateTestSession(t, eng, role)
			driveGateQuery(t, s, "req-unknown-read", gateReadQuery)
			if qe := awaitQueryError(t, cs, "req-unknown-read"); qe.GetCode() == codes.PermissionDenied.String() {
				t.Fatalf("role %q refused a READ: %s", role, qe.GetMessage())
			}
		})
	}
}

// TestExecuteQueryGate_HasExactlyOneCallSite: the ruling put the check at the
// HANDLER layer precisely so there is no system bypass list to maintain: every
// non-user actor reaches the engine IN-PROCESS via Engine.Execute and never
// sends an ExecuteQueryMsg. The assertion that keeps that true is this one:
// the gate has exactly one call site in the whole repository, and it is the
// gRPC ExecuteQuery handler.
func TestExecuteQueryGate_HasExactlyOneCallSite(t *testing.T) {
	root := repoRootForGateTest(t)

	const callee = "allowDataPlaneAccess("
	callers := map[string]int{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if repowalk.SkipDir(d.Name()) {
				return filepath.SkipDir
			}
			switch d.Name() {
			case "bin", "gen":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, line := range strings.Split(string(body), "\n") {
			if !strings.Contains(line, callee) {
				continue
			}
			trimmed := strings.TrimSpace(line)
			// Skip the definition itself and doc comments naming it.
			if strings.HasPrefix(trimmed, "func ") || strings.HasPrefix(trimmed, "//") {
				continue
			}
			rel, _ := filepath.Rel(root, path)
			callers[rel]++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}

	want := map[string]int{"component/grpc/server.go": 1}
	if len(callers) != len(want) {
		t.Fatalf("gate call sites = %v, want exactly %v", callers, want)
	}
	for file, n := range want {
		if callers[file] != n {
			t.Fatalf("gate call sites = %v, want exactly %v", callers, want)
		}
	}
}

// TestNodeBootstrapIsNotOnTheGatedPath is the other half of that proof:
// component/node -- the package holding the engine call in bootstrap.go's
// discoverParentAddress, which DiscoverPeerAddress hands the
// *memql.MemQLEngine directly -- does not import the handler package the gate
// lives in, so the gate is structurally unreachable from node bootstrap.
// Nothing is bypassed because nothing arrives.
func TestNodeBootstrapIsNotOnTheGatedPath(t *testing.T) {
	root := repoRootForGateTest(t)

	bootstrap := filepath.Join(root, "component", "node", "bootstrap.go")
	body, err := os.ReadFile(bootstrap)
	if err != nil {
		t.Fatalf("read %s: %v", bootstrap, err)
	}
	if !strings.Contains(string(body), "engine.Execute(ctx, parentTopologyQuery)") {
		t.Fatal("component/node/bootstrap.go no longer reads the topology through the engine it is handed; " +
			"re-verify that node bootstrap is still off the handler path")
	}

	entries, err := os.ReadDir(filepath.Join(root, "component", "node"))
	if err != nil {
		t.Fatalf("read component/node: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		path := filepath.Join(root, "component", "node", e.Name())
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("read %s: %v", path, readErr)
		}
		if strings.Contains(string(src), `"github.com/MemQL/Engine/component/grpc"`) {
			t.Fatalf("%s imports component/grpc; node bootstrap is no longer "+
				"structurally off the gated handler path", e.Name())
		}
	}
}

// repoRootForGateTest ascends to the REPOSITORY root.
//
// It looks for go.work, not go.mod. The tree is many modules (memql#3228)
// and component/grpc is one of them (memql#3244), so a go.mod walk stops at
// this package -- and a caller then reads a repo-relative path off the wrong
// root (`component/grpc/component/grpc/server.go`) or reports a call site
// under the wrong prefix. go.work exists exactly once, at the repository
// root, which is what these gates mean by "the repo".
func repoRootForGateTest(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 10; i++ {
		if _, statErr := os.Stat(filepath.Join(dir, "go.work")); statErr == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatal("could not locate repo root (no go.work above cwd)")
	return ""
}

// TestDataPlaneGateExemptions_AreEnumerated pins the residual-bypass set
// exactly, the same way TestExecuteQueryGate_HasExactlyOneCallSite pins the
// call site: a new exemption has to be added HERE, with a stated reason, rather
// than appearing as an untracked `if` in some handler.
func TestDataPlaneGateExemptions_AreEnumerated(t *testing.T) {
	want := map[string]bool{ // name -> enforced in allowDataPlaneAccess
		"identity.scheduleMyAccountDeletion": true,
		"identity.cancelMyScheduledDeletion": true,
		"identity.currentUser":               true,
		"accounts.myAccounts":                true,
	}

	got := map[string]bool{}
	for _, ex := range dataPlaneGateExemptions {
		if strings.TrimSpace(ex.Name) == "" {
			t.Fatal("an exemption has no name")
		}
		if len(strings.TrimSpace(ex.Reason)) < 40 {
			t.Fatalf("exemption %q has no usable stated reason", ex.Name)
		}
		if _, dup := got[ex.Name]; dup {
			t.Fatalf("exemption %q listed twice", ex.Name)
		}
		got[ex.Name] = ex.Enforced
	}

	if len(got) != len(want) {
		t.Fatalf("exemption set = %v, want exactly %v", got, want)
	}
	for name, enforced := range want {
		gotEnforced, ok := got[name]
		if !ok {
			t.Fatalf("exemption %q missing; set = %v", name, got)
		}
		if gotEnforced != enforced {
			t.Fatalf("exemption %q enforced = %v, want %v", name, gotEnforced, enforced)
		}
	}
}

// ownDeletionCalls are the two calls that a person makes who may read here, as the Go
// client sends them: they ask for their own account to be deleted, and call that off.
var ownDeletionCalls = []string{
	client.ScheduleMyAccountDeletionBuild(client.ScheduleMyAccountDeletionArgs{}),
	client.CancelMyScheduledDeletionBuild(client.CancelMyScheduledDeletionArgs{}),
}

// gateSignedIn is a session on a stream that a token with these claims opened. Its actor is
// the one that the claims make, with the role as it is written in them.
func gateSignedIn(t *testing.T, eng *memqlengine.MemQLEngine, claims map[string]any) (*streamSession, *captureStream, *logLines) {
	t.Helper()
	log := &logLines{}
	s, cs := gateTestSessionLogging(t, eng, "", log.logger())
	cs.ctx = auth.ContextWithClaims(auth.ContextWithToken(context.Background(), auth.BuildTokenInfo(claims)), claims)
	s.access = auth.FallbackFromClaims(claims)
	s.access.Role = auth.Role(fmt.Sprint(claims["role"]))
	return s, cs, log
}

// gateSays sends query and gives what the gate says to it: nothing where the query went on
// to the engine, which has no database here and says that.
func gateSays(t *testing.T, s *streamSession, cs *captureStream, log *logLines, query string) string {
	t.Helper()
	cs.mu.Lock()
	request := fmt.Sprintf("request-%d", len(cs.sent))
	cs.mu.Unlock()
	driveGateQuery(t, s, request, query)
	qe := awaitQueryError(t, cs, request)
	line := log.under(t, qe.GetMetadata()["errorId"])
	if len(line) != 1 {
		t.Fatalf("%q: %d log lines about it, want 1", query, len(line))
	}
	said := fmt.Sprint(line[0]["message"])
	if qe.GetCode() == codes.PermissionDenied.String() {
		return said
	}
	if !strings.Contains(strings.ToLower(said), "database") {
		t.Fatalf("%q did not reach the engine; the outcome was %s: %s", query, qe.GetCode(), said)
	}
	return ""
}

// WHOEVER MAY READ HERE ASKS FOR THEIR OWN ACCOUNT TO BE DELETED, AND CALLS IT OFF. A role
// that may create nothing makes these two calls, however its name is written, and so does a
// role that nobody knows, which reads here as a reader. Their id may be the bare or the
// full one, as the token has it. Everything else that writes is refused to them.
func TestExecuteQueryGate_WhoeverOnlyReadsAsksForTheirOwnDeletion(t *testing.T) {
	authtest.RolesDecide(t)
	eng := gateTestEngine(t)
	for _, role := range []string{"reader", "READER", " Reader ", "", "nonsense"} {
		for _, id := range []string{"v1:identity:user:gate-reader", "gate-reader"} {
			t.Run(fmt.Sprintf("%q as %s", role, id), func(t *testing.T) {
				s, cs, log := gateSignedIn(t, eng, map[string]any{"sub": id, "sid": "a-session", "role": role})
				for _, call := range append([]string{
					"\n  mutation\tscheduleMyAccountDeletion ( )\n", "cancelMyScheduledDeletion()", "mutation identity.cancelMyScheduledDeletion();",
				}, ownDeletionCalls...) {
					if said := gateSays(t, s, cs, log, call); said != "" {
						t.Errorf("%q was refused: %s", call, said)
					}
				}
				for _, call := range []string{gateMutationQuery, "mutation " + gateMutationQuery, "mutation clearMyAvatar()"} {
					if said := gateSays(t, s, cs, log, call); !strings.Contains(said, `role "reader" holds no create capability`) {
						t.Errorf("%q was answered %q, want the refusal of a write", call, said)
					}
				}
			})
		}
	}
}

// THE TWO CALLS PASS AS THE WHOLE REQUEST. One that has something beside them is judged by
// the role like any other, and one that the engine cannot read does nothing. Every way to
// spell the calls, and what is like them, is in component/memql/lone_mutation_test.go.
func TestExecuteQueryGate_ACallWithSomethingBesideItIsJudgedByTheRole(t *testing.T) {
	authtest.RolesDecide(t)
	eng := gateTestEngine(t)
	s, _, _ := gateSignedIn(t, eng, map[string]any{"sub": "gate-reader", "sid": "a-session", "role": "reader"})
	ctx, _ := s.callerContext()
	for _, call := range ownDeletionCalls {
		if allowed, said := s.allowDataPlaneAccess(ctx, call); !allowed {
			t.Fatalf("%q was refused: %s", call, said)
		}
		name := strings.TrimSuffix(strings.TrimPrefix(call, "mutation "), "()")
		for _, text := range []string{
			call + "; mutation " + gateMutationQuery, "mutation " + gateMutationQuery + "; " + call, call + "\nmutation " + gateMutationQuery,
			call + " && mutation " + gateMutationQuery, call + "; " + call,
			`insert("v1:identity:user", id="somebody-else", payload={"deletionScheduledAt":"2030-01-01T00:00:00Z"})`,
			"count(" + call + ")", "paginate(" + call + ", 1)", "refine(paginate(" + call + ", 1), row => mutation " + gateMutationQuery + ")",
			`asOf(` + call + `, "2030-01-01T00:00:00Z")`, "query accountById(accountId: " + name + "())",
			`mutation createAccount(accountId: ` + name + `(), name: "GateTest")`,
			"mutation " + name + `(userId: "somebody-else")`, "mutation " + name + "(userId: " + gateMutationQuery + ")", call + "(mutation " + gateMutationQuery + ")",
		} {
			allowed, said := s.allowDataPlaneAccess(ctx, text)
			_, unread := eng.DataVerb(ctx, text)
			switch {
			case allowed && unread == nil:
				t.Errorf("%q was let through", text)
			case !allowed && !strings.Contains(said, "this request writes"):
				t.Errorf("%q was refused with %q", text, said)
			}
		}
	}
}

// NO OTHER CALL THAT WRITES PASSES. Every mutation and every logic there is, called by its
// name alone.
func TestExecuteQueryGate_AReaderMakesTheTwoCallsAndNoOther(t *testing.T) {
	authtest.RolesDecide(t)
	eng := gateTestEngine(t)
	s, _, _ := gateSignedIn(t, eng, map[string]any{"sub": "gate-reader", "sid": "a-session", "role": "reader"})
	ctx, _ := s.callerContext()
	asked := 0
	var passed []string
	for name, fn := range eng.Functions().Snapshot() {
		if fn.FunctionKind != "mutation" && fn.FunctionKind != "logic" {
			continue
		}
		asked++
		if allowed, _ := s.allowDataPlaneAccess(ctx, name+"()"); allowed {
			passed = append(passed, name)
		}
	}
	slices.Sort(passed)
	if want := []string{"identity.cancelMyScheduledDeletion", "identity.scheduleMyAccountDeletion"}; asked < 100 || !slices.Equal(passed, want) {
		t.Fatalf("of %d calls that write these pass: %v, want %v", asked, passed, want)
	}
}

// ONLY THE PERSON THEMSELVES ASKS. What acts for them or in their name goes the ordinary
// way, and so does what is nobody.
func TestExecuteQueryGate_OnlyThePersonThemselvesAsksForTheirDeletion(t *testing.T) {
	authtest.RolesDecide(t)
	eng := gateTestEngine(t)
	soon := float64(time.Now().Add(time.Hour).Unix())
	for who, claims := range map[string]map[string]any{
		"their badge at a terminal": {"class": "badge", "role_ceiling": "reader", "exp": soon},
		"an app's run for them":     {"class": "app_session", "exp": soon},
		"their access token":        {"pat_id": "v1:identity:identity:a-token"},
		"their assistant":           {"class": "assistant"},
		"a service account":         {"class": "service_account"},
		"a node":                    {"class": "node"},
		"a role that is tried out":  {"class": auth.RoleTestClass, "exp": soon},
		"a class nobody knows":      {"class": "something-else"},
		"a class that is no word":   {"class": 1},
		"nobody":                    {"sub": ""},
	} {
		t.Run(who, func(t *testing.T) {
			all := map[string]any{"sub": "gate-reader", "sid": "a-session", "role": "reader"}
			maps.Copy(all, claims)
			s, cs, log := gateSignedIn(t, eng, all)
			for _, call := range ownDeletionCalls {
				if said := gateSays(t, s, cs, log, call); !strings.Contains(said, `role "reader" holds no create capability`) {
					t.Errorf("%q was answered %q, want the refusal of a write", call, said)
				}
			}
		})
	}

	t.Run("somebody else's name on the call", func(t *testing.T) {
		s, _, _ := gateSignedIn(t, eng, map[string]any{"sub": "gate-reader", "sid": "a-session", "role": "reader"})
		own, _ := s.callerContext()
		for who, ctx := range map[string]context.Context{
			"another person": auth.ContextWithAccess(own, &auth.AccessContext{UserId: "somebody-else", Role: auth.RoleReader}),
			"work for them":  auth.ContextWithAccess(own, &auth.AccessContext{UserId: "gate-reader", Role: auth.RoleReader, RoleStandIn: true}),
			"the cluster":    auth.ContextWithAccess(own, &auth.AccessContext{UserId: "gate-reader", Role: auth.RoleReader, Synthetic: true}),
			"no sign-in":     auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "gate-reader", Role: auth.RoleReader}),
		} {
			for _, call := range ownDeletionCalls {
				if allowed, _ := s.allowDataPlaneAccess(ctx, call); allowed {
					t.Errorf("%s: %q was let through", who, call)
				}
			}
		}
	})
}

// THE CREDENTIAL IS THE ONE THAT THE STREAM HAS NOW. Somebody's stream goes on as their badge
// once they hold it to the terminal, and what it asks for from then on the badge asks for.
func TestExecuteQueryGate_AStreamThatGoesOnAsABadgeAsksForNoDeletion(t *testing.T) {
	authtest.RolesDecide(t)
	eng := gateTestEngine(t)
	s, cs, log := gateSignedIn(t, eng, map[string]any{"sub": "gate-reader", "sid": "a-session", "role": "reader"})
	for _, call := range ownDeletionCalls {
		if said := gateSays(t, s, cs, log, call); said != "" {
			t.Fatalf("%q was refused: %s", call, said)
		}
	}
	s.accessMu.Lock()
	s.stampAuthorityLocked("badge", "reader", time.Now().Add(time.Hour))
	s.accessMu.Unlock()
	for _, call := range ownDeletionCalls {
		if said := gateSays(t, s, cs, log, call); !strings.Contains(said, `role "reader" holds no create capability`) {
			t.Errorf("%q was answered %q, want the refusal of a write", call, said)
		}
	}
}

// AN APP'S MUTATION OF THE SAME NAME IS NOT ONE OF THE TWO. While there is one, the name
// alone names neither, and the Engine's own is called with its domain.
func TestExecuteQueryGate_AnAppsMutationOfTheSameNameIsJudgedByTheRole(t *testing.T) {
	authtest.RolesDecide(t)
	kinds := concept.All()
	mutations := "use annex.concepts.{ leaving }\n"
	for _, name := range []string{"scheduleMyAccountDeletion", "cancelMyScheduledDeletion"} {
		mutations += "\n/// The Engine's own identity domain has a mutation of this name too.\n@actor\nmutation leaving " + name +
			" {\n  insert {\n    id: actor.userId\n    ownerUserId: actor.userId\n  }\n}\n"
	}
	memqldsl.RegisterTree("annex", fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: parser.LanguageVersion, Edition: parser.Edition}.Render())},
		"concepts.memql":   {Data: []byte("/// Who leaves.\n@rowAuthz(owner=\"ownerUserId\")\nconcept leaving {\n  ownerUserId  string\n}\n")},
		"mutations.memql":  {Data: []byte(mutations)},
	})
	t.Cleanup(func() {
		memqldsl.UnregisterTree("annex")
		concept.ReplaceAll(kinds)
	})
	eng := gateTestEngine(t)
	s, cs, log := gateSignedIn(t, eng, map[string]any{"sub": "gate-reader", "sid": "a-session", "role": "reader"})
	ctx, _ := s.callerContext()
	for _, name := range []string{"scheduleMyAccountDeletion", "cancelMyScheduledDeletion"} {
		if said := gateSays(t, s, cs, log, "mutation annex."+name+"()"); !strings.Contains(said, "holds no create capability") {
			t.Errorf("the app's %s was answered %q, want the refusal of a write", name, said)
		}
		if said := gateSays(t, s, cs, log, "mutation identity."+name+"()"); said != "" {
			t.Errorf("the Engine's own %s was refused: %s", name, said)
		}
		if _, err := eng.DataVerb(ctx, "mutation "+name+"()"); err == nil {
			t.Errorf("the name %s alone is read, and it names two", name)
		}
	}
}

// sameGrants is a source that has these grants for everybody, or says why it cannot be read.
type sameGrants struct {
	grants []auth.Grant
	err    error
	asked  atomic.Int64
}

func (g *sameGrants) ActiveGrantsForUser(context.Context, string) ([]auth.Grant, error) {
	g.asked.Add(1)
	return g.grants, g.err
}

func (g *sameGrants) ActiveGrantsForGroups(context.Context, []string) ([]auth.Grant, error) {
	return nil, g.err
}

func grantsAre(t *testing.T, grants auth.GrantSource) {
	t.Helper()
	before := auth.InstalledGrantSource()
	auth.SetGrantSource(grants)
	t.Cleanup(func() { auth.SetGrantSource(before) })
}

// NOBODY IS TOLD THAT THEY MAY NOT ASK BECAUSE SOMETHING COULD NOT BE READ. The two calls are
// for whoever may read here, which is the gate's first question. While nobody can read whether
// they may, they are told to try again. Whether they may write is its second, and the two do
// not wait for that: what lets them through is the request and the session it came with, and
// neither is a row.
func TestExecuteQueryGate_ACallAboutOnesOwnDeletionWaitsForTheRightToReadAlone(t *testing.T) {
	authtest.RolesDecide(t)
	eng := gateTestEngine(t)
	for _, call := range ownDeletionCalls {
		for question, refused := range []string{`role \"reader\" holds no read capability`, ""} {
			nth := int64(question + 1)
			t.Run(fmt.Sprintf("%s, read %d", call, nth), func(t *testing.T) {
				grants := &unreadOnce{nth: nth}
				grantsAre(t, grants)
				s, cs, log := gateSignedIn(t, eng, map[string]any{"sub": "v1:identity:user:gate-reader", "sid": "a-session", "role": "reader"})
				if refused != "" {
					driveGateQuery(t, s, "unread", call)
					toldToTryAgain(t, cs, log, "unread", refused)
				} else if said := gateSays(t, s, cs, log, call); said != "" {
					t.Errorf("%q was refused: %s", call, said)
				}
				if asked := grants.asked.Load(); asked < nth {
					t.Fatalf("the grants were read %d times, so none of the reads failed", asked)
				}
			})
		}
	}
}

// WHAT A GRANT TAKES AWAY COUNTS, whatever the role is called. A writer who may only read
// asks like a reader. Whoever may not read here makes no call at all, and neither of these
// two: what comes back is a row.
func TestExecuteQueryGate_WhoMayOnlyReadByAGrantAsksAndWhoMayNotReadDoesNot(t *testing.T) {
	authtest.RolesDecide(t)
	eng := gateTestEngine(t)
	for _, c := range []struct{ role, denied, says string }{
		{"writer", auth.VerbCreate, ""},
		{"reader", auth.VerbRead, `role "reader" holds no read capability`},
	} {
		t.Run(fmt.Sprintf("a %s who may not %s", c.role, c.denied), func(t *testing.T) {
			grantsAre(t, &sameGrants{grants: []auth.Grant{{Verb: c.denied, Resource: auth.ResourceData, Effect: auth.GrantDeny, SubjectId: "gate-3179"}}})
			s, cs, log := gateSignedIn(t, eng, map[string]any{"sub": "gate-3179", "sid": "a-session", "role": c.role})
			if said := gateSays(t, s, cs, log, gateMutationQuery); !strings.Contains(said, "holds no") {
				t.Fatalf("%q was answered %q, want a refusal", gateMutationQuery, said)
			}
			for _, call := range ownDeletionCalls {
				if said := gateSays(t, s, cs, log, call); !strings.Contains(said, c.says) || c.says == "" && said != "" {
					t.Errorf("%q was answered %q, want %q", call, said, c.says)
				}
			}
		})
	}
}
