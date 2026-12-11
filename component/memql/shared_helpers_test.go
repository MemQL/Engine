package memql

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memqldsl "github.com/MemQL/Engine/dsl"
	"github.com/stretchr/testify/require"
)

// Helpers several test files share.

// userActorContext is a context carrying a plain user-role token: the actor
// the engine extracts from it does not begin with "system:".
func userActorContext() (context.Context, string) {
	token := &auth.TokenInfo{
		Subject: "user-abc",
		Claims: map[string]any{
			"sub":  "user-abc",
			"role": "user",
		},
	}
	return auth.ContextWithToken(context.Background(), token), "user-abc"
}

// systemSeedContext is the context the seed materializer writes under: a
// system token.
func systemSeedContext() (context.Context, string) {
	token := &auth.TokenInfo{
		Subject: "system:seedMaterializer",
		Claims: map[string]any{
			"sub":  "system:seedMaterializer",
			"role": "system",
		},
	}
	return auth.ContextWithToken(context.Background(), token), "system:seedMaterializer"
}

// validatorOnNilEngine is the receiver for validators that read only the
// payload, the actor and the context's identity, so their tests need no
// database.
func validatorOnNilEngine() *MemQLEngine { return nil }

// userCtx is a context acting as the user userId.
func userCtx(userId string) context.Context {
	return auth.ContextWithUserActor(context.Background(), userId)
}

// mountOverlayDomains registers each top-level directory of root that holds a
// .memql file as a domain of the embedded tree, and returns the function that
// removes them again. A test calls it before LoadUnifiedConcepts or Init, and
// the removal in its cleanup.
func mountOverlayDomains(root fs.FS) (unmount func()) {
	var mounted []string
	entries, _ := fs.ReadDir(root, ".")
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
			continue
		}
		holds := false
		_ = fs.WalkDir(root, name, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(p, ".memql") {
				holds = true
				return fs.SkipAll
			}
			return nil
		})
		if !holds {
			continue
		}
		sub, err := fs.Sub(root, name)
		if err != nil {
			continue
		}
		memqldsl.RegisterTree(name, sub)
		mounted = append(mounted, name)
	}
	return func() {
		for _, name := range mounted {
			memqldsl.UnregisterTree(name)
		}
		mounted = nil
	}
}

// repoRoot ascends from this file's directory to the repository root, the
// directory holding go.work.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve caller path")
	}
	dir := filepath.Dir(thisFile)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.work not found walking up from test file")
		}
		dir = parent
	}
}

// queryIds runs a query and returns the ids of the returned rows.
func queryIds(t *testing.T, ctx context.Context, eng *MemQLEngine, q string) []string {
	t.Helper()
	res, err := eng.Execute(ctx, q)
	require.NoError(t, err, "query must not error: %s", q)
	require.NotNil(t, res)
	ids := []string{}
	if res.Bundle != nil {
		for _, n := range res.Bundle.Nodes {
			ids = append(ids, n.GetId())
		}
	}
	return ids
}

// contains reports whether ids holds want, as the bare or the canonical id.
func contains(ids []string, want string) bool {
	for _, id := range ids {
		if id == want || strings.HasSuffix(id, want) {
			return true
		}
	}
	return false
}

// testRunNonce makes a row id unique to this run: the test database is
// long-lived and rows are append-only, so an id from the test name alone
// would collect a version per run.
var testRunNonce = fmt.Sprintf("%d", time.Now().UnixNano())

// actorCtx is a context carrying claims and the token built from them.
func actorCtx(claims map[string]any) context.Context {
	ctx := auth.ContextWithClaims(context.Background(), claims)
	return auth.ContextWithToken(ctx, auth.BuildTokenInfo(claims))
}
