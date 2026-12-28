package app

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/MemQL/Engine/component/database/dbtest"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// An app asks for a right that none of its permissions opens. No type of node
// starts with it: each ends while it is built, before it serves anything, with an
// error that names the right.
func TestARightThatNoPermissionOpensStopsTheStart(t *testing.T) {
	keepProcessState(t)
	memqldsl.RegisterTree("desk", fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
		"builtins.memql": {Data: []byte(`/// Sends from the desk.
@executor("integration.desk.send")
@requiresCapability("execute", "app:desk/send")
builtin deskSend { }
`)},
		"seeds.memql": {Data: []byte(`use rbac.concepts.{ capability }

@description("owner: send from the desk.")
seed capability desk-owner-send { roleSlug: "owner"  verb: "execute"  resourceType: "app:desk/send"  predefined: true }
@description("owner: retire a desk.")
seed capability desk-owner-retire { roleSlug: "owner"  verb: "execute"  resourceType: "app:desk/retire"  predefined: true }
`)},
	})
	t.Cleanup(func() { memqldsl.UnregisterTree("desk") })

	t.Setenv("MEMQL_SERVICE_NAME", "memql")
	t.Setenv("MEMQL_DEPLOY_PROVIDER", "docker-local")
	t.Setenv("MEMQL_DATABASE_DSN", dbtest.EmptyDatabase(t, "nodes that do not start"))
	t.Setenv("MEMQL_IDENTITY_VERIFIER_BASE_URL", "http://"+loopbackAddress(t))
	t.Setenv("MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER", nodesIdentityOrigin)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_AUDIENCE", "memql")
	for name, build := range map[string]func(*slog.Logger, string, Overrides) *App{
		"identity": buildSignInNode,
		"bff":      buildAPINode,
		"desk": func(logger *slog.Logger, version string, overrides Overrides) *App {
			return buildAppNode(logger, version, overrides, "desk")
		},
	} {
		t.Run(name, func(t *testing.T) {
			nodeEnv(t, name, loopbackAddress(t))
			refused := refusalOf(func(overrides Overrides) {
				build(slog.New(slog.NewTextHandler(io.Discard, nil)), "test", overrides)
			})
			for _, says := range []string{
				"execute app:desk/send is asked for (deskSend), and no permission opens it",
				"execute app:desk/retire is given to a role, and no permission opens it",
			} {
				if !strings.Contains(refused, says) {
					t.Errorf("the start says %q, and not %q", refused, says)
				}
			}
		})
	}
}

// refusalOf builds a node and returns why it refused to start, or "".
func refusalOf(build func(Overrides)) (refused string) {
	defer func() {
		if r := recover(); r != nil {
			why, ok := r.(startRefused)
			if !ok {
				panic(r)
			}
			refused = why.err.Error()
		}
	}()
	build(Overrides{FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
		panic(startRefused{err: fmt.Errorf("%s %v", msg, args)})
	}})
	return ""
}
