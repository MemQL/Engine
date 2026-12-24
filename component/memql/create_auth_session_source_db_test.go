package memql

// create_auth_session_source_db_test.go -- every session source
// createAuthSession declares is writable.
//
// A grant spends its single-use credential and THEN persists the session. The
// RFC 8628 device grant, for one, spends the device code and then writes the
// session with source "device_code"; if the createAuthSession `source` enum
// (or the authSession concept field behind it) did not declare that value,
// every redemption would fail after the code was gone. A suite that runs the
// real handlers against a fake engine accepting any mutation string cannot see
// that; only a real engine refuses the value. This is the test that meets one.
//
// The identity service may only emit a session source both DSL enums declare.
// This is the other direction, against the real engine and database: every
// value createAuthSession DECLARES is one the executor actually accepts and the
// row store actually keeps, and a value it does not declare is still refused
// with the enum error. Reading the list off the loaded function keeps it
// self-maintaining -- a new grant's value is exercised here with no second
// list to update.

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/id"
)

func TestCreateAuthSession_EveryDeclaredSourceIsWritable(t *testing.T) {
	eng, _, ctx := sharedReadMergeEngine(t)
	if eng == nil {
		return // skipped: no database
	}
	// A session is written by the server, which is how the identity service's
	// store writes one.
	ctx = auth.ContextWithInternalOrigin(ctx)
	fn, _ := eng.functions.Get("createAuthSession")
	require.NotNil(t, fn, "createAuthSession must be registered from the embedded tree")
	require.NotNil(t, fn.ArgsSchema)

	var sources []string
	for _, field := range fn.ArgsSchema.Fields {
		if field != nil && field.Name == "source" {
			for _, v := range field.Enum {
				sources = append(sources, fmt.Sprint(v))
			}
		}
	}
	// The identity service writes sessions from three paths: the /oauth/token
	// grants ("bff_exchange", "device_code") and the browser cookie path
	// ("oidc_cookie"). A declared list missing any of them means a live
	// grant's session persist is refused AFTER its single-use credential is
	// spent.
	for _, emitted := range []string{"bff_exchange", "oidc_cookie", "device_code"} {
		require.Contains(t, sources, emitted,
			"createAuthSession.source does not declare %q, so that grant's session write is refused by the real engine (enum: %v)",
			emitted, sources)
	}

	for _, source := range sources {
		t.Run(source, func(t *testing.T) {
			rowID := runMutation(t, ctx, eng, "createAuthSession", map[string]any{
				"sessionId": "authsession-src-" + strings.ReplaceAll(source, "_", "-") + "-" + id.NewShortId(),
				"subject":   "v1:identity:user:source-probe",
				"tokenHash": strings.Repeat("a", 64),
				"source":    source,
				"expiresAt": time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
			})
			require.Contains(t, rowID, "authSession", "the write must land on v1:identity:authSession, got %s", rowID)
		})
	}

	// The gate is still armed: a value the enum does not name is refused
	// before any row is written.
	t.Run("undeclared value is refused", func(t *testing.T) {
		// languageParser.QuoteString, not %q: Go's escape grammar is not the
		// MemQL lexer's.
		call := fmt.Sprintf(`mutation createAuthSession(sessionId: %s, subject: "v1:identity:user:source-probe", tokenHash: %s, source: "notASourceAnyoneEmits", expiresAt: %s)`,
			languageParser.QuoteString("authsession-src-refused-"+id.NewShortId()),
			languageParser.QuoteString(strings.Repeat("b", 64)),
			languageParser.QuoteString(time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)))
		_, err := eng.Execute(ctx, call)
		require.Error(t, err)
		require.Contains(t, err.Error(), "is not in enum")
	})
}
