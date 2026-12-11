package memql

// create_audit_event_enum_db_test.go -- every targetType createAuditEvent
// declares is writable.
//
// The audit writers may only emit a targetType the DSL enum declares. This is
// the other direction, against the real engine and database: every value
// createAuditEvent DECLARES is one the executor actually accepts and the row
// store actually keeps, and a value it does not declare is still refused with
// the enum error (`argument "targetType": value X is not in enum [...]`).
//
// Reading the list off the loaded function rather than pinning it keeps this
// test self-maintaining: a value added to the enum is exercised here, with no
// second list to update.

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

func TestCreateAuditEvent_EveryDeclaredTargetTypeIsWritable(t *testing.T) {
	eng, _, ctx := sharedReadMergeEngine(t)
	if eng == nil {
		return // skipped: no database
	}
	// Written the way every Go audit writer writes: internal origin stamped
	// for the call. auditEvent is cluster-owner-tier, and its create admits a
	// cluster owner or server code and nobody else.
	ctx = auth.ContextWithInternalOrigin(ctx)
	fn, _ := eng.functions.Get("createAuditEvent")
	require.NotNil(t, fn, "createAuditEvent must be registered from the embedded tree")
	require.NotNil(t, fn.ArgsSchema)

	var targetTypes []string
	for _, field := range fn.ArgsSchema.Fields {
		if field != nil && field.Name == "targetType" {
			for _, v := range field.Enum {
				targetTypes = append(targetTypes, fmt.Sprint(v))
			}
		}
	}
	// The floor is about 80% of what the enum declares. A shorter list means
	// the enum was narrowed or the parse lost it.
	require.GreaterOrEqual(t, len(targetTypes), 18, "createAuditEvent.targetType enum: %v", targetTypes)

	for _, tt := range targetTypes {
		t.Run(tt, func(t *testing.T) {
			rowID := runMutation(t, ctx, eng, "createAuditEvent", map[string]any{
				"eventId":    "audit-enum-" + strings.ToLower(tt) + "-" + id.NewShortId(),
				"occurredAt": time.Now().UTC().Format(time.RFC3339Nano),
				"category":   "auth",
				"action":     "enum_probe_" + strings.ToLower(tt),
				"targetType": tt,
				"targetId":   "probe-" + tt,
				"outcome":    "success",
			})
			require.Contains(t, rowID, "auditEvent", "the write must land on v1:identity:auditEvent, got %s", rowID)
		})
	}

	// The gate is still armed: a value the enum does not name is refused
	// before any row is written, with the enum error.
	t.Run("undeclared value is refused", func(t *testing.T) {
		// languageParser.QuoteString, not %q: Go's escape grammar is not the
		// MemQL lexer's.
		call := fmt.Sprintf(`mutation createAuditEvent(eventId: %s, occurredAt: %s, category: "auth", action: "enum_probe_refused", targetType: "notAConceptAnyoneDeclared")`,
			languageParser.QuoteString("audit-enum-refused-"+id.NewShortId()),
			languageParser.QuoteString(time.Now().UTC().Format(time.RFC3339Nano)))
		_, err := eng.Execute(ctx, call)
		require.Error(t, err)
		require.Contains(t, err.Error(), "is not in enum")
	})
}
