package webauthn

// Store-level tests for the passkey management operations (memql#3409).
//
// They assert the two things a caller cannot see for itself: WHAT query
// the store emits, and WHICH ACTOR it emits it under, which is what the
// memql#2513 credential guard admits or rejects.

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// captureEngine records every query and the actor it ran under.
type captureEngine struct {
	queries []string
	actors  []string
}

func (e *captureEngine) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	e.queries = append(e.queries, query)
	e.actors = append(e.actors, auth.ActorFromContext(ctx))
	return &memqlengine.ExecuteResult{}, nil
}

func (e *captureEngine) only(t *testing.T) (string, string) {
	t.Helper()
	if len(e.queries) != 1 {
		t.Fatalf("expected exactly one engine call, got %d: %v", len(e.queries), e.queries)
	}
	return e.queries[0], e.actors[0]
}

// TestManagementWritesRunUnderTheSystemCredentialActor pins the actor.
//
// A passkey row is in the memql#2513 machine-credential set, so the
// engine admits a write to it ONLY from a system actor. The handler that
// calls this method runs under the signed-in user's session, and if
// that actor reached the engine every rename would be
// rejected at the row-write guard. Asserted here rather than left to an
// integration test because the failure is silent at compile time and
// total at runtime.
func TestManagementWritesRunUnderTheSystemCredentialActor(t *testing.T) {
	// Start from a caller actor, which is what the request context
	// actually carries: the helper must REPLACE it, not defer to it.
	base := auth.ContextWithUserActor(context.Background(), "v1:identity:user:alice")

	t.Run("rename", func(t *testing.T) {
		engine := &captureEngine{}
		store := &Store{Engine: engine}
		if err := store.Rename(base, "pk-1", "Work laptop"); err != nil {
			t.Fatalf("Rename: %v", err)
		}
		query, actor := engine.only(t)
		if !strings.HasPrefix(actor, "system:") {
			t.Errorf("Rename ran as %q, want a system: actor", actor)
		}
		if !strings.Contains(query, "renamePasskeyIdentity") || !strings.Contains(query, `label:"Work laptop"`) {
			t.Errorf("Rename emitted %q, want renamePasskeyIdentity carrying the new label", query)
		}
	})
}

// TestRenameRejectsEmptyInput keeps the store from emitting a mutation
// that would blank a passkey's only human-readable field.
func TestRenameRejectsEmptyInput(t *testing.T) {
	engine := &captureEngine{}
	store := &Store{Engine: engine}
	if err := store.Rename(context.Background(), "pk-1", "   "); err == nil {
		t.Error("Rename accepted a blank label; the label is the only thing that tells two " +
			"authenticators apart in the list")
	}
	if len(engine.queries) != 0 {
		t.Errorf("Rename hit the engine anyway: %v", engine.queries)
	}
}
