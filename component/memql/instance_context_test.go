package memql

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// TestContextAsInstanceIsTheInstanceUnderTheCallersSystemActor: the context
// is the one the start-up seeding reads and writes under, the instance's own,
// but it names the caller's system actor, so what it does is told apart.
func TestContextAsInstanceIsTheInstanceUnderTheCallersSystemActor(t *testing.T) {
	ctx, err := ContextAsInstance(context.Background(), " system:app:notices ")
	if err != nil {
		t.Fatal(err)
	}
	access, ok := auth.AccessFromContext(ctx)
	if !ok {
		t.Fatal("the context carries no access")
	}
	seeding, _ := auth.AccessFromContext(systemActorContext(context.Background()))
	if access.UserId != "system:app:notices" || access.Role != seeding.Role ||
		access.Unranked != seeding.Unranked || access.Synthetic != seeding.Synthetic {
		t.Errorf("the context's access is %+v, want the seeding's %+v under system:app:notices", access, seeding)
	}
	if actor, _ := mutationActor(ctx); actor != "system:app:notices" {
		t.Errorf("a write under the context is stamped %q, want system:app:notices", actor)
	}

	for _, actor := range []string{"", "user:someone", "app:notices", seedMaterializerActor} {
		if _, err := ContextAsInstance(context.Background(), actor); err == nil || !strings.Contains(err.Error(), "is not a system actor of its own") {
			t.Errorf("ContextAsInstance(%q) = %v, want a refusal", actor, err)
		}
	}
}
