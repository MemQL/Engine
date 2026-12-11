package memql

import (
	"strings"
	"testing"
)

// TestRBACBaseRoleImmutableGuard pins the E1.2 runtime-immutability contract:
// the validateRbacBaseRoleImmutable guard rejects a NON-system-actor write to
// a predefined role (whether the predefined flag is in the proposed payload or
// only in the prior row), while allowing a system actor and allowing a
// non-predefined custom-role write by a user actor. The guard touches no
// engine field, so it runs through a nil receiver (DB-free).
func TestRBACBaseRoleImmutableGuard(t *testing.T) {
	userCtx, userActor := userActorContext()
	sysCtx, sysActor := systemSeedContext()

	t.Run("user-actor edit of predefined-in-payload is rejected", func(t *testing.T) {
		payload := map[string]any{"slug": "owner", "rank": int64(999), "predefined": true}
		err := validatorOnNilEngine().validateRbacBaseRoleImmutable(userCtx, payload, false, userActor)
		if err == nil {
			t.Fatal("expected rejection for user-actor edit of a predefined role; got nil")
		}
		for _, want := range []string{"immutable", "v1:rbac:role", "system actor"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing substring %q", err.Error(), want)
			}
		}
	})

	t.Run("user-actor edit of prior-predefined row is rejected even if delta flips the flag", func(t *testing.T) {
		// The caller tries to flip predefined to false on an existing base
		// role; the prior-row flag still gates the write.
		payload := map[string]any{"slug": "admin", "predefined": false}
		err := validatorOnNilEngine().validateRbacBaseRoleImmutable(userCtx, payload, true, userActor)
		if err == nil {
			t.Fatal("expected rejection: prior-predefined row must stay immutable even when the delta flips predefined=false")
		}
	})

	t.Run("system actor may (re)materialize a predefined role", func(t *testing.T) {
		payload := map[string]any{"slug": "owner", "rank": int64(400), "predefined": true}
		if err := validatorOnNilEngine().validateRbacBaseRoleImmutable(sysCtx, payload, true, sysActor); err != nil {
			t.Fatalf("system actor must be able to re-seed a base role; got %v", err)
		}
	})

	t.Run("user actor may write a non-predefined custom role", func(t *testing.T) {
		payload := map[string]any{"slug": "team-lead", "rank": int64(250), "predefined": false}
		if err := validatorOnNilEngine().validateRbacBaseRoleImmutable(userCtx, payload, false, userActor); err != nil {
			t.Fatalf("a non-predefined custom-role write must pass for a user actor; got %v", err)
		}
	})
}
