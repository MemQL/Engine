package identity

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

func TestDefaultJoiningPolicyIsInvitationOnly(t *testing.T) {
	t.Setenv("MEMQL_IDENTITY_ENABLED", "false")
	t.Setenv("MEMQL_IDENTITY_REGISTRATION_MODE", "")
	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RegistrationMode != RegistrationModeInviteOnly {
		t.Fatalf("default registration mode = %s", cfg.RegistrationMode)
	}
}

func TestRegistrationPolicyDoesNotFallBackOnStorageFailure(t *testing.T) {
	store := &Store{Engine: &bootstrapFakeEngine{settingsErr: errors.New("unavailable")}}
	_, err := store.RegistrationConfig(t.Context(), Config{RegistrationMode: RegistrationModeOpen})
	if err == nil {
		t.Fatal("a failed saved-policy read reopened registration from boot defaults")
	}
}

func TestRegistrationListsRejectInvalidOrMissingDomains(t *testing.T) {
	for _, test := range []struct{ mode, approved, internal, notify string }{
		{"domain_restricted", "", "", ""},
		{"open", "", "https://example.com", ""},
		{"open", "", "*.example.com", ""},
		{"open", "bad..test", "", ""},
		{"waitlist", "", "", "someone"},
	} {
		if err := ValidateRegistrationLists(test.mode, test.approved, test.internal, test.notify); err == nil {
			t.Errorf("accepted invalid joining policy: %+v", test)
		}
	}
	if err := ValidateRegistrationLists("domain_restricted", " Example.com, team.test ", "example.com", "ops@example.com"); err != nil {
		t.Fatal(err)
	}
}

// Where places decide, whoever comes from the instance's own domains gets no place by the
// role that the settings name for them, and an older name stops nobody from signing in.
func TestTheSavedInternalRoleGivesNoPlace(t *testing.T) {
	read := func(role string) (Config, error) {
		node := clusterSettingsNode("2026-06-20T00:00:00Z")
		node.Payload.Fields["registrationMode"] = structpb.NewStringValue("open")
		node.Payload.Fields["internalDefaultRole"] = structpb.NewStringValue(role)
		store := &Store{Engine: &bootstrapFakeEngine{settingsNodes: []*memqlv1.MemoryNode{node}}}
		return store.RegistrationConfig(t.Context(), Config{})
	}
	undo := auth.SetPlacesDecide(false)
	for _, role := range []string{"manager", "support-lead", ""} {
		if _, err := read(role); err == nil {
			t.Errorf("%q is a role without places", role)
		}
	}
	if cfg, err := read("owner"); err != nil || cfg.InternalDefaultRole != "owner" {
		t.Errorf("owner, without places: %q %v", cfg.InternalDefaultRole, err)
	}
	undo()

	t.Cleanup(auth.SetPlacesDecide(true))
	for saved, want := range map[string]string{
		"user": "user", "viewer": "viewer", "admin": "admin", "developer": "developer", "support-lead": "support-lead",
		"writer": "writer", "reader": "reader",
		"owner": "reader", "manager": "reader", " Manager ": "reader", "member": "reader",
	} {
		cfg, err := read(saved)
		if err != nil || cfg.InternalDefaultRole != want {
			t.Errorf("%q is read as %q, want %q: %v", saved, cfg.InternalDefaultRole, want, err)
			continue
		}
		if place := auth.PlaceOf(map[string]any{"active": true, "role": cfg.InternalDefaultRole}); place != auth.PlaceMember || auth.IsClusterOperator(auth.Role(cfg.InternalDefaultRole)) {
			t.Errorf("%q makes a new person %q", saved, place)
		}
	}
	if _, err := read(""); err == nil {
		t.Error("settings without a role were read")
	}
}
