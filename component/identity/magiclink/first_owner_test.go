package magiclink

import (
	"github.com/MemQL/Engine/component/identity"
	"testing"
)

func TestFirstOwnerRequiresDedicatedMail(t *testing.T) {
	cfg := identity.Config{BaseURL: "https://identity.example.test", DeployProvider: "kubernetes", SigningKeyB64: "test"}
	cfg.Bootstrap.Domain = "example.test"
	for _, k := range []string{"ADDR", "USERNAME", "PASSWORD", "FROM", "CA_FILE"} {
		t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_"+k, "")
	}
	if _, err := FirstOwnerDelivery(cfg); err == nil {
		t.Fatal("accepted no sender")
	}
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_ADDR", "localhost:2465")
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_USERNAME", "test")
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_PASSWORD", "test")
	t.Setenv("MEMQL_IDENTITY_BOOTSTRAP_SMTP_FROM", "noreply@example.test")
	if _, err := FirstOwnerDelivery(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Bootstrap.OwnerEmail = "other@example.test"
	if _, err := FirstOwnerDelivery(cfg); err == nil {
		t.Fatal("mixed claim modes")
	}
}
