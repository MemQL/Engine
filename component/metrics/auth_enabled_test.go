package metrics

import "testing"

// The auth-enabled gauge starts at 1, because auth is enforced by default, and
// follows SetAuthEnabled both ways.
func TestSetAuthEnabled(t *testing.T) {
	t.Cleanup(func() { SetAuthEnabled(true) })
	if got := AuthEnabledValue(); got != 1 {
		t.Fatalf("auth-enabled gauge at boot = %v, want 1", got)
	}
	SetAuthEnabled(false)
	if got := AuthEnabledValue(); got != 0 {
		t.Fatalf("after SetAuthEnabled(false) = %v, want 0", got)
	}
	SetAuthEnabled(true)
	if got := AuthEnabledValue(); got != 1 {
		t.Fatalf("after SetAuthEnabled(true) = %v, want 1", got)
	}
}
