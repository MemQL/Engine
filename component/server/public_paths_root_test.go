package server

import "testing"

// PublicPaths() has two consumers with different matching rules over the
// same list: the boot-time unauthenticated-surface check treats a bare "/" as
// an exact declaration only and is safe, but verifier.shouldBypassAuth's
// exact-match branch (component/identity/verifier/middleware.go) has NO "/"
// guard at all -- the guard that skips "/" there lives only in the PREFIX
// loop below the exact-match check. A "/" entry would therefore bypass
// authentication for a root request on EVERY verifier-consuming node.
func TestPublicPathsDoesNotIncludeBareRoot(t *testing.T) {
	t.Parallel()
	for _, p := range PublicPaths() {
		if p == "/" {
			t.Fatalf(`PublicPaths() contains a bare "/". verifier.shouldBypassAuth's `+
				`exact-match branch has no "/" guard, so this would bypass authentication for a root `+
				`request on every verifier-consuming node: got %q`, p)
		}
	}
}
