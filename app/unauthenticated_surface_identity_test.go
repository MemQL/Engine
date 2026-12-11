package app

import (
	"net/http"
	"strings"
	"testing"
)

// The scope argument at the call site had no test.
//
// createHTTPServer passes a.unauthenticatedSurfaceRoutes(!a.verifierRequired).
// TestUnauthenticatedSurfaceRoutesIncludeMuxRoutesForIdentity exercises that
// helper directly with both values, so it proves the ASSEMBLY is right and
// says nothing about which value the caller actually passes. Reverting the
// argument to a literal false -- dropping the sign-in node from its mounted
// paths back to the contract routes -- left every other test green.
//
// The sign-in node's builder clears verifierRequired, so this test does too:
// it is the branch that runs in production on that node.
func TestIdentityBinaryAssertsTheRoutesItRegisters(t *testing.T) {
	a, fatals := newSurfaceWiringApp(t)
	a.verifierRequired = false
	a.identityVerifier = nil
	a.mux = http.NewServeMux()

	// A route app code mounts, declared nowhere. On the sign-in node the
	// assertion must see it; under the contract-only scope it is invisible.
	a.handleRoute("POST /internal/dump-secrets", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	a.createHTTPServer()

	if len(*fatals) == 0 {
		t.Fatal("the sign-in node must assert the routes app code registers, not just the " +
			"five contract routes -- an undeclared a.handleRoute route was accepted, so the " +
			"scope argument at the createHTTPServer call site has been narrowed (#2939)")
	}
	if !strings.Contains((*fatals)[0], "/internal/dump-secrets") {
		t.Errorf("the fatal must name the undeclared route, got: %v", *fatals)
	}
}
