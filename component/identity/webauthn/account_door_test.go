package webauthn

import "testing"

// The relying party for an account's reserved front door (epic memql#5168,
// design G).
//
// These live HERE rather than beside the DoorResolver that feeds them because
// component/identity imports this package -- an in-package test there cannot
// import it back.

// ===========================================================================
// The relying party
// ===========================================================================

// ONE PASSKEY ACROSS BOTH HOSTS. The RP id is the reserved name rather than
// the id. host, because an RP id may be a registrable-domain suffix of the
// origin -- scoping it to id. would mint a credential the OS could never use,
// and WebAuthn credentials cannot be re-scoped afterwards.
func TestTheDoorsRelyingPartyIsTheReservedName(t *testing.T) {
	rpID, origin, err := RelyingPartyForDoor("memql.acme.com")
	if err != nil {
		t.Fatalf("RelyingPartyForDoor: %v", err)
	}
	if rpID != "memql.acme.com" {
		t.Errorf("rpID = %q, want the reserved name so one passkey works on app. and id. alike", rpID)
	}
	if origin != "https://id.memql.acme.com" {
		t.Errorf("origin = %q, want the id. host the ceremony runs on", origin)
	}
}

func TestARelyingPartyRefusesAnUnusableName(t *testing.T) {
	for _, name := range []string{"", "   ", "localhost", "acme"} {
		if _, _, err := RelyingPartyForDoor(name); err == nil {
			t.Errorf("RelyingPartyForDoor(%q) returned no error; a guessed RP id mints credentials scoped to the wrong place", name)
		}
	}
}

// ===========================================================================
// The sign-in node's own pages
// ===========================================================================

// Each door has one origin for them. A page is drawn there and a touch counts
// only there, so where there is no such origin there is "", which is no page's.
func TestSignInOriginIsWhereADoorsPeopleTouchTheirPasskeys(t *testing.T) {
	const issuer = "https://identity.example.test"
	for _, tc := range []struct{ baseURL, reservedName, want string }{
		{issuer, "", issuer},
		{issuer + "/", "", issuer},
		{"http://localhost:8080", "", "http://localhost:8080"},
		{issuer, "memql.acme.test", "https://id.memql.acme.test"},
		{"", "", ""},
		{"identity.example.test", "", ""},
		{issuer, "acme", ""},
	} {
		if got := SignInOrigin(tc.baseURL, tc.reservedName); got != tc.want {
			t.Errorf("SignInOrigin(%q, %q) = %q, want %q", tc.baseURL, tc.reservedName, got, tc.want)
		}
	}
}

// The proxy in front of the node has the port and the scheme, and a host may be
// written in capitals or with the dot a full name ends in. None of that makes it
// another host.
func TestOnHostComparesNamesAlone(t *testing.T) {
	for _, tc := range []struct {
		origin, host string
		want         bool
	}{
		{"https://id.memql.acme.test", "id.memql.acme.test", true},
		{"https://ID.memql.acme.test:8443", "id.memql.acme.test", true},
		{"http://id.memql.acme.test", "ID.memql.acme.test.:443", true},
		{"http://[::1]:8080", "[::1]", true},
		{"https://id.memql.acme.test", "app.memql.acme.test", false},
		{"https://id.memql.acme.test", "id.memql.acme.test.other.test", false},
		{"https://id.memql.acme.test", "", false},
		{"", "", false}, // "" is no page's origin, and no host
	} {
		if got := OnHost(tc.origin, tc.host); got != tc.want {
			t.Errorf("OnHost(%q, %q) = %v, want %v", tc.origin, tc.host, got, tc.want)
		}
	}
}
