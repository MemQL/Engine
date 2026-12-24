package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestCORS_NoCredentialsWithWildcard asserts the audit-driven fix:
// when the allow-list contains `*`, the middleware must NOT emit
// `Access-Control-Allow-Credentials: true`. Pairing wildcard
// origin + credentials is a CORS-spec violation that browsers
// reject; the older behaviour echoed the caller's Origin alongside
// credentials, which is a credentialed-XHR exfiltration surface.
func TestCORS_NoCredentialsWithWildcard(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	wrapped := corsMiddleware([]string{"*"}, inner, nil)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://attacker.example.com")
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://attacker.example.com" {
		t.Errorf("Allow-Origin = %q, want echoed caller origin (wildcard mode)", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("Allow-Credentials must NOT be set when allow-list is wildcard, got %q", got)
	}
}

// TestCORS_CredentialsWithExplicitAllowlist asserts the inverse:
// when the allow-list is explicit, credentials are emitted (the
// legitimate credentialed-XHR use case).
func TestCORS_CredentialsWithExplicitAllowlist(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	wrapped := corsMiddleware([]string{"https://app.example.com"}, inner, nil)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Errorf("Allow-Origin = %q, want explicit allowed origin", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("Allow-Credentials = %q, want true under explicit allow-list", got)
	}
}

// TestCORS_DisallowedOriginGetsNothing — origins NOT on the
// explicit allow-list get no CORS headers at all; the browser
// will block the request itself.
func TestCORS_DisallowedOriginGetsNothing(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	wrapped := corsMiddleware([]string{"https://app.example.com"}, inner, nil)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("Allow-Origin = %q, want absent for disallowed origin", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("Allow-Credentials = %q, want absent", got)
	}
}

// TestAllowsOriginIsTheMiddlewaresRule: a route that has to know whether a page
// may ask gets the answer the middleware gives that page's browser.
func TestAllowsOriginIsTheMiddlewaresRule(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, tc := range []struct {
		name, origin string
		listed       []string
		allowed      bool
	}{
		{"every origin, with no list", "https://app.example.com", nil, true},
		{"the opaque origin, with no list", "null", nil, true},
		{"no origin, with no list", "", nil, false},
		{"one on the list", "https://app.example.com", []string{"https://app.example.com"}, true},
		{"one on the list, in another case", "https://APP.example.com", []string{"https://app.example.com"}, true},
		{"one that is not", "https://evil.example.com", []string{"https://app.example.com"}, false},
		{"the opaque origin, with a list", "null", []string{"https://app.example.com"}, false},
		{"no origin, with a list", "", []string{"https://app.example.com"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := NewServer(WithAllowedOrigins(tc.listed...))
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Origin", tc.origin)
			rec := httptest.NewRecorder()
			corsMiddleware(srv.config.allowedOrigins, inner, nil).ServeHTTP(rec, req)

			if got := rec.Header().Get("Access-Control-Allow-Origin") != ""; got != tc.allowed {
				t.Errorf("the middleware allows it: %v, want %v", got, tc.allowed)
			}
			if got := srv.AllowsOrigin(tc.origin); got != tc.allowed {
				t.Errorf("AllowsOrigin = %v, want %v", got, tc.allowed)
			}
		})
	}
	if (*Server)(nil).AllowsOrigin("https://app.example.com") {
		t.Error("no server allows an origin")
	}
}
