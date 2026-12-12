package http

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/stretchr/testify/require"
)

func TestHostedOwnerOnlyAcceptsSecureJSONWithDeliveryEnabled(t *testing.T) {
	t.Setenv(envAllowInsecurePair, "")
	for _, tc := range []struct {
		name, provider, target, content, body string
		enabled                               bool
		status                                int
	}{
		{"disabled", "kubernetes", "https://identity.test/setup/claim", "application/json", "{}", false, 404},
		{"local", "docker-local", "https://identity.test/setup/claim", "application/json", "{}", true, 404},
		{"insecure", "kubernetes", "http://identity.test/setup/claim", "application/json", "{}", true, 403},
		{"form", "kubernetes", "https://identity.test/setup/claim", "application/x-www-form-urlencoded", "code=private", true, 400},
		{"query", "kubernetes", "https://identity.test/setup/claim?code=private", "application/json", "{}", true, 400},
		{"extra object", "kubernetes", "https://identity.test/setup/claim", "application/json", "{}{}", true, 400},
		{"extra field", "kubernetes", "https://identity.test/setup/claim", "application/json", `{"email":"other@example.test"}`, true, 400},
		{"oversized", "kubernetes", "https://identity.test/setup/claim", "application/json", strings.Repeat(" ", 1025) + "{}", true, 400},
		{"malformed proof", "kubernetes", "https://identity.test/setup/claim", "application/json", `{"code":"private"}`, true, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{Cfg: identity.Config{DeployProvider: tc.provider}, Logger: slog.Default(), MLVerifier: &magiclink.Verifier{}}
			if tc.enabled {
				s.HostedOwner = &magiclink.OwnerClaim{}
			}
			r := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.content)
			rr := httptest.NewRecorder()
			s.handleHostedOwner(rr, r)
			require.Equal(t, tc.status, rr.Code)
			require.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
			require.NotContains(t, rr.Body.String(), "private")
			require.NotContains(t, rr.Body.String(), "bootstrapToken")
		})
	}
}
