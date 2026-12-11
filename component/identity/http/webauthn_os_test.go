package http

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/identity/webauthn"
	"github.com/stretchr/testify/require"
)

func TestShellPasskeyCrossReplicaKeepsRPAndRejectsUntrustedOrigin(t *testing.T) {
	for _, tc := range []struct {
		origin string
		begin  WebAuthnLoginBeginRequest
		admit  bool
	}{
		{"https://os.test", pkceBeginRequest(), true},
		{"https://evil.test", pkceBeginRequest(), false},
	} {
		t.Run(tc.origin, func(t *testing.T) {
			a := newHTTPSoftwareAuthenticator(t)
			a.origin = tc.origin
			a.signCount = 1
			first, _ := newPasskeyLoginServer(t, loginPasskeyRow(a, passkeyTestUserId, 0, true))
			second, _ := newPasskeyLoginServer(t, loginPasskeyRow(a, passkeyTestUserId, 0, true))
			shared := webauthn.NewMemoryChallengeBackend()
			for _, replica := range []*Server{first, second} {
				replica.ChallengeBackend = shared
			}
			begin := decodeLoginBegin(t, beginPasskeyLogin(t, first, tc.begin))
			require.Equal(t, passkeyTestRPID, begin.RequestOptions.Response.RelyingPartyID)
			rec := drivePasskey(t, second, "/auth/webauthn/login/finish", "", WebAuthnLoginFinishRequest{
				ChallengeId: begin.ChallengeId, Credential: a.assert(begin.RequestOptions.Response.Challenge.String(), passkeyTestUserId),
			}, second.handleWebAuthnLoginFinish)
			if tc.admit {
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			} else {
				require.NotEqual(t, http.StatusOK, rec.Code)
			}
			replay := drivePasskey(t, first, "/auth/webauthn/login/finish", "", WebAuthnLoginFinishRequest{
				ChallengeId: begin.ChallengeId, Credential: a.assert(begin.RequestOptions.Response.Challenge.String(), passkeyTestUserId),
			}, first.handleWebAuthnLoginFinish)
			require.NotEqual(t, http.StatusOK, replay.Code)
		})
	}
}

func TestRelatedOriginsComeOnlyFromInstallationConfiguration(t *testing.T) {
	s, _ := newPasskeyLoginServer(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://evil.test/.well-known/webauthn", nil)
	r.Header.Set("Origin", "https://evil.test")
	s.handleWebAuthnOrigins(w, r)
	require.Equal(t, `{"origins":["https://os.test"]}`, strings.TrimSpace(w.Body.String()))
}
