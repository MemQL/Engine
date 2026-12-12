package http

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"

	"github.com/MemQL/Engine/component/identity"
)

// The mailbox proof only permits the first passkey ceremony. No request
// field can select an address, registration policy, redirect or user.
func (s *Server) handleHostedOwner(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.HostedOwner == nil || s.Cfg.LocalPasskeyOnly() || s.MLVerifier == nil {
		http.NotFound(w, r)
		return
	}
	if !s.requireSecureRequest(w, r) {
		return
	}
	if ok, _ := passkeyLimiter(s).Allow(clientIP(r)); !ok {
		s.writeJSONError(w, r, http.StatusTooManyRequests, "rate_limited", "Too many setup attempts. Try again later.")
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	d.DisallowUnknownFields()
	if r.URL.RawQuery != "" || err != nil || typ != "application/json" || d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
		s.writeJSONError(w, r, http.StatusBadRequest, "invalid_request", "Expected a verification code.")
		return
	}
	token, err := s.HostedOwner.Finish(identity.ContextWithSystemActor(r.Context()), s.MLVerifier, in.Code)
	if err != nil {
		s.writeJSONError(w, r, http.StatusForbidden, "claim_refused", "Unable to verify this claim.")
		return
	}
	writeJSON(w, http.StatusOK, SetupResponse{BootstrapToken: token})
}
