package http

// setup.go -- POST /setup: a local instance is claimed from outside it.
//
// A fresh instance has no owner. The setup page that began the owner's
// passkey enrolment is not served by the engine, so nothing outside the
// sign-in node's own process could begin one. This route does in JSON what
// that page's form did on a local instance (MEMQL_DEPLOY_PROVIDER=docker-local):
// under the bootstrap gate, on an instance that is provably unclaimed, it
// begins the owner's enrolment and answers its token. The owner's passkey is
// then registered at /auth/webauthn/register/begin and /finish with
// `Authorization: Bootstrap <token>`, and the claim completes there.
//
// Only a local instance is served. A hosted instance verifies the operator's
// configured mailbox via POST /setup/claim before enrolling a passkey.
//
// The token travels in the answer, so the request must be secure, as on the
// passkey routes that take it.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/MemQL/Engine/component/identity"
)

// setupBodyLimit bounds the claim's body: a few short fields.
const setupBodyLimit = 16 << 10

// SetupRequest is the claim of a fresh local instance: the owner's details,
// the instance's domain and its organization's name, and optionally the
// registration settings the instance starts with.
type SetupRequest struct {
	Domain                    string `json:"domain"`
	BrandName                 string `json:"brandName"`
	OwnerEmail                string `json:"ownerEmail"`
	OwnerFirstName            string `json:"ownerFirstName"`
	OwnerLastName             string `json:"ownerLastName"`
	OwnerPhone                string `json:"ownerPhone,omitempty"`
	OwnerPrimaryRole          string `json:"ownerPrimaryRole,omitempty"`
	OwnerGender               string `json:"ownerGender,omitempty"`
	OwnerBirthdate            string `json:"ownerBirthdate,omitempty"`
	RegistrationMode          string `json:"registrationMode,omitempty"`
	RegistrationDomains       string `json:"registrationDomains,omitempty"`
	InternalDomains           string `json:"internalDomains,omitempty"`
	InternalDefaultRole       string `json:"internalDefaultRole,omitempty"`
	AccessRequestNotifyEmails string `json:"accessRequestNotifyEmails,omitempty"`
}

// SetupResponse carries the token of the owner's passkey enrolment, which the
// passkey routes take as `Authorization: Bootstrap <token>`.
type SetupResponse struct {
	BootstrapToken string `json:"bootstrapToken"`
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if !s.Cfg.LocalPasskeyOnly() {
		http.NotFound(w, r)
		return
	}
	if !s.requireSecureRequest(w, r) {
		return
	}
	if allowed, _ := passkeyLimiter(s).Allow(clientIP(r)); !allowed {
		s.writeJSONError(w, r, http.StatusTooManyRequests, "rate_limited", "Too many setup attempts. Try again later.")
		return
	}
	if s.Store == nil {
		s.setupUnavailable(w, r, errors.New("no identity store"))
		return
	}
	ctx := r.Context()
	release, err := s.Store.AcquireBootstrapGate(ctx)
	if err != nil {
		s.setupUnavailable(w, r, err)
		return
	}
	defer release()
	pending, err := s.Store.PendingOwnerSetup(ctx, s.Cfg)
	if err != nil {
		s.setupUnavailable(w, r, err)
		return
	}
	if pending != nil {
		s.writeJSONError(w, r, http.StatusConflict, "setup_pending", "An owner is already named for this instance and has not enrolled yet; that setup is resumed, not replaced.")
		return
	}
	if s.setupSealed(ctx, r) {
		http.NotFound(w, r)
		return
	}

	var in SetupRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, setupBodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() {
		s.writeJSONError(w, r, http.StatusBadRequest, "invalid_request", "The claim must be one JSON object of the setup fields.")
		return
	}
	settings := setupSettings(in)
	if settings.BrandName == "" || utf8.RuneCountInString(settings.BrandName) > 200 {
		s.writeJSONError(w, r, http.StatusBadRequest, "invalid_request", "Organization name is required and must be at most 200 characters.")
		return
	}
	if settings.ClusterDomain == "" {
		s.writeJSONError(w, r, http.StatusBadRequest, "invalid_request", "Domain is required.")
		return
	}
	if settings.BootstrapEmail == "" {
		s.writeJSONError(w, r, http.StatusBadRequest, "invalid_request", "Owner email is required.")
		return
	}
	if settings.BootstrapFirstName == "" || settings.BootstrapLastName == "" {
		s.writeJSONError(w, r, http.StatusBadRequest, "invalid_request", "Owner first name and last name are required.")
		return
	}
	if err := identity.ValidateOwnerSetup(settings); err != nil {
		s.writeJSONError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	reserved, err := s.Store.ReservedBootstrap(ctx)
	if err != nil {
		s.setupUnavailable(w, r, err)
		return
	}
	if reserved != nil {
		s.writeJSONError(w, r, http.StatusConflict, "setup_in_progress", "Ownership setup is already in progress.")
		return
	}
	token, err := s.Store.BeginBootstrapEnrollmentLocked(ctx, s.Cfg, settings, nil, false)
	switch {
	case errors.Is(err, identity.ErrPersonSuspended):
		s.writeJSONError(w, r, http.StatusConflict, "account_suspended", "The owner's address belongs to somebody who is suspended, so another address claims the instance.")
		return
	case errors.Is(err, identity.ErrPersonRemoved):
		s.writeJSONError(w, r, http.StatusConflict, "person_removed", "The owner's address belongs to somebody who was removed, so another address claims the instance.")
		return
	case errors.Is(err, identity.ErrAddressInUse):
		s.writeJSONError(w, r, http.StatusConflict, "address_in_use", "The owner's address belongs to somebody who has an account already, so another address claims the instance.")
		return
	case err != nil:
		s.setupUnavailable(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, SetupResponse{BootstrapToken: token})
}

// setupSettings is the claim as the instance's settings row, each field
// trimmed, as the setup page's form was read.
func setupSettings(in SetupRequest) identity.ClusterSettingsRow {
	return identity.ClusterSettingsRow{
		ClusterDomain:             strings.TrimSpace(in.Domain),
		BrandName:                 strings.TrimSpace(in.BrandName),
		BootstrapEmail:            strings.TrimSpace(in.OwnerEmail),
		BootstrapFirstName:        strings.TrimSpace(in.OwnerFirstName),
		BootstrapLastName:         strings.TrimSpace(in.OwnerLastName),
		BootstrapPhone:            strings.TrimSpace(in.OwnerPhone),
		BootstrapPrimaryRole:      strings.TrimSpace(in.OwnerPrimaryRole),
		BootstrapGender:           strings.TrimSpace(in.OwnerGender),
		BootstrapBirthdate:        strings.TrimSpace(in.OwnerBirthdate),
		RegistrationMode:          strings.TrimSpace(in.RegistrationMode),
		RegistrationDomains:       strings.TrimSpace(in.RegistrationDomains),
		InternalDomains:           strings.TrimSpace(in.InternalDomains),
		InternalDefaultRole:       strings.TrimSpace(in.InternalDefaultRole),
		AccessRequestNotifyEmails: strings.TrimSpace(in.AccessRequestNotifyEmails),
	}
}

// setupSealed reports whether the claim must be refused: the instance is
// bootstrapped, an owner is named, or either of those cannot be read. Only a
// fresh instance, both signals readable and both negative, is claimed. An
// owner row is the second signal because a stray write can blank the
// bootstrap stamp, and nothing but a completed claim names an owner.
func (s *Server) setupSealed(ctx context.Context, r *http.Request) bool {
	bootstrapped, err := s.Store.IsClusterBootstrappedE(ctx)
	if err != nil {
		s.logSetupSeal(r, "bootstrap signal unreadable", err)
		return true
	}
	if bootstrapped {
		return true
	}
	claimed, err := s.Store.HasOwnerUser(ctx)
	if err != nil {
		s.logSetupSeal(r, "owner signal unreadable", err)
		return true
	}
	return claimed
}

// logSetupSeal records a refusal that was not a plain "already claimed": an
// unreadable signal seals a claim that may be needed, so it is not silent.
func (s *Server) logSetupSeal(r *http.Request, reason string, err error) {
	if s.Logger == nil {
		return
	}
	s.Logger.Warn("identity: refusing setup, the instance cannot be shown to be unclaimed",
		slog.String("reason", reason), slog.String("error", err.Error()), slog.String("path", r.URL.Path))
}

// setupUnavailable answers a claim the instance could not take for a reason of
// its own: the fixed message and a reference, with the cause on the log line
// under it.
func (s *Server) setupUnavailable(w http.ResponseWriter, r *http.Request, err error) {
	s.writeJSONError(w, r, http.StatusServiceUnavailable, "setup_unavailable",
		"setup could not begin the owner's enrolment", "error", err.Error())
}
