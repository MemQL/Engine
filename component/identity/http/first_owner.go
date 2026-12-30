package http

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	engine "github.com/MemQL/Engine/component/memql"
)

// FirstOwner enables the invitation-based hosted setup. This transport
// never grants ordinary browser sign-in or lets the browser choose an origin.
type FirstOwner struct {
	Ownership *Ownership
	Origin    string
	// Send mails the first owner's proof of address. An instance that has its
	// owner may be without it.
	Send func(context.Context, string, string, time.Duration) error
}

const (
	setupSession = "__Host-memql-first-owner"
	setupGrant   = "__Host-memql-first-grant"
	firstPath    = "/setup/first/"
)

var errSetup = errors.New("first ownership unavailable")

type handoff struct {
	Invite, Session, Proof                string
	Deadline, SessionEnd, ProofEnd, Retry time.Time
	Email, First, Last                    string
	Sends, Attempts                       int
	Verified, Sealed                      bool
}

func newSecret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func digest(value string) string {
	h := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func matches(d, raw string) bool {
	return len(raw) == 43 && subtle.ConstantTimeCompare([]byte(d), []byte(digest(raw))) == 1
}

func (s *Server) readHandoff(ctx context.Context) (handoff, error) {
	var h handoff
	var data []byte
	var origin string
	err := s.Store.DirectDB().QueryRowContext(ctx, "SELECT origin,state FROM identity_first_owner WHERE singleton").Scan(&origin, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return h, nil
	}
	if err != nil || origin != s.FirstOwner.Origin || json.Unmarshal(data, &h) != nil {
		return h, errSetup
	}
	return h, nil
}

func (s *Server) saveHandoff(ctx context.Context, h handoff) error {
	return s.writeHandoff(ctx, s.Store.DirectDB(), h)
}

type handoffWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *Server) writeHandoff(ctx context.Context, db handoffWriter, h handoff) error {
	data, err := json.Marshal(h)
	if err != nil {
		return err
	}
	res, err := db.ExecContext(ctx, `INSERT INTO identity_first_owner(origin,state) VALUES ($1,$2::jsonb)
 ON CONFLICT (singleton) DO UPDATE SET state=excluded.state WHERE identity_first_owner.origin=excluded.origin`, s.FirstOwner.Origin, string(data))
	if err != nil {
		return errSetup
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return errSetup
	}
	return nil
}

func (s *Server) setupEvent(action string) {
	if s.Logger != nil {
		s.Logger.Info("identity: first owner", "action", action)
	}
}

// Never treat a missing owner on a previously initialized installation as new.
// The completed reservation is retained even after loss of an owner record.
func (s *Server) ownership(ctx context.Context) (string, error) {
	ctx = engine.ContextWithFreshRead(ctx)
	row, err := s.Store.ReservedBootstrap(ctx)
	if err != nil {
		return "", err
	}
	if row != nil && row.FirstOwnerOrigin != s.FirstOwner.Origin {
		return "", errSetup
	}
	if row != nil && !row.Complete && len(row.Proof) > 0 {
		return "finishing", nil
	}
	owner, err := s.Store.HasOwnerUser(ctx)
	if err != nil {
		return "", err
	}
	settings, err := s.Store.ReadClusterSettings(ctx)
	if err != nil {
		return "", err
	}
	if row != nil && row.Complete && owner && settings != nil && settings.BootstrappedAt != "" {
		return "claimed", nil
	}
	if owner || settings != nil || (row != nil && row.Complete) {
		return "", errSetup
	}
	h, err := s.readHandoff(ctx)
	if err != nil || h.Sealed {
		return "", errSetup
	}
	return "locked", nil
}

// ErrOlderClaim is an instance whose owner claimed it before invitations. Its
// claim names no address (identity.RecordClaimOrigin), so the gate would
// refuse everybody, the owner included.
var ErrOlderClaim = errors.New("this instance was claimed before owner invitations")

// FirstOwnerClaimed is the gate's own answer before anything is served:
// whether this instance has its owner. An error is what the gate would refuse
// everybody for, so the caller does not start.
func (s *Server) FirstOwnerClaimed(ctx context.Context) (bool, error) {
	state, err := s.ownership(ctx)
	if errors.Is(err, errSetup) {
		if row, rowErr := s.Store.ReservedBootstrap(ctx); rowErr == nil && row != nil && row.Complete && row.FirstOwnerOrigin == "" {
			return false, ErrOlderClaim
		}
	}
	return state == "claimed", err
}

// IssueFirstOwner is an installer operation. It is never mounted on the public mux.
func (s *Server) IssueFirstOwner(ctx context.Context) (string, error) {
	return s.rotateInvitation(ctx, false)
}

func (s *Server) rotateInvitation(ctx context.Context, revoke bool) (string, error) {
	if s.FirstOwner == nil || s.Store == nil {
		return "", errSetup
	}
	ctx = identity.ContextWithSystemActor(ctx)
	release, err := s.Store.AcquireBootstrapGate(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	st, err := s.ownership(ctx)
	if err != nil || st != "locked" {
		return "", errSetup
	}
	tx, err := s.Store.DirectDB().BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	// Only a reservation without an attestation can be withdrawn. No other
	// enrollment mode, account or completed claim may be replaced.
	row, err := s.Store.ReservedBootstrap(ctx)
	if err != nil {
		return "", err
	}
	if row != nil {
		if row.Complete || len(row.Proof) != 0 || row.FirstOwnerOrigin != s.FirstOwner.Origin {
			return "", errSetup
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM identity_bootstrap_enrollment WHERE token_hash=$1", row.TokenHash); err != nil {
			return "", err
		}
	}
	var h handoff
	var raw string
	if !revoke {
		raw = newSecret()
		h = handoff{Invite: digest(raw), Deadline: time.Now().Add(30 * time.Minute)}
	}
	if err = s.writeHandoff(ctx, tx, h); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	if revoke {
		s.setupEvent("revoked")
		return "", nil
	}
	s.setupEvent("issued")
	return s.FirstOwner.Origin + "/identity/setup#invite=" + raw, nil
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

func setupCookie(w http.ResponseWriter, name, value string, end time.Time) {
	age := int(time.Until(end) / time.Second)
	if value == "" {
		age = -1
	} else if age < 1 {
		age = 1
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: age})
}

func (h handoff) valid(r *http.Request) bool {
	return time.Now().Before(h.SessionEnd) && matches(h.Session, cookieValue(r, setupSession))
}

// Both cookies must still name the verified, unexpired enrollment. This
// includes retries after the first credential was saved on another replica.
func (s *Server) firstSession(ctx context.Context, r *http.Request, h handoff) bool {
	if !h.Verified || !h.valid(r) || h.Sealed {
		return false
	}
	row, err := s.Store.BootstrapEnrollment(ctx, cookieValue(r, setupGrant), s.Cfg)
	return err == nil && !row.Complete && row.FirstOwnerOrigin == s.FirstOwner.Origin
}

func (s *Server) ownerGate(next http.HandlerFunc) http.HandlerFunc {
	if s.FirstOwner == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" || r.URL.Path == "/.well-known/webauthn" || strings.HasPrefix(r.URL.Path, firstPath) {
			next(w, r)
			return
		}
		if r.URL.Path == "/auth/webauthn/register/begin" || r.URL.Path == "/auth/webauthn/register/finish" {
			if r.Header.Get("Authorization") == "FirstOwner session" {
				if r.Header.Get("Origin") != s.FirstOwner.Origin || r.URL.RawQuery != "" {
					http.Error(w, "unavailable", 403)
					return
				}
				s.cors(func(w http.ResponseWriter, r *http.Request) {
					s.handleBootstrapRegister(w, r, cookieValue(r, setupGrant), strings.HasSuffix(r.URL.Path, "/finish"))
				})(w, r)
				return
			}
			if _, ok := bootstrapToken(r); ok {
				http.Error(w, "unavailable", 403)
				return
			}
		}
		state, err := s.ownership(r.Context())
		if err != nil || state != "claimed" {
			http.Error(w, "unavailable", 403)
			return
		}
		next(w, r)
	}
}

func (s *Server) mountFirstOwner(mux *http.ServeMux, wrap func(http.HandlerFunc) http.HandlerFunc) {
	if o, _ := s.handsOn(); o != nil {
		mux.HandleFunc("OPTIONS /auth/ownership", wrap(s.cors(s.handleOptions)))
		mux.HandleFunc("POST /auth/ownership", wrap(s.cors(s.ownershipRequest)))
	}
	if s.FirstOwner == nil {
		return
	}
	for _, op := range []string{"status", "exchange", "send", "verify", "resume"} {
		mux.HandleFunc("OPTIONS "+firstPath+op, wrap(s.cors(s.handleOptions)))
		mux.HandleFunc("POST "+firstPath+op, wrap(s.cors(s.firstOwnerRequest)))
	}
}

type setupInput struct{ Invite, Proof, Email, First, Last string }

func (s *Server) firstOwnerRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireSecureRequest(w, r) {
		return
	}
	deny := func() { http.Error(w, "unavailable", 403) }
	if r.Header.Get("Origin") != s.FirstOwner.Origin || r.URL.RawQuery != "" {
		deny()
		return
	}
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var in *setupInput
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	if kind != "application/json" || d.Decode(&in) != nil || in == nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid", 400)
		return
	}
	op := strings.TrimPrefix(r.URL.Path, firstPath)
	if op != "status" {
		if ok, _ := passkeyLimiter(s).Allow(clientIP(r)); !ok {
			http.Error(w, "busy", 429)
			return
		}
	}
	ctx := r.Context()
	reply := func(state string) { writeJSON(w, 200, map[string]string{"state": state}) }
	// A public status read never issues or consumes an invitation.
	if op == "status" {
		st, err := s.ownership(ctx)
		if err != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		if st == "locked" || st == "finishing" {
			h, err := s.readHandoff(ctx)
			if err != nil {
				http.Error(w, "unavailable", 503)
				return
			}
			if st == "finishing" {
				if !s.firstSession(ctx, r, h) {
					st = "locked"
				}
			} else if h.valid(r) {
				st = "details"
				if h.Proof != "" {
					st = "sent"
				}
				if h.Verified {
					st = "expired"
					if s.firstSession(ctx, r, h) {
						st = "verified"
					}
				}
			}
		}
		reply(st)
		return
	}
	release, err := s.Store.AcquireBootstrapGate(ctx)
	if err != nil {
		deny()
		return
	}
	defer func() {
		if release != nil {
			release()
		}
	}()
	st, err := s.ownership(ctx)
	if err != nil {
		deny()
		return
	}
	if st == "finishing" && op == "resume" {
		h, err := s.readHandoff(ctx)
		if err != nil || !s.firstSession(ctx, r, h) || s.resumeOwnerLocked(ctx) != nil {
			deny()
			return
		}
		s.firstOwnerDone(ctx, w)
		reply("claimed")
		return
	}
	if st != "locked" {
		deny()
		return
	}
	h, err := s.readHandoff(ctx)
	if err != nil {
		deny()
		return
	}
	now := time.Now()
	if op == "exchange" {
		if !matches(h.Invite, in.Invite) || !now.Before(h.Deadline) {
			deny()
			return
		}
		raw := newSecret()
		h.Invite = ""
		h.Session = digest(raw)
		h.SessionEnd = now.Add(20 * time.Minute)
		if h.SessionEnd.After(h.Deadline) {
			h.SessionEnd = h.Deadline
		}
		if s.saveHandoff(ctx, h) != nil {
			deny()
			return
		}
		setupCookie(w, setupSession, raw, h.SessionEnd)
		s.setupEvent("exchanged")
		reply("details")
		return
	}
	if !h.valid(r) || h.Verified {
		deny()
		return
	}
	switch op {
	case "send":
		if h.Sends >= 5 || now.Before(h.Retry) {
			http.Error(w, "busy", 429)
			return
		}
		h.First = strings.TrimSpace(in.First)
		h.Last = strings.TrimSpace(in.Last)
		h.Email = strings.ToLower(strings.TrimSpace(in.Email))
		// A managed recipient cannot be the initial installer. Reject
		// before reserving a credential or writing either principal.
		// Where places decide that address is only proposed.
		if o := s.FirstOwner.Ownership; !auth.PlacesDecide() && o != nil && o.Client != "" && strings.EqualFold(h.Email, o.Client) {
			http.Error(w, "invalid", 400)
			return
		}
		if !validName(h.First) || !validName(h.Last) || len(h.Email) > 254 || strings.ContainsAny(h.Email, "\r\n\x00") || identity.ValidateOwnerSetup(s.ownerSettings(h)) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		secret := newSecret()
		h.Proof = "" // Invalidate earlier mail before talking to the sender.
		h.ProofEnd = now.Add(10 * time.Minute)
		if h.ProofEnd.After(h.SessionEnd) {
			h.ProofEnd = h.SessionEnd
		}
		h.Retry = now.Add(30 * time.Second)
		h.Sends++
		h.Attempts = 0
		if s.saveHandoff(ctx, h) != nil {
			deny()
			return
		}
		release()
		release = nil // Never wait for SMTP under the installation lock.
		if s.FirstOwner.Send == nil || s.FirstOwner.Send(ctx, h.Email, s.FirstOwner.Origin+"/identity/setup#verify="+secret, time.Until(h.ProofEnd)) != nil {
			s.setupEvent("delivery_failed")
			http.Error(w, "unavailable", 503)
			return
		}
		// Publish the digest only after delivery and only for the sending
		// generation. A revoked or superseded message never becomes usable.
		release, err = s.Store.AcquireBootstrapGate(ctx)
		if err != nil {
			deny()
			return
		}
		current, err := s.readHandoff(ctx)
		if err != nil || !current.valid(r) || current.Verified || current.Sends != h.Sends || !time.Now().Before(current.ProofEnd) {
			deny()
			return
		}
		current.Proof = digest(secret)
		if s.saveHandoff(ctx, current) != nil {
			deny()
			return
		}
		s.setupEvent("sent")
		reply("sent")
	case "verify":
		if !now.Before(h.ProofEnd) || h.Attempts >= 5 || !matches(h.Proof, in.Proof) {
			h.Attempts++
			_ = s.saveHandoff(ctx, h)
			s.setupEvent("verification_refused")
			deny()
			return
		}
		token, err := s.Store.BeginFirstOwnerLocked(ctx, s.Cfg, s.ownerSettings(h), s.FirstOwner.Origin, h.SessionEnd)
		switch {
		case errors.Is(err, identity.ErrPersonSuspended):
			s.setupEvent("address_suspended")
		case errors.Is(err, identity.ErrPersonRemoved):
			s.setupEvent("address_removed")
		case errors.Is(err, identity.ErrAddressInUse):
			s.setupEvent("address_in_use")
		}
		if err != nil {
			deny()
			return
		}
		h.Email = ""
		h.First = ""
		h.Last = ""
		h.Proof = ""
		h.Verified = true
		if s.saveHandoff(ctx, h) != nil {
			deny()
			return
		}
		setupCookie(w, setupGrant, token, h.SessionEnd)
		s.setupEvent("verified")
		reply("verified")
	default:
		deny()
	}
}

func validName(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= 100 && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (s *Server) ownerSettings(h handoff) identity.ClusterSettingsRow {
	return identity.ClusterSettingsRow{BrandName: s.Cfg.BrandName, ClusterDomain: s.Cfg.Bootstrap.Domain, RegistrationMode: "invite_only", BootstrapEmail: h.Email, BootstrapFirstName: h.First, BootstrapLastName: h.Last}
}

func (s *Server) firstOwnerDone(ctx context.Context, w http.ResponseWriter) {
	// The completed bootstrap reservation is authoritative, even if cleanup fails.
	if s.saveHandoff(ctx, handoff{Sealed: true}) != nil {
		s.setupEvent("cleanup_failed")
	}
	if w != nil {
		setupCookie(w, setupSession, "", time.Time{})
		setupCookie(w, setupGrant, "", time.Time{})
	}
	s.setupEvent("completed")
	s.ownerClaimed(ctx)
}

// Resume only the attested credential. The installer cannot choose another
// mailbox, credential, or owner once this proof is durable.
func (s *Server) resumeOwnerLocked(ctx context.Context) error {
	row, err := s.Store.ReservedBootstrap(ctx)
	if err != nil || row == nil || row.Complete || row.FirstOwnerOrigin != s.FirstOwner.Origin || len(row.Proof) == 0 {
		return errSetup
	}
	return s.finishBootstrapLocked(ctx, row)
}
