package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"
)

// LocalPasskeyOnly is an operator declaration, never a property of an HTTP
// request, proposed domain or mail transport. Unknown targets require email.
func (c Config) LocalPasskeyOnly() bool { return c.DeployProvider == "docker-local" }

const BootstrapCookie = "memql_bootstrap"
const BootstrapScheme = "Bootstrap"

var ErrBootstrapEnrollment = errors.New("ownership enrollment is unavailable or belongs to another claim; resume with your passkey or verify the original owner email again")

// BootstrapEnrollment contains no login authority. Proof is the server-verified
// public credential, saved before any graph write so failures can be resumed.
type BootstrapEnrollment struct {
	FirstOwnerOrigin string `json:",omitempty"`
	TokenHash        string `json:"-"`
	UserID           string
	IdentityID       string
	Local            bool
	EmailVerified    bool
	Settings         ClusterSettingsRow
	OAuth            map[string]string
	Proof            json.RawMessage `json:",omitempty"`
	Complete         bool
	Recovery         bool // Resumes the installer-named owner, including older unclaimed owner rows.
}

// OrganizationNameFor is the organization a claim creates: the name the owner
// gave, else the owner's own name. The local installer collects a name and an
// email, not an organization, and no local deploy sets a brand name -- while
// configureSelfAccount refuses a blank one. That refusal came at the end of the
// passkey ceremony, after the passkey and the owner were written, so the owner
// of a fresh local cluster was locked out of it on every retry. A cluster one
// person set up is honestly theirs, and the account can be renamed later.
func OrganizationNameFor(settings ClusterSettingsRow) string {
	if name := strings.TrimSpace(settings.BrandName); name != "" {
		return name
	}
	if name := strings.TrimSpace(strings.TrimSpace(settings.BootstrapFirstName) + " " + strings.TrimSpace(settings.BootstrapLastName)); name != "" {
		return name
	}
	if local, _, found := strings.Cut(strings.TrimSpace(settings.BootstrapEmail), "@"); found && local != "" {
		return local
	}
	return "MemQL"
}

func bootstrapHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Store) bootstrapDB() (*sql.DB, error) {
	if s == nil || s.DirectDB == nil || s.DirectDB() == nil {
		return nil, ErrBootstrapEnrollment
	}
	return s.DirectDB(), nil
}

func (s *Store) readBootstrap(ctx context.Context, predicate string, arg any) (*BootstrapEnrollment, error) {
	db, err := s.bootstrapDB()
	if err != nil {
		return nil, err
	}
	var payload []byte
	var hash string
	err = db.QueryRowContext(ctx, `SELECT token_hash, payload FROM identity_bootstrap_enrollment WHERE `+predicate, arg).Scan(&hash, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var row BootstrapEnrollment
	if err = json.Unmarshal(payload, &row); err != nil {
		return nil, err
	}
	row.TokenHash = hash
	return &row, nil
}

func (s *Store) ReservedBootstrap(ctx context.Context) (*BootstrapEnrollment, error) {
	return s.readBootstrap(ctx, `reserved = $1`, true)
}

func (s *Store) BootstrapEnrollment(ctx context.Context, token string, cfg Config) (*BootstrapEnrollment, error) {
	if token == "" {
		return nil, ErrBootstrapEnrollment
	}
	row, err := s.readBootstrap(ctx, `token_hash = $1 AND expires_at > now()`, bootstrapHash(token))
	if err != nil {
		return nil, err
	}
	if row == nil || row.Local != cfg.LocalPasskeyOnly() || (!row.Local && !row.EmailVerified) {
		return nil, ErrBootstrapEnrollment
	}
	return row, nil
}

// ValidateOwnerSetup reports what is wrong with the details an owner's
// enrolment begins with, or nil: the owner's address, exactly an address and
// nothing around it, the owner's names, the instance's domain, an
// organization name of at most 200 characters, and a known registration mode
// with its lists.
func ValidateOwnerSetup(settings ClusterSettingsRow) error {
	email, emailErr := mail.ParseAddress(settings.BootstrapEmail)
	if emailErr != nil || email.Address != settings.BootstrapEmail || strings.TrimSpace(settings.BrandName) == "" || utf8.RuneCountInString(settings.BrandName) > 200 || settings.ClusterDomain == "" || settings.BootstrapFirstName == "" || settings.BootstrapLastName == "" {
		return errors.New("valid owner details, organization name and installation domain are required")
	}
	switch settings.RegistrationMode {
	case "", "open", "invite_only", "waitlist":
	case "domain_restricted":
		if strings.TrimSpace(settings.RegistrationDomains) == "" {
			return errors.New("approved email domains are required")
		}
	default:
		return errors.New("unknown registration mode")
	}
	return ValidateRegistrationLists(settings.RegistrationMode, settings.RegistrationDomains, settings.InternalDomains, settings.AccessRequestNotifyEmails)
}

// BeginBootstrapEnrollmentLocked requires AcquireBootstrapGate. Hosted callers
// arrive only from the verified magic-link finisher. A retry of the same email
// rotates enrollment authority without replacing the reserved profile or proof.
// Somebody's address is refused (ErrPersonSuspended, ErrAddressInUse) with
// nothing reserved, so another address still claims the instance. The owner whom
// this same claim has made already has the address, and the claim goes on.
func (s *Store) BeginBootstrapEnrollmentLocked(ctx context.Context, cfg Config, settings ClusterSettingsRow, oauth map[string]string, verified bool) (string, error) {
	return s.beginEnrollmentLocked(ctx, cfg, settings, oauth, verified, "", time.Now().Add(24*time.Hour))
}

// BeginFirstOwnerLocked reserves the browser-verified owner only for the
// remaining setup session. It shares the durable credential ceremony.
func (s *Store) BeginFirstOwnerLocked(ctx context.Context, cfg Config, settings ClusterSettingsRow, origin string, end time.Time) (string, error) {
	if origin == "" || cfg.LocalPasskeyOnly() || !end.After(time.Now()) {
		return "", ErrBootstrapEnrollment
	}
	return s.beginEnrollmentLocked(ctx, cfg, settings, nil, true, origin, end)
}
func (s *Store) beginEnrollmentLocked(ctx context.Context, cfg Config, settings ClusterSettingsRow, oauth map[string]string, verified bool, origin string, end time.Time) (string, error) {
	if err := ValidateOwnerSetup(settings); err != nil {
		return "", err
	}
	if !cfg.LocalPasskeyOnly() && !verified {
		return "", ErrBootstrapEnrollment
	}
	reserved, err := s.ReservedBootstrap(ctx)
	if err != nil {
		return "", err
	}
	holder, err := s.HolderOfAddress(ctx, settings.BootstrapEmail)
	if err != nil {
		return "", err
	}
	if holder != nil && (reserved == nil || memqlengine.BareShortId(holder.ID) != memqlengine.BareShortId(reserved.UserID)) {
		_, refusal := holder.AddressRefusal()
		return "", refusal
	}
	if reserved != nil && (reserved.FirstOwnerOrigin != origin || reserved.Complete || reserved.Local || !verified || !strings.EqualFold(reserved.Settings.BootstrapEmail, settings.BootstrapEmail)) {
		return "", ErrBootstrapEnrollment
	}
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(bytes)
	uid, err := NewRandomId("")
	if err != nil {
		return "", err
	}
	iid, err := NewRandomId("")
	if err != nil {
		return "", err
	}
	row := &BootstrapEnrollment{FirstOwnerOrigin: origin, UserID: uid, IdentityID: iid, Local: cfg.LocalPasskeyOnly(), EmailVerified: verified, Settings: settings, OAuth: oauth}
	db, err := s.bootstrapDB()
	if err != nil {
		return "", err
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM identity_bootstrap_enrollment WHERE NOT reserved AND expires_at <= now()`); err != nil {
		return "", err
	}
	if reserved != nil {
		row = reserved
		payload, _ := json.Marshal(row)
		_, err = db.ExecContext(ctx, `UPDATE identity_bootstrap_enrollment SET token_hash=$1, payload=$2::jsonb, expires_at=$3 WHERE token_hash=$4`, bootstrapHash(token), string(payload), end, reserved.TokenHash)
	} else {
		payload, _ := json.Marshal(row)
		_, err = db.ExecContext(ctx, `INSERT INTO identity_bootstrap_enrollment(token_hash,payload,reserved,expires_at) VALUES($1,$2::jsonb,$3,$4)`, bootstrapHash(token), string(payload), !row.Local, end)
	}
	return token, err
}

// SaveBootstrapEnrollmentLocked durably reserves the one winning claim before
// graph writes. Once proof exists, another local browser cannot replace it.
func (s *Store) SaveBootstrapEnrollmentLocked(ctx context.Context, row *BootstrapEnrollment) error {
	db, err := s.bootstrapDB()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(row)
	if err != nil {
		return err
	}
	result, err := db.ExecContext(ctx, `UPDATE identity_bootstrap_enrollment SET payload=$1::jsonb, reserved=true WHERE token_hash=$2`, string(payload), row.TokenHash)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return ErrBootstrapEnrollment
	}
	return nil
}

// ConfigureBootstrapOrganization is the organization write in verified claim
// completion. The caller holds the shared claim lock and has persisted the
// attestation and real owner; the groups handler independently verifies that
// owner and performs resumable writes to the reserved self account.
func (s *Store) ConfigureBootstrapOrganization(ctx context.Context, row *BootstrapEnrollment) error {
	if row == nil || len(row.Proof) == 0 || row.UserID == "" || (!row.Local && !row.EmailVerified) {
		return ErrBootstrapEnrollment
	}
	ctx = auth.ContextWithInternalOrigin(ContextWithSystemCredentialActor(ctx))
	_, err := s.Engine.Execute(ctx, "builtin configureSelfAccount(name: "+langparser.QuoteString(row.Settings.BrandName)+", ownerUserId: "+langparser.QuoteString(row.UserID)+")")
	return err
}

// RecordClaimOrigin records the address a claim made before owner invitations
// belongs to, as an invitation records it. ownerGate serves a claimed instance
// only at the address its claim names. It changes one completed claim that
// names none, and nothing else. One that names this address stays as it is.
func RecordClaimOrigin(ctx context.Context, tx *sql.Tx, origin string) error {
	return changeClaim(ctx, tx, `UPDATE identity_bootstrap_enrollment SET payload = payload || jsonb_build_object('FirstOwnerOrigin', $1::text)
 WHERE reserved AND (payload->>'Complete')::boolean AND coalesce(payload->>'FirstOwnerOrigin', $1) = $1`, origin)
}

// RecordMissingClaimOrigin is RecordClaimOrigin for a claim that names no address, and answers
// whether there was one.
func RecordMissingClaimOrigin(ctx context.Context, tx *sql.Tx, origin string) (bool, error) {
	var missing bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM identity_bootstrap_enrollment
 WHERE reserved AND (payload->>'Complete')::boolean AND payload->>'FirstOwnerOrigin' IS NULL)`).Scan(&missing)
	if err != nil || !missing {
		return false, err
	}
	return true, RecordClaimOrigin(ctx, tx, origin)
}

// ForgetClaimOrigin takes back what RecordClaimOrigin recorded. A claim made
// through an invitation keeps its address.
func ForgetClaimOrigin(ctx context.Context, tx *sql.Tx) error {
	return changeClaim(ctx, tx, `UPDATE identity_bootstrap_enrollment SET payload = payload - 'FirstOwnerOrigin'
 WHERE reserved AND (payload->>'Complete')::boolean AND payload->>'FirstOwnerOrigin' IS NOT NULL
 AND NOT EXISTS (SELECT FROM identity_first_owner)`)
}

func changeClaim(ctx context.Context, tx *sql.Tx, statement string, args ...any) error {
	res, err := tx.ExecContext(ctx, statement, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("there is no completed claim from before owner invitations to change")
	}
	return nil
}
