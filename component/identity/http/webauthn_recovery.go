package http

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/recoverykey"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/publicerror"
)

// webauthn_recovery.go -- the `Authorization: Recovery` arm.
//
// Whoever brings a recovery key registers a passkey as the one person that the key names. It
// is the ceremony of an enrolment token: the same begin and finish, the same challenges, the
// same limit for each address and the same check of what the device answers.
//
// THE PERSON COMES FROM THE ROW OF THE KEY, and never from the request. So a key that leaked
// can only ever sign in the one person it was made for.
//
// WHEN IT OPENS IS THE ENGINE'S TO SAY (component/memql, recovery_key_use.go): at once for
// somebody with no way in left, and a day after it was asked for otherwise. Begin asks, and is
// where the day begins. Finish spends the key, and by then the engine asks everything again.

// AuthSchemeRecovery is the Authorization scheme an owner recovery key
// presents itself under: `Authorization: Recovery mql_rec_<...>`.
//
// Deliberately the same shape as AuthSchemeEnrolment -- the credential IS
// the authorization, so it
// travels where a bearer travels rather than in a body field or a query
// parameter a proxy would log. Admitted on the two passkey-registration routes
// ONLY; every other surface authenticates with a Bearer JWT and does not know
// this scheme exists.
const AuthSchemeRecovery = "Recovery"

// requireRecoveryKey resolves a presented recovery key to its row and its person.
//
// Every rejection is audited with its own reason and answered with its own
// error code, matching requireEnrolmentToken: the codes are what the /recover
// page branches on to tell the holder which thing went wrong, and a burst of
// one code means something quite different from a burst of another.
func (s *Server) requireRecoveryKey(w http.ResponseWriter, r *http.Request, deniedAction, plain string) (passkeyEnroller, bool) {
	if s.Store == nil || s.Store.Engine == nil {
		s.writeCodedError(w, r, http.StatusInternalServerError, "server", "identity engine not wired")
		return passkeyEnroller{}, false
	}
	store := &recoverykey.Store{Engine: s.Store.Engine, Logger: s.Logger}
	row, state, err := store.Resolve(r.Context(), plain)
	if err != nil {
		s.auditPasskey(r, deniedAction, "", "", identity.AuditOutcomeFailure, "recovery_lookup_failed", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "lookup_failed", "recovery key lookup failed",
			"event", "recovery: key lookup failed", "error", err.Error())
		return passkeyEnroller{}, false
	}

	actorUserId := ""
	if row != nil {
		actorUserId = row.BoundOwnerUserId
		if actorUserId == "" {
			actorUserId = row.UserId
		}
	}
	if state != recoverykey.StateValid {
		status, code := recoveryRejectionCode(state)
		s.auditPasskey(r, deniedAction, actorUserId, recoveryTargetId(row), identity.AuditOutcomeBlocked,
			"recovery_"+strings.ReplaceAll(string(state), "-", "_"), nil)
		s.writeCodedError(w, r, status, code, recoveryRejectionMessage(state))
		return passkeyEnroller{}, false
	}

	owner := strings.TrimSpace(row.BoundOwnerUserId)
	if owner == "" {
		// Fall back to the enclosing row's userId, which is the same value for
		// every row that exists. Both empty is a malformed row: it cannot
		// authorize anything, and is refused rather than defaulted, because
		// every default here is somebody else's account.
		owner = strings.TrimSpace(row.UserId)
	}
	if owner == "" {
		s.auditPasskey(r, deniedAction, "", recoveryTargetId(row), identity.AuditOutcomeFailure,
			"recovery_row_has_no_owner", nil)
		s.writeCodedError(w, r, http.StatusInternalServerError, "recovery_malformed", "recovery key names no owner")
		return passkeyEnroller{}, false
	}

	if !s.requireActivePerson(w, r, deniedAction, owner, recoveryTargetId(row)) {
		return passkeyEnroller{}, false
	}
	return passkeyEnroller{UserId: owner, Recovery: row}, true
}

// recoveryUse is the use of a key by a request.
func (s *Server) recoveryUse(r *http.Request, key *recoverykey.Row) memqlengine.RecoveryKeyUse {
	return memqlengine.RecoveryKeyUse{KeyID: key.ID, Ways: s.waysIn(), Letters: s.RecoveryLetters != nil, Now: s.now(), SourceIP: clientIP(r), UserAgent: r.UserAgent()}
}

// recoveryWaitsResponse is what whoever brings a key is told while it does not open: when it
// will, and when a sign-in called an earlier request off, if one did.
type recoveryWaitsResponse struct {
	codedErrorResponse
	OpensAt     string `json:"opensAt"`
	LetterOwed  bool   `json:"letterOwed,omitempty"` // the day begins once the letter to the person is out
	CalledOffAt string `json:"calledOffAt,omitempty"`
}

// requireRecoveryOpen asks whether the key opens. When it does not, the day that it waits has
// begun, now or before, and the answer says when it is over.
func (s *Server) requireRecoveryOpen(w http.ResponseWriter, r *http.Request, enroller passkeyEnroller) bool {
	const denied = "passkey_registration_challenge_denied"
	// Whoever asked may close the page. The day has begun all the same.
	r, cancel := toItsEnd(r)
	defer cancel()
	asked, err := s.Store.AskToUseRecoveryKey(r.Context(), s.recoveryUse(r, enroller.Recovery))
	if err != nil {
		s.refuseRecovery(w, r, denied, enroller, "lookup_failed", err)
		return false
	}
	if asked.Opens {
		return true
	}
	for range asked.Tell {
		go s.SendLetters(context.WithoutCancel(r.Context()))
	}
	refusal := memqlengine.ErrRecoveryWaits
	answer := recoveryWaitsResponse{LetterOwed: asked.LetterOwed}
	if !asked.LetterOwed {
		answer.OpensAt = timeShown(asked.OpensAt)
	}
	if !asked.CalledOffAt.IsZero() {
		answer.CalledOffAt = timeShown(asked.CalledOffAt)
	}
	s.auditPasskey(r, denied, enroller.UserId, recoveryTargetId(enroller.Recovery), identity.AuditOutcomeBlocked, refusal.Code, map[string]any{"opensAt": answer.OpensAt, "letterOwed": answer.LetterOwed})
	answer.codedErrorResponse = codedErrorResponse{Error: publicerror.Message, ErrorCode: refusal.Code,
		ErrorId: s.recordFailure(r, http.StatusForbidden, refusal.Code, refusal.Sentence)}
	writeJSON(w, http.StatusForbidden, answer)
	return false
}

// SendLetters sends the letters that are owed, one after the other, until there is none that is
// due. Whoever brought a key does not wait for it, and app asks for it again and again
// (sendIdentityLetters), so a letter that did not go is sent later, by whichever node.
func (s *Server) SendLetters(ctx context.Context) {
	if s.RecoveryLetters == nil {
		return
	}
	for more := true; more; {
		var err error
		if more, err = s.Store.SendLetter(ctx, s.now, s.sendLetter); err != nil {
			s.logErr("identity: a letter was not sent; it is tried again later", err)
			return
		}
	}
}

func (s *Server) sendLetter(ctx context.Context, letter memqlengine.IdentityLetter) error {
	if letter.Kind != memqlengine.LetterRecoveryKey {
		return s.sendWayBack(ctx, letter)
	}
	said := magiclink.RecoveryLetter{To: letter.To, Own: letter.Own, Owns: letter.Owns, OpensAt: letter.OpensAt, Opened: letter.Opened}
	if said.OpensAt.IsZero() {
		// The day begins when the sender has this letter, so not before now. The letter says
		// no seconds, and what it says is never later than the key opens.
		said.OpensAt = s.now().Add(24 * time.Hour)
	}
	return s.RecoveryLetters(ctx, said)
}

// refuseRecovery answers a key that the engine did not take, and writes why. failed is the code
// when it could not say: then nothing was changed, and whoever asked tries again.
func (s *Server) refuseRecovery(w http.ResponseWriter, r *http.Request, denied string, enroller passkeyEnroller, failed string, err error) {
	var refusal *memqlengine.BuiltinRefusal
	if !errors.As(err, &refusal) {
		s.auditPasskey(r, denied, enroller.UserId, recoveryTargetId(enroller.Recovery), identity.AuditOutcomeFailure, "recovery_"+failed, nil)
		w.Header().Set("Retry-After", "1")
		s.writeCodedError(w, r, http.StatusServiceUnavailable, failed, "whether the recovery key opens could not be read or stored; try again",
			"event", "recovery: the engine could not say", "error", err.Error())
		return
	}
	status := http.StatusForbidden
	if refusal.Code == memqlengine.ErrRecoveryKeySpent.Code {
		status = http.StatusConflict
	}
	s.auditPasskey(r, denied, enroller.UserId, recoveryTargetId(enroller.Recovery), identity.AuditOutcomeBlocked, refusal.Code, nil)
	s.writeCodedError(w, r, status, refusal.Code, refusal.Sentence)
}

// useRecoveryKey spends the key for the passkey that the device made, and ends all that was
// its person's before. The key's successor is made afterwards, and nobody is told its text.
func (s *Server) useRecoveryKey(w http.ResponseWriter, r *http.Request, enroller passkeyEnroller, passkeyId, label string, cred *webauthn.RegisteredCredential) bool {
	if err := s.Store.UseRecoveryKey(r.Context(), s.recoveryUse(r, enroller.Recovery), memqlengine.NewPasskey{
		ID: passkeyId, Label: label, CredentialID: cred.CredentialId, PublicKey: cred.PublicKey, SignCount: cred.SignCount, AAGUID: cred.AAGUID,
		Transports: cred.Transports, BackupEligible: cred.BackupEligible, BackupState: cred.BackupState,
	}); err != nil {
		s.refuseRecovery(w, r, "passkey_registration_denied", enroller, "persist_failed", err)
		return false
	}
	s.succeedRecoveryKey(r, enroller)
	return true
}

// recoveryRejectionCode maps a rejection state onto an HTTP status and the
// stable code the /recover page branches on.
//
// NOTE THERE IS NO `expired`. A recovery key does not expire (see the
// recoverykey package comment): it is minted when the cluster is claimed and
// used, if ever, on the worst day of the operator's year, and one that had
// quietly expired in the interim would be indistinguishable from one that
// never worked.
func recoveryRejectionCode(state recoverykey.State) (int, string) {
	switch state {
	case recoverykey.StateAlreadyRedeemed:
		return http.StatusConflict, "recovery_already_redeemed"
	case recoverykey.StateDeactivated:
		return http.StatusForbidden, "recovery_deactivated"
	default:
		return http.StatusUnauthorized, "recovery_invalid"
	}
}

// recoveryRejectionMessage is the API-side sentence for each state. The page's
// own copy lives in the templ component; this is what a non-browser caller (or
// a fetch that lost its page context) reads.
func recoveryRejectionMessage(state recoverykey.State) string {
	switch state {
	case recoverykey.StateAlreadyRedeemed:
		return "this recovery key has already been used; a replacement was minted when it was spent"
	case recoverykey.StateDeactivated:
		return "this recovery key was ended, or replaced by a newer one"
	default:
		return "this recovery key is not valid"
	}
}

// recoveryTargetId returns the row's id for an audit event, or "" when there
// is no row. Never returns anything derived from the plaintext key.
func recoveryTargetId(row *recoverykey.Row) string {
	if row == nil {
		return ""
	}
	return recoverykey.CanonicalId(row.ID)
}

// succeedRecoveryKey makes the key that takes the place of a spent one. The text of it goes to
// nobody: an operator has one made and shown with `memql-owner recovery-key`.
//
// IT IS BEST-EFFORT AND THE USE IS NOT. The person has their passkey, which is what they came
// for. A failure here costs no more than the time until the node starts again, when every owner
// without a key gets one (recoverykey.EnsureForAllOwners).
func (s *Server) succeedRecoveryKey(r *http.Request, enroller passkeyEnroller) {
	_, hash, err := recoverykey.Mint()
	if err != nil {
		s.logErr("recovery: successor mint failed (entropy); the invariant will mint on next boot", err)
		return
	}
	successorId, err := recoverykey.NewId()
	if err != nil {
		s.logErr("recovery: successor id failed; the invariant will mint on next boot", err)
		return
	}
	// The system CREDENTIAL actor, as for every other key that is written here: the engine
	// admits these writes from nobody else, and the request has no signed-in person.
	store := &recoverykey.Store{Engine: s.Store.Engine, Logger: s.Logger}
	if err := store.Create(identity.ContextWithSystemCredentialActor(r.Context()), successorId, enroller.UserId, hash, "system:identity-svc",
		recoverykey.CanonicalId(enroller.Recovery.ID), recoverykey.DefaultLabel); err != nil {
		s.logErr("recovery: successor create failed; the invariant will mint on next boot", err)
	}
}

// callOffRecovery is asked by every sign-in of a person, before anything is made for it
// (identity.Store.CallOffRecovery).
func (s *Server) callOffRecovery(r *http.Request, person, passkey, how string) error {
	return s.Store.CallOffRecovery(r.Context(), memqlengine.RecoverySignIn{Person: person, Passkey: passkey, How: how, Now: s.now(), SourceIP: clientIP(r), UserAgent: r.UserAgent()})
}
