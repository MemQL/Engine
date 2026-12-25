package adminops

// The admin issuer for enrolment links (memql#3408).
//
// WHY IT LIVES HERE AND NOT ON AN HTTP ENDPOINT. Minting an enrolment link is
// the ability to hand somebody a credential for another person's account. That
// is an owner/admin decision of exactly the kind this package exists to gate:
// the gate is Go, it is one implementation, and it writes one audit event per
// call including the refusals. A new HTTP route would need its own copy of the
// gate and its own audit trail, and would be reachable from the identity node
// only -- while the portal, where an admin actually clicks, is served by the
// bff. So it rides IdentityAdminMsg on MemqlService.Stream like the other six
// operations (memql#3324's pattern).
//
// HTTPS IS REQUIRED ON ISSUE, and here that means something stronger than a
// per-request check. The redeem side has an http.Request to inspect, so it
// runs identity.RequestIsSecure. This side has no request -- it arrives over
// the gRPC stream -- so the check moves to the ARTIFACT: refuse to mint at all
// unless the link this call would produce is an https:// URL. A plaintext
// enrolment URL is never emitted, which is a strictly stronger property than
// refusing to serve one after the fact.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/memql"
)

// EnrolmentLink is the issue request.
type EnrolmentLink struct {
	// UserId is the account the link will enrol a passkey into.
	UserId string
	// TTLSeconds overrides the default lifetime. 0 uses enrolment.DefaultTTL;
	// anything above enrolment.MaxTTL is clamped down to it.
	TTLSeconds int
}

// IssueEnrolmentLink mints a single-use enrolment token for another user and
// returns the link that redeems it.
//
// The plaintext is returned ONCE, on this Result, and is never persisted:
// enrolment.Mint hands back the token and its SHA-256 digest, and only the
// digest reaches the row.
func (s *Service) IssueEnrolmentLink(ctx context.Context, in EnrolmentLink) Result {
	userID := strings.TrimSpace(in.UserId)
	detail := map[string]any{"userId": userID}

	act, refusal, allowed := s.authorizeAdmission(ctx, "issuing an enrolment link", detail)
	if !allowed {
		return refusal
	}
	if userID == "" {
		return fail(CodeInvalidArgument, s.emit(ctx, identity.AuditCategoryAdmin, "enrolment_link_issued",
			act, "", "", detail, identity.AuditOutcomeFailure, "missing_user_id"),
			"identity admin: userId is required")
	}

	page, pageErr := s.enrolmentPage(ctx)
	if pageErr != "" {
		// Refused BEFORE the row is written. Minting a token whose link cannot
		// be composed would leave a live credential in the database that
		// nobody can use and nobody knows exists.
		return fail(CodeInvalidArgument, s.emit(ctx, identity.AuditCategoryAdmin, "enrolment_link_issued",
			act, userID, "", detail, identity.AuditOutcomeFailure, "identity_base_url_unusable"), pageErr)
	}

	// The target must exist. Minting against a typo'd id would produce a link
	// that authorizes a passkey onto an account that is not there, and the
	// failure would only surface when the holder had already followed it.
	user, err := s.userById(ctx, userID)
	if err != nil || user == nil {
		return s.notFound(ctx, "enrolment_link_issued", act, userID, detail, err)
	}

	// ===================================================================
	// THE TARGET MUST NOT OUTRANK THE CALLER
	// ===================================================================
	// An enrolment link authorizes exactly one action -- register a passkey
	// AS THE NAMED USER -- and neither the page it opens nor the WebAuthn
	// registration ceremony compares any ranks. So whoever can mint one for a
	// person can sign in as that person, and the comparison is made here.
	//
	// auth.GovernPrincipal is the model's own answer to "may this actor act on
	// that principal", rather than a rank comparison spelled out again: an
	// owner-ranked target is reachable only by an owner, an owner reaches
	// everyone, minting for YOURSELF is no question of rank (what it asks is
	// below), and otherwise the actor must STRICTLY outrank the target.
	// GovernUpdate is the right verb because issuing this credential
	// is at least as powerful as editing the account it names.
	//
	// A consequence worth stating: an admin mints no link for ANOTHER admin,
	// because peers do not outrank each other. That matches what
	// auth.CanManageUser refuses for a role change on the same account; an
	// owner can do both.
	//
	// TWO CHECKS, BECAUSE RANK AND AUTHORITY DISAGREE AT ONE RUNG.
	// GovernPrincipal answers the relational question (owner-only targets,
	// self, strictly outrank). It compares RANK -- and developer ranks 300
	// against admin's 200 while holding strictly FEWER principal verbs, so it
	// alone would admit developer -> admin and hand the minter user management
	// they do not have. GrantsPrincipalAuthorityBeyond is that second question.
	if auth.GrantsPrincipalAuthorityBeyond(auth.Role(strings.ToLower(strings.TrimSpace(string(act.role)))),
		auth.Role(strings.ToLower(strings.TrimSpace(user.Role)))) ||
		!auth.GovernPrincipal(principalOf(act.userID, string(act.role)), principalOf(user.ID, user.Role), auth.GovernUpdate) {
		detail["targetRole"] = strings.ToLower(strings.TrimSpace(user.Role))
		return fail(CodePermissionDenied, s.emit(ctx, identity.AuditCategoryAdmin, "enrolment_link_issued",
			act, userID, user.PrimaryEmail, detail, identity.AuditOutcomeBlocked, "target_outranks_caller"),
			"identity admin: you cannot issue an enrolment link for "+user.PrimaryEmail+
				" -- that account is not one your role may act on")
	}
	// Rank is the cluster's question. A client account's person is also that
	// account's: the link opens every client account they are in.
	if refusal, refused := s.refuseClientPerson(ctx, "enrolment_link_issued", act, user, detail); refused {
		return refusal
	}
	// A link for YOURSELF adds a passkey to your own account, and is given out as
	// one is added there: whoever has a passkey asks right after signing in with it
	// or with a sign-in letter (identity.MayAddAnotherPasskey). The session is the
	// one the transport verified (ContextWithSessionId, session_id.go).
	if samePerson(user.ID, act.userID) {
		if user.AddressNotShown {
			// Whoever came by the link of an invitation gets none yet, however they signed in
			// (component/memql, address_not_shown.go). They read that, and not to sign in again.
			return s.finish(ctx, identity.AuditCategoryAdmin, "enrolment_link_issued", act, userID, user.PrimaryEmail, detail, "", memql.ErrOwnAddressNotShown)
		}
		err := (&identity.Store{Engine: s.Engine, Logger: s.Logger}).MayAddAnotherPasskey(ctx, user.ID, sessionIdFrom(ctx), s.Now(), 0)
		if errors.Is(err, identity.ErrFreshSignInRequired) {
			return s.refuse(ctx, CodePermissionDenied, "enrolment_link_issued", act, userID, user.PrimaryEmail, detail,
				identity.AuditOutcomeBlocked, identity.FreshSignInRequiredCode, "identity admin: "+err.Error())
		}
		if err != nil {
			if s.Logger != nil {
				s.Logger.Warn("identity admin: the caller's session could not be checked; no enrolment link was issued",
					slog.String("target", userID), slog.String("error", err.Error()))
			}
			return s.refuse(ctx, CodeUnavailable, "enrolment_link_issued", act, userID, user.PrimaryEmail, detail,
				identity.AuditOutcomeFailure, "session_check_unavailable",
				"identity admin: the session could not be checked just now; try again")
		}
	}

	ttl := enrolment.ClampTTL(time.Duration(in.TTLSeconds) * time.Second)
	now := s.Now()
	expiresAt := now.Add(ttl)
	detail["expiresAt"] = expiresAt.Format(time.RFC3339Nano)
	detail["ttlSeconds"] = int(ttl / time.Second)

	plain, hash, err := enrolment.Mint()
	if err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, "enrolment_link_issued", act, userID,
			user.PrimaryEmail, detail, "", fmt.Errorf("enrolment token mint: %w", err))
	}
	enrolmentID, err := enrolment.NewId()
	if err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, "enrolment_link_issued", act, userID,
			user.PrimaryEmail, detail, "", fmt.Errorf("enrolment id mint: %w", err))
	}

	store := &enrolment.Store{Engine: s.Engine, Logger: s.Logger}
	// The row names the address the request came from, as its audit event
	// does (ContextWithSourceIP, source_ip.go).
	if err := store.Create(ctx, enrolmentID, userID, hash, act.userID, expiresAt, sourceIPFrom(ctx)); err != nil {
		return s.finish(ctx, identity.AuditCategoryAdmin, "enrolment_link_issued", act, userID,
			user.PrimaryEmail, detail, "", err)
	}
	detail["enrolmentTokenId"] = enrolment.CanonicalId(enrolmentID)

	res := s.finish(ctx, identity.AuditCategoryAdmin, "enrolment_link_issued", act, userID, user.PrimaryEmail,
		detail, "Enrolment link issued. Copy it now -- it is not shown again.", nil)
	// The URL rides the Result and NOT the audit detail. The audit trail
	// records that a link was issued, to whom, by whom and when; recording the
	// link itself would put a live credential into an append-only log that is
	// deliberately hard to redact.
	res.EnrolmentURL = enrolmentURL(page, plain)
	return res
}

// RevokeEnrolmentLink kills an unused enrolment token before its TTL runs out.
//
// The counterpart to issuing: a link sent to the wrong address, or thought
// better of, stops working now instead of in fifteen minutes. Consuming and
// revoking are kept distinct all the way down so the page it opens can tell a
// holder which of the two happened.
func (s *Service) RevokeEnrolmentLink(ctx context.Context, enrolmentId string) Result {
	target := strings.TrimSpace(enrolmentId)
	detail := map[string]any{"enrolmentTokenId": target}

	act, refusal, allowed := s.authorizeAdmission(ctx, "revoking an enrolment link", detail)
	if !allowed {
		return refusal
	}
	if target == "" {
		return fail(CodeInvalidArgument, s.emit(ctx, identity.AuditCategoryAdmin, "enrolment_link_revoked",
			act, "", "", detail, identity.AuditOutcomeFailure, "missing_enrolment_id"),
			"identity admin: enrolmentTokenId is required")
	}

	store := &enrolment.Store{Engine: s.Engine, Logger: s.Logger}
	return s.finish(ctx, identity.AuditCategoryAdmin, "enrolment_link_revoked", act, "", "",
		detail, "Enrolment link revoked.", store.Revoke(ctx, target, s.Now()))
}

// enrolmentBaseURL resolves and validates the public identity origin. Returns
// ("", reason) when a usable https base URL is not available; the reason is
// written straight back to the operator, so it names the fix.
func (s *Service) enrolmentBaseURL(ctx context.Context) (string, string) {
	if s.IdentityBaseURL == nil {
		return "", "identity admin: this node cannot compose an enrolment link -- no identity base URL is wired"
	}
	base := strings.TrimRight(strings.TrimSpace(s.IdentityBaseURL(ctx)), "/")
	if base == "" {
		return "", "identity admin: the public identity URL is not configured -- set MEMQL_IDENTITY_BASE_URL, " +
			"or set the cluster domain in cluster settings so it can be derived"
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Host == "" {
		return "", "identity admin: the configured identity base URL is not a usable URL: " + base
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		// The link carries a plaintext bearer. Over http every hop between the
		// holder and the cluster could read it, in what the page of an
		// enrolment link sends or in the address of an invitation, and an
		// address would sit in their proxy's access log afterwards.
		return "", "identity admin: enrolment links must be https (the link carries a credential); " +
			"the configured identity base URL is " + base
	}
	return base, ""
}

// enrolmentPage is the page that adds a passkey by a link: the web app's, at
// the os. address beside the identity one. Returns ("", reason) where
// enrolmentBaseURL does, and when the configured address has no such neighbour.
func (s *Service) enrolmentPage(ctx context.Context) (string, string) {
	base, baseErr := s.enrolmentBaseURL(ctx)
	if baseErr != "" {
		return "", baseErr
	}
	home := identity.ShellHomeURL("", base)
	if home == "" {
		return "", "identity admin: an enrolment link opens a page of the web app at https://os.DOMAIN, so the identity " +
			"base URL must be https://identity.DOMAIN; the configured identity base URL is " + base
	}
	return home + "identity/enroll", ""
}

// enrolmentURL composes the link. The token stands behind the #, which a
// browser keeps to itself: it is in no request for the page and in no server's
// log. The page reads it from there and sends it in the Authorization header.
func enrolmentURL(page, plainToken string) string {
	return page + "#code=" + url.QueryEscape(plainToken)
}
