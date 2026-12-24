package memql

import (
	"context"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
)

// conceptIdentityIdentity is the credential-row concept id. Mirrors
// dsl/identity/concepts.memql:identity.
const conceptIdentityIdentity = "v1:identity:identity"

// personalTokenIdentityType is the one credential a person writes
// themselves: a personal access token of their own.
const personalTokenIdentityType = "api_key"

// machineCredentialIdentityTypes are the v1:identity:identity variants
// that authenticate a MACHINE or a physical token, never an interactive
// human login. Every legitimate write to one of these rows happens
// through a dedicated handler / CLI / bootstrap path running under a
// system actor (the badge operations of component/identity/adminops wrap
// identity.ContextWithSystemCredentialActor; the identity service's HTTP
// surface stamps system:identity-svc; the CLI + /node/bootstrap use system
// actors).
//
// The rows are pure attribution/authentication keys: whoever can write
// one can forge a credential. A badge row is the sharpest case --
// credentials.keyHash is the hash of an attacker-controllable physical
// id, so a user-actor insert of {userId: victim, keyHash: hash(myCard)}
// yields direct impersonation of the victim at any shared terminal.
// The token and service-account types share the shape.
//
// `passkey` is here too, and it is worth being precise about why, because
// its stored material is PUBLIC (a COSE key) and none of the
// "whoever can write one can forge a credential" reasoning about secrets
// applies. What applies is the badge argument with the roles reversed: an
// attacker who can insert {userId: victim, credentialId: mine, publicKey:
// mine} has bound their OWN authenticator to the victim's account, and the
// login ceremony will then verify a perfectly genuine signature and hand
// back the victim's session. The forgery is in the binding, not in the
// material. The legitimate writer is the register/finish handler, which
// stamps the system credential actor after verifying an attestation it
// challenged.
//
// `recovery_key` is the sharpest entry on this list. It is the badge
// argument with the stakes raised: an authenticated caller able to craft
// `mutation createRecoveryKeyIdentity(userId: <owner>, keyHash: hash(minted-by-me))`
// would hold a valid break-glass credential for the CLUSTER OWNER, and the
// redeem ceremony it feeds registers a passkey as that owner -- a complete
// account takeover with no further step. It would also look entirely
// legitimate afterwards: the row is indistinguishable from one the mint
// invariant produced, and redeeming it is exactly the flow the credential
// exists for.
//
// The break-glass gate on redemption (it refuses while the owner still
// has a usable sign-in route) does not cover this case, and it is worth
// saying so rather than assuming defence in depth. An actor who can write
// credential rows can also deactivate the owner's magic-link and passkey
// identities, which is precisely the state that OPENS that gate.
var machineCredentialIdentityTypes = map[string]bool{
	"badge":           true,
	"node_token":      true,
	"service_account": true,
	"passkey":         true,
	"recovery_key":    true,
}

// validateIdentityCredentialActorScope decides who may write which kind of
// credential row. It judges the MERGED row, so an update that names a stored
// credential is judged by what that credential is and whose.
//
//   - A machine credential is a system actor's to write, whatever the call's
//     origin: a badge, a token or a passkey bound to a person by anybody else
//     would be a way of being that person.
//   - Any other credential is the server's to write, under the actor it acts
//     for: a verified link, a provider's statement, an account token.
//   - A person writes one themselves: a personal access token, for themselves,
//     in their own signed-in session (auth.RequirePersonSession). A token acts
//     as the person `userId` names, so it is compared with the caller, and one
//     that a badge or another token could make would outlive what made it.
//
// The concept lets a client reach this with the mutations its @serverWritten
// names (createPATIdentity, revokePATIdentity) and with nothing else. Both name
// the row by an id the caller gives, which is why whose it is gets decided
// here.
func (e *MemQLEngine) validateIdentityCredentialActorScope(ctx context.Context, payload map[string]any, actor string) error {
	if payload == nil {
		return nil
	}
	identityType := strings.ToLower(strings.TrimSpace(stringFromAny(payload["identityType"])))
	if !machineCredentialIdentityTypes[identityType] {
		return validatePersonalTokenWrite(ctx, identityType, stringFromAny(payload["userId"]))
	}

	identity, _ := auth.UserIdentityFromContext(ctx)
	if isSystemActor(identity, actor) {
		return nil
	}
	return fmt.Errorf(
		"v1:identity:identity: identityType=%q is a machine credential and may only be written by a "+
			"system actor (its dedicated mint handler / CLI / bootstrap path). A user-actor write to a "+
			"credential row is rejected to block credential forgery + impersonation. See "+
			"component/memql/identity_credential_actor_validation.go.",
		identityType,
	)
}

// validatePersonalTokenWrite holds a client's write of a credential to a
// personal access token of the caller's own.
func validatePersonalTokenWrite(ctx context.Context, identityType, userId string) error {
	if auth.OriginFromContext(ctx).IsInternal() {
		return nil
	}
	if identityType != personalTokenIdentityType {
		return fmt.Errorf("%s: a client writes no credential of type %q, the identity service does", conceptIdentityIdentity, identityType)
	}
	person, err := auth.RequirePersonSession(ctx)
	if err != nil {
		return fmt.Errorf("%s: a personal access token is made and ended by its person: %w", conceptIdentityIdentity, err)
	}
	if BareShortId(userId) != BareShortId(person) {
		return fmt.Errorf("%s: a personal access token is made and ended by its person, and userId names somebody else", conceptIdentityIdentity)
	}
	return nil
}
