package auth

import (
	"context"
	"strings"
)

// WHETHER THE CREDENTIAL THAT SOMEBODY CAME WITH STILL STANDS.
//
// An open stream asks that every few minutes. A change of who may do what outlasts the
// minutes in between, so the engine asks again at each one
// (component/memql/authority_changes.go). It knows no credentials: whoever admitted the
// caller puts the question on the context of what they ask for.
//
// The question is about one person, as the account of their session is
// (session_account.go). It is asked while they are the actor. What the server does for
// itself, or in somebody else's name, on the same context did not come with their
// credential.

const credentialStandingKey contextKey = "credentialStanding"

type credentialStanding struct {
	actor string // bare, and never empty
	asks  func() error
}

// ContextWithCredentialStanding puts the question on ctx for the person actorUserID, in
// either id spelling. asks says nothing where the credential stands. An empty id, or
// nothing to ask, binds nothing.
func ContextWithCredentialStanding(ctx context.Context, actorUserID string, asks func() error) context.Context {
	actor := strings.TrimPrefix(strings.TrimSpace(actorUserID), canonicalUserIdPrefix)
	if actor == "" || asks == nil {
		return ctx
	}
	return context.WithValue(ctx, credentialStandingKey, credentialStanding{actor: actor, asks: asks})
}

// CredentialHasStanding reports whether the actor on ctx came with a credential that has
// a standing, so that there is something for CredentialStands to ask.
func CredentialHasStanding(ctx context.Context) bool {
	came, ok := ctx.Value(credentialStandingKey).(credentialStanding)
	return ok && came.actor == bareActorId(ctx)
}

// CredentialOf is whose credential ctx came with, by their bare id, and the question whether
// it still stands, whoever the actor is by now. asks is nil where it came with none.
func CredentialOf(ctx context.Context) (person string, asks func() error) {
	came, _ := ctx.Value(credentialStandingKey).(credentialStanding)
	return came.actor, came.asks
}

// CredentialStands asks whether the credential that the actor on ctx came with still
// stands. Nothing is wrong where they came without one that has a standing.
func CredentialStands(ctx context.Context) error {
	if !CredentialHasStanding(ctx) {
		return nil
	}
	return ctx.Value(credentialStandingKey).(credentialStanding).asks()
}
