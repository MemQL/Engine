package memql

// Tests for the identity credential-row actor-scope guard:
// a user actor must not be able to forge a machine-credential
// v1:identity:identity row (badge / node_token / service_account) over
// the raw mutation surface.

import (
	"context"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

func userActorCtx(subject, role string) (context.Context, string) {
	tok := &auth.TokenInfo{
		Subject: subject,
		Claims:  map[string]any{"sub": subject, "role": role},
	}
	return auth.ContextWithToken(context.Background(), tok), subject
}

func systemActorCtx() (context.Context, string) {
	tok := &auth.TokenInfo{
		Subject: "system:test",
		Claims:  map[string]any{"sub": "system:test", "role": "system"},
	}
	return auth.ContextWithToken(context.Background(), tok), "system:test"
}

func TestValidateIdentityCredentialActorScope(t *testing.T) {
	e := &MemQLEngine{}

	machineTypes := []string{"badge", "node_token", "service_account"}

	// A user actor is rejected for every machine-credential type.
	for _, it := range machineTypes {
		t.Run("user_rejected_"+it, func(t *testing.T) {
			ctx, actor := userActorCtx("v1:identity:user:attacker", "writer")
			payload := map[string]any{
				"userId":       "v1:identity:user:victim",
				"identityType": it,
				"credentials":  map[string]any{"keyHash": "deadbeef"},
			}
			err := e.validateIdentityCredentialActorScope(ctx, payload, actor)
			if err == nil {
				t.Fatalf("user actor writing identityType=%q must be rejected", it)
			}
			if !strings.Contains(err.Error(), it) {
				t.Errorf("error should name the identityType; got %v", err)
			}
		})
	}

	// A system actor is allowed for every machine-credential type
	// (the legitimate mint handlers / CLI / bootstrap all run as one).
	for _, it := range machineTypes {
		t.Run("system_allowed_"+it, func(t *testing.T) {
			ctx, actor := systemActorCtx()
			payload := map[string]any{
				"userId":       "v1:identity:user:op",
				"identityType": it,
			}
			if err := e.validateIdentityCredentialActorScope(ctx, payload, actor); err != nil {
				t.Errorf("system actor writing identityType=%q must pass; got %v", it, err)
			}
		})
	}

	// The other types name a person who signs in, so the server writes them
	// under that person's own actor, after the proof that belongs to them.
	for _, it := range []string{"magic_link", "oauth", "oidc", "api_key", "account_token", ""} {
		t.Run("server_writes_for_a_person_"+it, func(t *testing.T) {
			ctx, actor := userActorCtx("v1:identity:user:someone", "writer")
			payload := map[string]any{"userId": "v1:identity:user:someone"}
			if it != "" {
				payload["identityType"] = it
			}
			if err := e.validateIdentityCredentialActorScope(auth.ContextWithInternalOrigin(ctx), payload, actor); err != nil {
				t.Errorf("identityType=%q must not be gated by this guard; got %v", it, err)
			}
		})
	}

	// Nil payload is a no-op.
	if err := e.validateIdentityCredentialActorScope(context.Background(), nil, ""); err != nil {
		t.Errorf("nil payload must pass; got %v", err)
	}
}

// A PERSON WRITES ONE CREDENTIAL THEMSELVES: a personal access token, for
// themselves, in their own signed-in session. A token acts as the person it
// names, so naming somebody else is a way of being them, and a token made with
// something other than a session would outlive what made it.
func TestAPersonWritesNoCredentialButTheirOwnToken(t *testing.T) {
	e := &MemQLEngine{}
	const wes, ada = "v1:identity:user:wes", "v1:identity:user:ada"
	signedIn := func(claims map[string]any) context.Context {
		claims["sub"] = wes
		ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: wes, Role: auth.RoleOwner})
		ctx = auth.ContextWithToken(auth.ContextWithClaims(ctx, claims), &auth.TokenInfo{Subject: wes, Claims: claims})
		return auth.ContextWithClientOrigin(ctx)
	}
	for name, tc := range map[string]struct {
		claims       map[string]any
		identityType string
		userId       string
		admitted     bool
	}{
		"their own":                        {map[string]any{}, "api_key", wes, true},
		"their own, by the bare id":        {map[string]any{}, "api_key", "wes", true},
		"somebody else's":                  {map[string]any{}, "api_key", ada, false},
		"nobody's":                         {map[string]any{}, "api_key", "", false},
		"their own sign-in link":           {map[string]any{}, "magic_link", wes, false},
		"their own link to a provider":     {map[string]any{}, "oidc", wes, false},
		"their own, of no type":            {map[string]any{}, "", wes, false},
		"their own, with a badge":          {map[string]any{"class": "badge"}, "api_key", wes, false},
		"their own, with another token":    {map[string]any{"pat_id": "v1:identity:identity:t"}, "api_key", wes, false},
		"their own, with an app's session": {map[string]any{"class": "app_session"}, "api_key", wes, false},
	} {
		t.Run(name, func(t *testing.T) {
			payload := map[string]any{"userId": tc.userId, "credentials": map[string]any{"keyHash": "deadbeef"}}
			if tc.identityType != "" {
				payload["identityType"] = tc.identityType
			}
			err := e.validateIdentityCredentialActorScope(signedIn(tc.claims), payload, "wes")
			if tc.admitted != (err == nil) {
				t.Errorf("the write was answered %v", err)
			}
		})
	}
	ctx, actor := userActorCtx(wes, "writer")
	if err := e.validateIdentityCredentialActorScope(ctx, map[string]any{"userId": wes, "identityType": "api_key"}, actor); err == nil {
		t.Error("a call that carries no signed-in person wrote a token")
	}
}
