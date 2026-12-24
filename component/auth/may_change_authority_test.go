package auth

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A change of who may do what is not made with a badge, nor by a program that runs
// for somebody, nor by work carried on without a recorded grant, on whichever node it
// is asked. It is refused in RequirePersonSession's words. Everybody else passes: the
// rules about people say what they may change, a personal access token's owner with it.
func TestMayChangeAuthority(t *testing.T) {
	soon := time.Now().Add(time.Minute)
	badge := map[string]any{"class": ForwardedClassBadge, "role_ceiling": string(RoleDeveloper)}
	program := map[string]any{"class": ForwardedClassAppSession}
	resolver := NewIdentityResolver(&stubRunner{role: string(RoleOwner)}, nil)
	restored := func(grant map[string]any) context.Context {
		t.Helper()
		ctx, err := ContextWithPersistedOwner(context.Background(), sessionPerson, grant, resolver)
		if err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	// passedOn is a call on the node after the one that it is on, which has nothing of it
	// but the assertion.
	passedOn := func(ctx context.Context) context.Context {
		t.Helper()
		a, _ := ForwardedAuthorityFromContext(ctx)
		actor, err := VerifyForwardedAuthority(a, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return BindForwardedContext(context.Background(), a.Principal().Claims, actor, a)
	}
	// withRole is a call whose actor was copied, with another role.
	withRole := func(ctx context.Context, role Role) context.Context {
		ac, _ := AccessFromContext(ctx)
		actor := *ac
		actor.Role = role
		return ContextWithAccess(ctx, &actor)
	}
	for name, tc := range map[string]struct {
		ctx context.Context
		why string // the reason of the refusal, "" for none
	}{
		"a badge at a developer's terminal": {ownSessionContext(t, sessionPerson, RoleOwner, badge), badgeRefusal},
		"a badge whose person's row is not there yet": {ContextWithAccess(context.Background(),
			FallbackFromClaims(map[string]any{"sub": sessionPerson, "class": ForwardedClassBadge, "role_ceiling": string(RoleDeveloper)})), badgeRefusal},
		"a badge, on the node it was passed on to": {forwardedSession(t, ForwardedClassBadge, sessionPerson, RoleDeveloper, soon), badgeRefusal},
		"work carried on with a badge's grant": {restored(map[string]any{
			"roleCeiling": string(RoleDeveloper), "credentialClass": ForwardedClassBadge, "expiresAt": soon.UTC().Format(time.RFC3339Nano)}), badgeRefusal},
		"a program that runs for the owner": {ownSessionContext(t, sessionPerson, RoleOwner, program), appSessionRefusal},
		"a program whose person's row is not there yet": {ContextWithAccess(context.Background(),
			FallbackFromClaims(map[string]any{"sub": sessionPerson, "class": ForwardedClassAppSession})), appSessionRefusal},
		"a program, on the node it was passed on to": {forwardedSession(t, ForwardedClassAppSession, sessionPerson, "", soon), appSessionRefusal},
		"a program, on the node after that":          {passedOn(forwardedSession(t, ForwardedClassAppSession, sessionPerson, "", soon)), appSessionRefusal},
		"a program, with a role that was changed":    {withRole(ownSessionContext(t, sessionPerson, RoleAdmin, program), RoleOwner), appSessionRefusal},
		"the server's own code, for a program":       {ContextWithInternalOrigin(ownSessionContext(t, sessionPerson, RoleOwner, program)), appSessionRefusal},
		"work carried on without a grant":            {restored(nil), continuedRefusal},
		"a person the server stands in for":          {ContextWithUserActor(context.Background(), sessionPerson), continuedRefusal},

		"a person's own session":                         {ownSessionContext(t, sessionPerson, RoleOwner, nil), ""},
		"their session, on the node it was passed on to": {forwardedSession(t, ForwardedClassUser, sessionPerson, "", time.Time{}), ""},
		"a personal access token":                        {ownSessionContext(t, sessionPerson, RoleOwner, map[string]any{"pat_id": "v1:identity:identity:pat"}), ""},
		"an assistant's token": {ContextWithAssistantSession(ownSessionContext(t, sessionPerson, RoleOwner, map[string]any{"class": ForwardedClassAssistant}),
			AssistantCaller{UserID: sessionPerson, SessionID: "connection", Account: "self"}), ""},
		"work carried on with a token's grant": {restored(map[string]any{
			"roleCeiling": string(RoleOwner), "credentialClass": ForwardedClassPat}), ""},
		"the cluster": {ContextWithSystemActor(context.Background(), "sweep"), ""},
		"nobody":      {context.Background(), ""},
	} {
		t.Run(name, func(t *testing.T) {
			err := MayChangeAuthority(tc.ctx)
			if tc.why == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if !IsPersonSessionRequired(err) || !strings.HasPrefix(err.Error(), PersonSessionRequired+": ") || !strings.Contains(err.Error(), tc.why) {
				t.Fatalf("it answers %v, not %s with %q", err, PersonSessionRequired, tc.why)
			}
		})
	}
}
