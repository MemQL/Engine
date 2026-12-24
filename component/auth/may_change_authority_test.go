package auth

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A change of who may do what is not made with a badge, nor by work carried on
// without a recorded grant, on whichever node it is asked. It is refused in
// RequirePersonSession's words. Everybody else passes: the rules about people say
// what they may change, a personal access token's owner with it.
func TestMayChangeAuthority(t *testing.T) {
	soon := time.Now().Add(time.Minute)
	badge := map[string]any{"class": ForwardedClassBadge, "role_ceiling": string(RoleOwner)}
	resolver := NewIdentityResolver(&stubRunner{role: string(RoleOwner)}, nil)
	restored := func(grant map[string]any) context.Context {
		t.Helper()
		ctx, err := ContextWithPersistedOwner(context.Background(), sessionPerson, grant, resolver)
		if err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	for name, tc := range map[string]struct {
		ctx context.Context
		why string // the reason of the refusal, "" for none
	}{
		"a badge at an owner's terminal": {ownSessionContext(t, sessionPerson, RoleOwner, badge), badgeRefusal},
		"a badge whose person's row is not there yet": {ContextWithAccess(context.Background(),
			FallbackFromClaims(map[string]any{"sub": sessionPerson, "class": ForwardedClassBadge, "role_ceiling": string(RoleOwner)})), badgeRefusal},
		"a badge, on the node it was passed on to": {forwardedSession(t, ForwardedClassBadge, sessionPerson, RoleOwner, soon), badgeRefusal},
		"work carried on with a badge's grant": {restored(map[string]any{
			"roleCeiling": string(RoleOwner), "credentialClass": ForwardedClassBadge, "expiresAt": soon.UTC().Format(time.RFC3339Nano)}), badgeRefusal},
		"work carried on without a grant":   {restored(nil), continuedRefusal},
		"a person the server stands in for": {ContextWithUserActor(context.Background(), sessionPerson), continuedRefusal},

		"a person's own session":                         {ownSessionContext(t, sessionPerson, RoleOwner, nil), ""},
		"their session, on the node it was passed on to": {forwardedSession(t, ForwardedClassUser, sessionPerson, "", time.Time{}), ""},
		"a personal access token":                        {ownSessionContext(t, sessionPerson, RoleOwner, map[string]any{"pat_id": "v1:identity:identity:pat"}), ""},
		"an app's token":                                 {ownSessionContext(t, sessionPerson, RoleOwner, map[string]any{"class": ForwardedClassAppSession}), ""},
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
