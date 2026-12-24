package auth

import (
	"context"
	"testing"
)

// assistant_test.go -- a call that came in through an assistant's door
// (assistant.go): who it runs for, and that it is still not the person.

// aConnection is what the stream sets on such a call.
var aConnection = AssistantCaller{UserID: sessionPerson, SessionID: "s1", Label: "helper", Account: "a2"}

func TestAssistantSessionRoundTrip(t *testing.T) {
	for name, base := range map[string]context.Context{"a bare context": context.Background(), "no context": nil} {
		if got, ok := AssistantSession(base); ok || got != (AssistantCaller{}) {
			t.Errorf("%s is read as an assistant's call: %+v", name, got)
		}
		got, ok := AssistantSession(ContextWithAssistantSession(base, aConnection))
		if !ok || got != aConnection {
			t.Errorf("%s: read back %+v (%t), want %+v", name, got, ok, aConnection)
		}
	}
}

// The mark belongs to the person the connection acts for. Server code that goes
// on under another authority inside the call is not that connection acting.
func TestAssistantSessionAnswersOnlyWhileItsPersonIsTheActor(t *testing.T) {
	call := ContextWithAssistantSession(session("assistant", nil), aConnection)

	for name, ctx := range map[string]context.Context{
		"the person":                        call,
		"the person, by their bare id":      ContextWithAccess(call, &AccessContext{UserId: bareUserId(sessionPerson)}),
		"the person again, after a borrow":  ContextWithUserActor(ContextWithUserActor(call, "somebody-else"), sessionPerson),
		"the person, resolved after it was": ContextWithAccess(ContextWithAssistantSession(context.Background(), aConnection), &AccessContext{UserId: sessionPerson}),
	} {
		if got, ok := AssistantSession(ctx); !ok || got != aConnection {
			t.Errorf("%s: read %+v (%t), want %+v", name, got, ok, aConnection)
		}
	}
	for name, ctx := range map[string]context.Context{
		"another person":     ContextWithUserActor(call, "somebody-else"),
		"the cluster acting": ContextWithSystemActor(call, "edge"),
		"nobody signed in":   ContextWithAnonymousActor(call),
		"an actor unnamed":   ContextWithAccess(call, &AccessContext{}),
	} {
		if got, ok := AssistantSession(ctx); ok {
			t.Errorf("%s is read as the assistant's call: %+v", name, got)
		}
	}
}

// Work restored in the person's name inside such a call is carried on for them:
// the assistant is not asking for it, no more than the person is
// (TestRequirePersonSessionRefusesRestoredWork). With a recorded grant nothing
// else on the context tells it from the call.
func TestAssistantSessionIsNotWorkRestoredWithAGrant(t *testing.T) {
	restored := restoredInAnAssistantsCall(t, map[string]any{"roleCeiling": string(RoleOwner), "credentialClass": ForwardedClassUser})
	if got, ok := AssistantSession(restored); ok || got != (AssistantCaller{}) {
		t.Errorf("work restored with a grant is read as the assistant's call: %+v", got)
	}
}

func TestAssistantSessionIsNotWorkRestoredWithNoGrant(t *testing.T) {
	if got, ok := AssistantSession(restoredInAnAssistantsCall(t, nil)); ok || got != (AssistantCaller{}) {
		t.Errorf("work restored with no grant is read as the assistant's call: %+v", got)
	}
}

func restoredInAnAssistantsCall(t *testing.T, grant map[string]any) context.Context {
	t.Helper()
	resolver := NewIdentityResolver(QueryRunnerFunc(func(context.Context, string) (any, error) {
		return map[string]any{"role": string(RoleOwner)}, nil
	}), nil)
	restored, err := ContextWithPersistedOwner(ContextWithAssistantSession(session("assistant", nil), aConnection), sessionPerson, grant, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if ac, _ := AccessFromContext(restored); ac == nil || ac.UserId != sessionPerson {
		t.Fatalf("the work is not restored in the person's name: %+v", ac)
	}
	return restored
}

// A caller that names no person is a mistake, and marks nothing: it neither
// makes a call an assistant's nor hides whose call it already was.
func TestAnAssistantCallerWithoutAPersonMarksNothing(t *testing.T) {
	for _, blank := range []string{"", "  "} {
		nobody := AssistantCaller{UserID: blank, SessionID: "s9", Label: "helper", Account: "a9"}
		if got, ok := AssistantSession(ContextWithAssistantSession(context.Background(), nobody)); ok {
			t.Errorf("a caller with the person %q is read as %+v", blank, got)
		}
		call := ContextWithAssistantSession(context.Background(), aConnection)
		if got, ok := AssistantSession(ContextWithAssistantSession(call, nobody)); !ok || got != aConnection {
			t.Errorf("a caller with the person %q replaced the call's own: %+v (%t)", blank, got, ok)
		}
	}
}

// Inside such a call the person is known and is still not the one asking, so
// what insists on their own session stays shut.
func TestRequirePersonSessionRefusesInsideAnAssistantCall(t *testing.T) {
	claims := map[string]any{"sid": "s1", "door": "https://api.example.test/mcp", "assistant": "helper", "account": "a2"}
	call := ContextWithAssistantSession(session("assistant", claims), aConnection)

	if got, ok := AssistantSession(call); !ok || got != aConnection {
		t.Fatalf("this is no assistant's call: %+v (%t)", got, ok)
	}
	if id, err := RequirePersonSession(call); id != "" || !IsPersonSessionRequired(err) {
		t.Fatalf("an assistant's call passed as the session of %q (%v)", id, err)
	}
}
