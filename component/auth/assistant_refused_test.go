package auth

import "testing"

// An assistant's token names a person and a session of theirs, and is still
// not that person signed in. The class is all that differs here: with it left
// out, the same claims are the person's own session and pass.
func TestRequirePersonSessionRefusesAnAssistant(t *testing.T) {
	claims := map[string]any{"sid": "s1", "door": "https://api.example.test/mcp", "assistant": "helper", "account": "a1"}

	id, err := RequirePersonSession(session("assistant", claims))
	if err == nil || id != "" {
		t.Fatalf("an assistant was admitted as %q (%v)", id, err)
	}
	if !IsPersonSessionRequired(err) {
		t.Fatalf("the refusal does not say that a person's session is required: %v", err)
	}

	if id, err := RequirePersonSession(session("", claims)); err != nil || id != sessionPerson {
		t.Fatalf("the person's own session: id=%q err=%v", id, err)
	}
}
