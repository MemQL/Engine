package webauthn

import "io"

// An ownership approval is one user-verified assertion bound to one action.
// Separate challenge types prevent reusing sign-in or badge assertions.
func (c *Ceremony) BeginOwnership(binding string) (*LoginChallenge, error) {
	return c.beginAssertion(ChallengeEntry{Ceremony: "ownership", UserId: binding})
}
func (c *Ceremony) FinishOwnership(challenge, binding string, body io.Reader, resolve CredentialResolver) (*AssertedLogin, error) {
	entry, err := c.challenges.Take(challenge, "ownership")
	if err != nil {
		return nil, err
	}
	if binding == "" || binding != entry.UserId {
		return nil, ErrChallengeUserMismatch
	}
	return c.verifyAssertion(entry, body, resolve)
}
