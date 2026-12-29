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

// BeginOwnershipRegistration is BeginOwnership for somebody new, who makes the passkey with
// which they agree. It is good for one action too.
func (c *Ceremony) BeginOwnershipRegistration(user *User, binding string) (*RegistrationChallenge, error) {
	return c.beginRegistration(user, ownershipRegistration+binding)
}

func (c *Ceremony) FinishOwnershipRegistration(challenge, userId, binding string, body io.Reader) (*RegisteredCredential, error) {
	if binding == "" {
		return nil, ErrChallengeUserMismatch
	}
	return c.finishRegistration(challenge, userId, ownershipRegistration+binding, body)
}

const ownershipRegistration = "ownership-register:"
