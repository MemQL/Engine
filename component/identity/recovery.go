package identity

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// recovery.go -- what the sign-in node does about a recovery key. The engine says when one
// opens (component/memql, recovery_key_use.go). Whoever brings the key asks for it and uses it
// (http/webauthn_recovery.go), and every sign-in of its person calls off what waits for it,
// a way back that the Manager started for them (way_back.go) as well.

// recoveryAuthority is the engine, which keeps the day that a key waits and what a use ends.
type recoveryAuthority interface {
	AskToUseRecoveryKey(ctx context.Context, in memqlengine.RecoveryKeyUse) (memqlengine.RecoveryKeyAsked, error)
	UseRecoveryKey(ctx context.Context, in memqlengine.RecoveryKeyUse, passkey memqlengine.NewPasskey) error
	CallOffRecovery(ctx context.Context, by memqlengine.RecoverySignIn) error
}

// letterAuthority is the engine, which keeps the letters that something waits for.
type letterAuthority interface {
	ClaimIdentityLetters(ctx context.Context, now time.Time, limit int) ([]memqlengine.IdentityLetter, error)
	SettleIdentityLetter(ctx context.Context, letter memqlengine.IdentityLetter, now time.Time) error
}

// SendLetter takes the letter that has been due the longest, has send send it, and says so. It
// answers whether there was one. A letter that did not go is owed for as long as something waits
// for it (component/memql, identity_letters.go).
func (s *Store) SendLetter(ctx context.Context, now func() time.Time, send func(context.Context, memqlengine.IdentityLetter) error) (bool, error) {
	engine, ok := s.Engine.(letterAuthority)
	if !ok {
		return false, errors.New("identity.store: this node has no engine that keeps letters")
	}
	letters, err := engine.ClaimIdentityLetters(ctx, now(), 1)
	if err != nil {
		return true, err
	}
	for _, letter := range letters {
		// Within the minute after which another node may take it.
		sending, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := send(memqlengine.ContextWithIdentityLetter(sending, letter), letter)
		cancel()
		if err == nil {
			err = engine.SettleIdentityLetter(context.WithoutCancel(ctx), letter, now())
		}
		if err != nil {
			return true, fmt.Errorf("identity.store: letter %s (%s): %w", letter.ID, letter.Kind, err)
		}
	}
	return len(letters) > 0, nil
}

func (s *Store) recoveries() (recoveryAuthority, error) {
	if engine, ok := s.Engine.(recoveryAuthority); ok {
		return engine, nil
	}
	return nil, errors.New("identity.store: this node has no engine that keeps recovery keys")
}

// AskToUseRecoveryKey begins the day that a key waits, or says that it opens. A refusal is a
// memqlengine.BuiltinRefusal. With any other error nothing was changed.
func (s *Store) AskToUseRecoveryKey(ctx context.Context, in memqlengine.RecoveryKeyUse) (memqlengine.RecoveryKeyAsked, error) {
	engine, err := s.recoveries()
	if err != nil {
		return memqlengine.RecoveryKeyAsked{}, err
	}
	return engine.AskToUseRecoveryKey(ctx, in)
}

// UseRecoveryKey spends a key for a new passkey. Its errors are those of AskToUseRecoveryKey.
func (s *Store) UseRecoveryKey(ctx context.Context, in memqlengine.RecoveryKeyUse, passkey memqlengine.NewPasskey) error {
	engine, err := s.recoveries()
	if err != nil {
		return err
	}
	return engine.UseRecoveryKey(ctx, in, passkey)
}

// CallOffRecovery is called by every sign-in, once it is certain who it is and before anything
// is made for it. When it fails the sign-in must not go on: the person would be in and take the
// recovery for stopped. ErrAccessEnded says that the key was used first, and their passkey ended.
func (s *Store) CallOffRecovery(ctx context.Context, by memqlengine.RecoverySignIn) error {
	waits, err := s.recoveryWaits(ctx, by.Person)
	if err == nil && !waits {
		waits, err = s.wayBackWaits(ctx, by.Person)
	}
	if err == nil && waits {
		var engine recoveryAuthority
		if engine, err = s.recoveries(); err == nil {
			err = engine.CallOffRecovery(ctx, by)
		}
	}
	if errors.Is(err, memqlengine.ErrSignInEnded) {
		return ErrAccessEnded
	}
	if err != nil {
		s.warn("identity: whether a recovery key waits could not be read or changed, so nobody is signed in", "userId", by.Person, "error", err.Error())
		return fmt.Errorf("identity.store: call off a recovery: %w", err)
	}
	return nil
}

// recoveryWaits reports whether somebody asked to use a recovery key of the person. Hardly
// anybody has one, so a sign-in holds no lock for it before this says so.
func (s *Store) recoveryWaits(ctx context.Context, person string) (bool, error) {
	keys, err := s.executeAndExtractInternal(memqlengine.ContextWithRootsOnlyRead(memqlengine.ContextWithFreshRead(ctx)),
		fmt.Sprintf(`query activeRecoveryKeys(userId: %s)`, dslJSONString(person)))
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(keys, func(key *memqlv1.MemoryNode) bool {
		holds := key.GetPayload().GetFields()["credentials"].GetStructValue().GetFields()
		return holds["opensAt"].GetStringValue() != "" || holds["letterOwedAt"].GetStringValue() != ""
	}), nil
}
