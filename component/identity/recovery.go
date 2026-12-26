package identity

import (
	"context"
	"errors"
	"fmt"
	"slices"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// recovery.go -- what the sign-in node does about a recovery key. The engine says when one
// opens (component/memql, recovery_key_use.go). Whoever brings the key asks for it and uses it
// (http/webauthn_recovery.go), and every sign-in of its person calls off what waits for it.

// recoveryAuthority is the engine, which keeps the day that a key waits and what a use ends.
type recoveryAuthority interface {
	AskToUseRecoveryKey(ctx context.Context, in memqlengine.RecoveryKeyUse) (memqlengine.RecoveryKeyAsked, error)
	UseRecoveryKey(ctx context.Context, in memqlengine.RecoveryKeyUse, passkey memqlengine.NewPasskey) error
	CallOffRecovery(ctx context.Context, by memqlengine.RecoverySignIn) error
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
		return key.GetPayload().GetFields()["credentials"].GetStructValue().GetFields()["opensAt"].GetStringValue() != ""
	}), nil
}
