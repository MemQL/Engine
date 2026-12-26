package identity

import (
	"context"
	"errors"

	memqlengine "github.com/MemQL/Engine/component/memql"
)

// passkeyAuthority is what removes a passkey: the engine, which ends what was opened with it
// in the same write (component/memql, passkey_removal.go).
type passkeyAuthority interface {
	RemovePasskey(ctx context.Context, in memqlengine.PasskeyRemoval) (memqlengine.PasskeyRemoved, error)
}

// RemovePasskey removes a passkey. A refusal is a memqlengine.BuiltinRefusal. With any other
// error nothing was changed, and whoever asked tries again.
func (s *Store) RemovePasskey(ctx context.Context, in memqlengine.PasskeyRemoval) (memqlengine.PasskeyRemoved, error) {
	engine, ok := s.Engine.(passkeyAuthority)
	if !ok {
		return memqlengine.PasskeyRemoved{}, errors.New("identity.store: this node has no engine to remove a passkey with")
	}
	return engine.RemovePasskey(ctx, in)
}
