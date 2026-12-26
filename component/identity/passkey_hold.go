package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// passkey_hold.go -- what a passkey opens is written only while the passkey stands.
//
// Somebody touches a passkey, and a code, a ticket, an approval or a session is written for
// it a moment later. In between the passkey may be removed (component/memql,
// passkey_removal.go), here or at another node. So whatever names one is held to the row of
// the passkey as it is read for the write: it is stored before the removal, which finds it
// and ends it, or it is refused.

const identityConcept = "v1:identity:identity"

// letIn runs a statement that lets somebody in, as AsRead, with what identityId names: a
// passkey, another way in, or nothing.
func (s *Store) letIn(ctx context.Context, identityId, statement string) error {
	return s.AsRead(ctx, func(ctx context.Context) error {
		return s.WhilePasskeyStands(ctx, identityId, func(ctx context.Context) error {
			_, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ctx), statement)
			return err
		})
	})
}

// WhilePasskeyStands writes for the passkey that identityId names, if it names one. A passkey
// that was removed answers ErrAccessEnded, and one that could not be read an error of its own.
//
// A use of the passkey at the same moment is a new version of its row too, and no reason to
// refuse: the row is read again, and the write goes on while the passkey is there.
func (s *Store) WhilePasskeyStands(ctx context.Context, identityId string, write func(context.Context) error) error {
	if strings.TrimSpace(identityId) == "" {
		return write(ctx)
	}
	var err error
	for held := (time.Time{}); ; {
		nodes, unread := s.executeAndExtractInternal(memqlengine.ContextWithFreshRead(ctx), `query passkeyById(identityId: `+dslJSONString(identityId)+`)`)
		if unread != nil {
			return fmt.Errorf("identity.store: the passkey could not be read: %w", unread)
		}
		if len(nodes) == 0 {
			return write(ctx)
		}
		if !newFieldGetter(nodes[0]).boolField("active") {
			return ErrAccessEnded
		}
		version := rowVersion(nodes[0])
		if version.IsZero() {
			return errors.New("identity.store: the passkey's row carries no version to fence on")
		}
		if version.Equal(held) {
			return err // something else that the write is held to has changed
		}
		held = version
		err = write(memqlengine.ContextWithRowVersionFence(ctx, identityConcept, identityId, version))
		if !memqlengine.IsRowVersionChanged(err) && !errors.Is(err, ErrApprovalRequestMoved) {
			return err
		}
	}
}
