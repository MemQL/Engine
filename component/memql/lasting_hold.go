package memql

// lasting_hold.go -- WHAT LETS SOMEBODY IN WITHOUT THEIR SIGN-IN IS STORED ONLY WHILE THAT
// SIGN-IN STANDS.
//
// A key of theirs (v1:identity:identity) and a link for a passkey are made by somebody who came
// with a credential, and that was asked about (authority_changes.go). At that very moment all by
// which they are the person may end (UseRecoveryKey). What is stored for them after that nobody
// ends any more, so whoever has an open session of theirs would keep a way in.
//
// So the write is held to their own row, which every such end changes. The row is read first,
// then the credential is asked about, and the key is stored while the row is as it was read
// (ContextWithRowVersionFence): before the end, which finds it then, or not at all. Where the
// row changed meanwhile, all of it is done again (writeHeld). They are refused then, or it was
// only their name.
//
// It goes by who came with the request, also where the server writes in its own name. What they
// make for somebody else lets nobody in as them, and is not held.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
)

// makerOfWhatLasts is who came with the credential of a write that stores a key or a link for
// themselves, by the id of their row, and nobody for any other write.
func makerOfWhatLasts(ctx context.Context, mutation MutationNode) string {
	person, asks := auth.CredentialOf(ctx)
	concept := strings.TrimSpace(mutation.Concept)
	if asks == nil || concept != conceptIdentityIdentity && concept != conceptIdentityEnrolmentToken {
		return ""
	}
	var row map[string]any
	if json.Unmarshal([]byte(mutation.PayloadRaw), &row) != nil || BareShortId(stringFromAny(row["userId"])) != person {
		return ""
	}
	return conceptIdentityUser + ":" + person
}

// heldToMaker is the context for one try of such a write.
func (e *MemQLEngine) heldToMaker(ctx context.Context, maker string, mutation MutationNode) (context.Context, error) {
	held, err := e.fenceWriteTarget(ctx, conceptIdentityUser, maker)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", mutation.Concept, unreadRefusal(ctx, CodeAccountAccessUnavailable, "whether whoever asks is still signed in", err))
	}
	// What a client writes itself is asked about next (refuseAuthorityWrite). What the server
	// stores for somebody, or an operation of theirs, was asked about before the row was read.
	_, before := ctx.Value(callersQuestionKey{}).(func() error)
	if before || auth.OriginFromContext(ctx).IsInternal() {
		_, asks := auth.CredentialOf(ctx)
		if err := asks(); err != nil {
			return nil, fmt.Errorf("%s: %w", mutation.Concept, err)
		}
	}
	return held, nil
}
