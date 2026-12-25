package memql

// unread_rights.go -- a right that could not be read is not one that is missing.
//
// What somebody may do is read: their role, what was granted to them or to a group of
// theirs, the accounts they are in. Where a read fails, nobody holds what it could have taken
// from them (auth.CapableFor), and the failure is noted for whoever asks (auth.ReadFailures).
// The gates refuse for it, and what they refuse is not carried out. "Not allowed" would be a
// statement about the caller that nobody checked, though. So they are told what a caller over
// HTTP is told while nobody can check their session: to try again.

import (
	"context"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity/verifier"
)

// refusedOrUnread is what a refused query is answered with, given what failed of the reads
// of its caller's rights. PermissionDenied is the refusal for a right, the gate's, the
// engine's or a builtin's own, and becomes Unavailable where one failed. Every other code
// stays as it is, because no right lifts it, and so does what asks for the person's own
// session: that goes by the credential that the call came with. What a logic or a builtin did
// before it was refused may stand, as with any refusal.
//
// The log line has what was refused and what could not be read. Whoever has left is not told
// to try again: it is their leaving that ended the read.
func refusedOrUnread(ctx context.Context, rights *auth.ReadFailures, refused error) error {
	refusal, ok := refused.(*structuredQueryError)
	failed := rights.Err()
	if failed == nil || !ok || refusal.code != codes.PermissionDenied || refusal.metadata["code"] == auth.PersonSessionRequired {
		return refused
	}
	unread := &verifier.StandingUnavailableError{Err: fmt.Errorf("%s: %w", refusal.message, failed)}
	code, sentence := rotateStandingError(unread)
	if gone, left := callerGoneCode(ctx); left {
		return &structuredQueryError{code: gone, message: sentence, cause: unread}
	}
	return &structuredQueryError{
		code:     status.Code(verifier.StandingStatus(unread)),
		message:  sentence,
		metadata: map[string]string{"code": code},
		cause:    unread,
	}
}
