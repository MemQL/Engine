package memql

import "context"

// BuiltinRefusal is a builtin's answer that it does not do what it was asked:
// the call names something that is not there, or that is not the caller's to act
// on. The caller is told Status and Code, and the node's log has the answer as a
// refusal. Any other error a builtin returns is the node's own failure.
//
// The engine answers a mutation with it as well, where a rule of a row is one its
// caller can do something about (last_owner_deletion_validation.go,
// account_authority_store.go, server_written.go, organization_ownership.go,
// client_boundary.go, primary_viewer.go).
//
// Its text is "<code>: <sentence>": the code leads, as in every typed refusal of
// a builtin.
type BuiltinRefusal struct {
	// Status is the canonical gRPC code, by number: the engine knows no
	// transport. It is InvalidArgument, FailedPrecondition, PermissionDenied or
	// NotFound. With another, an assistant's call has failed and was not refused.
	Status int32
	// Code is the identifier a client keys its own words on, so it stays the
	// same when the sentence is reworded. The caller is told it, so it is
	// written in the source and holds nothing of the call or of a row.
	Code string
	// Sentence says why. It is for the node's log.
	Sentence string
}

func (r *BuiltinRefusal) Error() string { return r.Code + ": " + r.Sentence }

// unreadRefusal answers whoever asks for something that goes by a read that failed: what could
// not be read, and to try again. Whoever has ended their call is told that they did.
func unreadRefusal(caller context.Context, code, what string, why error) error {
	if caller.Err() != nil {
		return why
	}
	return &BuiltinRefusal{
		Status:   14, // Unavailable
		Code:     code,
		Sentence: what + " could not be read just now; try again: " + why.Error(),
	}
}
