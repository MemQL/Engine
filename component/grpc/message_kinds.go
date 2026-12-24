package memql

import (
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

// message_kinds.go -- what each message of a client is for.
//
// Two things go by it, so that they agree on what is restricted: badgeGate, which keeps a
// restricted message from a badge and from a role test, and handleMessage, which asks
// everybody else whether their credential still stands before it hands one on
// (stream_standing.go).
//
// A message that is added to the protocol is named here. TestEveryMessageOfAClientSaysWhatItIsFor
// fails until it is, and until then it counts as restricted.

type messageKind int

const (
	// messageUnnamed has no place in messageKindOf. An envelope that carries nothing is one,
	// and so is a message of a newer client that this node does not know.
	messageUnnamed messageKind = iota
	// messageControl runs the stream itself. A client needs it whatever its credential may
	// do: to go on with another one, to give up a request, to end a subscription.
	messageControl
	// messageOpen reads, or runs a statement. The engine judges a statement by itself, and
	// asks about the credential where one changes who may do what
	// (component/memql/authority_changes.go).
	messageOpen
	// messageRestricted changes something that is still there when the stream is over.
	messageRestricted
)

// restricted is what the message is for, or what it is taken for while nobody has said.
func (k messageKind) restricted() bool {
	return k == messageRestricted || k == messageUnnamed
}

// messageKindOf says what the message in an envelope is for.
func messageKindOf(envelope *memqlv1.MemqlClientMessage) messageKind {
	switch envelope.GetPayload().(type) {
	case *memqlv1.MemqlClientMessage_ClientHello,
		*memqlv1.MemqlClientMessage_Ack,
		*memqlv1.MemqlClientMessage_CancelRequest,
		*memqlv1.MemqlClientMessage_Unsubscribe,
		*memqlv1.MemqlClientMessage_RotateAuth:
		return messageControl

	case *memqlv1.MemqlClientMessage_ExecuteQuery,
		*memqlv1.MemqlClientMessage_Subscribe,
		*memqlv1.MemqlClientMessage_ConceptsList,
		*memqlv1.MemqlClientMessage_ConceptsSubscribe,
		*memqlv1.MemqlClientMessage_DslSpec,
		*memqlv1.MemqlClientMessage_MyAccess:
		return messageOpen

	case *memqlv1.MemqlClientMessage_CreateBadge,
		*memqlv1.MemqlClientMessage_RevokeBadge,
		*memqlv1.MemqlClientMessage_RevokeCurrentSession,
		*memqlv1.MemqlClientMessage_RevokeAllSessions,
		*memqlv1.MemqlClientMessage_RevokeSession,
		// Sign-in policy is here for the same reason the credentials are: it changes how
		// the ACCOUNT can be entered from now on. A walked-away terminal must not be able
		// to turn the owner's sign-in links off.
		*memqlv1.MemqlClientMessage_SetSignInPolicy,
		// Account credentials (memql#3322). A mint hands back a long-lived bearer --
		// exactly the thing a walked-away terminal must not be able to leave behind --
		// and its revoke sits beside it so a borrowed grant cannot quietly dismantle the
		// operator's issued set either.
		*memqlv1.MemqlClientMessage_CreateAccountToken,
		*memqlv1.MemqlClientMessage_RevokeAccountToken,
		// Node maintenance (memql#1270) drains this node: cluster-state management.
		*memqlv1.MemqlClientMessage_NodeMaintenance,
		// Identity administration (memql#3324): a person's role, a suspension, a revoked
		// credential. A walked-away terminal must not be able to promote its holder to
		// owner.
		*memqlv1.MemqlClientMessage_IdentityAdmin:
		return messageRestricted
	}
	return messageUnnamed
}
