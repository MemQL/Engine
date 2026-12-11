package memql

import (
	"fmt"
	"strings"
)

// SOME ROWS NEVER CHANGE HANDS, WHOEVER WRITES.
//
// A row of these concepts is one person's own credential, or the engine's
// record about it. Each declares the owned row tier over `ownerUserId`, and
// that field is what decides whose credential it is: a credential is resolved
// under its owner's actor, so only its owner's work runs with it. The value is
// stamped once, from the actor who added the credential, and no builtin takes
// it as an argument.
//
// That is not enough, and this file is why. @serverWritten and a credential's
// own rule ask only for internal origin, and a row tier's cluster-owner arm
// admits a cluster owner, so a raw write naming only `ownerUserId` would pass
// every check the row has. An ownership transfer makes exactly that write for
// every owned concept. Without this guard a cluster owner could take a
// developer's credential by naming it, and an ordinary offboarding would hand
// a leaver's credentials to their heir, still active, for the heir to work as
// the person who left.
//
// THE RULE: on a stored row of a concept listed below, the owner field does
// not change, for any writer. Not for a cluster owner, not under internal
// origin, not for server code. Nobody has a reason to move one: a credential
// is removed or revoked, and its new owner adds or connects their own.
//
// KEYED ON A CHANGE. A read-merge carries the field through every ordinary
// write unchanged, and a write that names the same owner again is not a
// change. A write that names no owner at all is not judged.
//
// WHAT IT COSTS. Work handed to somebody else does not run under the access of
// the person who left: it fails until its new owner selects a credential of
// their own. That is the decision, not a side effect of it.
//
// An ownership transfer does not rely on this refusal: it skips every concept
// here, so an offboarding completes (a concept it did not skip would fail a
// whole-user transfer partway). This is what holds the rule for every other
// writer, present and future.

// ownerHeldField is the owner field of every concept below.
const ownerHeldField = "ownerUserId"

// conceptPlatformSourceConnection is a person's selection from their own
// source access.
const conceptPlatformSourceConnection = "v1:platform:sourceConnection"

// ownerHeld lists the concepts whose stored owner no writer may change, with
// what the refusal says about each.
var ownerHeld = map[string]string{
	conceptPlatformSourceConnection: "a source connection's owner never changes. It is a selection one person " +
		"made from their own source access and stays beside it. Its new owner connects their own",
}

// guardOwnerHeld refuses a write that would change who owns a stored row of a
// concept on ownerHeld. prior is the stored payload and incoming the write's
// own, before the two are merged.
func guardOwnerHeld(conceptName string, prior, incoming map[string]any) error {
	why, held := ownerHeld[conceptName]
	if !held {
		return nil
	}
	named, writes := incoming[ownerHeldField]
	if !writes {
		return nil
	}
	was := BareShortId(strings.TrimSpace(stringFromAny(prior[ownerHeldField])))
	now := BareShortId(strings.TrimSpace(stringFromAny(named)))
	if was == now {
		return nil
	}
	return fmt.Errorf("%s: %s", conceptName, why)
}
