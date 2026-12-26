package groups

// audit.go -- the trail (epic memql#5165).
//
// Five actions on v1:identity:auditEvent, the DECISIONS log: creating,
// editing and archiving a group, and placing or removing a person. Every one
// decides who reaches a client's work, which is exactly what
// that log is for -- as opposed to v1:identity:authActivity, which records
// routine mechanics two orders of magnitude more numerous.
//
// # Not everybody is placed by hand
//
// Somebody comes by the domain of an account, or by an invitation. An account
// begins with a group of its own that has its owner in it (ensure.go), and all its
// groups end with it. The entry names whoever sent the invitation. For the rest
// it names nobody, and its detail says that the engine did it.
//
// # The target type is the group, not the user
//
// component/identity/adminops hardcodes `targetType: "user"` whenever a target
// id is set, because every operation it serves targets a person. These do not:
// a membership is a decision ABOUT a person but TO a group, and the question an
// auditor asks of it -- "who could reach Alpha's work, and since when" -- is
// answered by walking the group. So the writes here name their own target type,
// and `group` / `groupMembership` are declared on the concept's enum.
//
// # A failed audit write does not fail the operation
//
// The row is already written by the time this runs, so returning the error
// would report a failure that did not happen and invite a retry that would
// write a second version. It is logged instead -- which is the same call
// adminops' own `finish` makes when the trail write fails after the operation.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/id"
)

// The audit target types these writes use. Both are declared on
// v1:identity:auditEvent's `targetType` enum.
const (
	auditTargetGroup      = "group"
	auditTargetMembership = "groupMembership"
)

// log records one decision.
//
// `targetId` decides the target TYPE: a membership id carries the pair, a
// group id does not, so the two are told apart by which call site is writing
// rather than by parsing the id. A caller who is nobody is the engine.
func (i *Integration) log(ctx context.Context, c caller, action, targetID string, detail map[string]any) {
	if c.userID == "" {
		detail["actor"] = "engine"
	}
	targetType := auditTargetGroup
	switch action {
	case "group_member_added", "group_member_removed":
		targetType = auditTargetMembership
	}
	i.writeAudit(ctx, c, action, targetType, targetID, detail)
}

// logPlace records that somebody came into a group of an account, or that their place there
// ended with it.
func (i *Integration) logPlace(ctx context.Context, c caller, action string, m Membership, accountID string) {
	i.log(ctx, c, action, m.ID, map[string]any{
		"groupId": m.GroupID, "userId": m.UserID, "accountId": accountRef(accountID), "origin": m.Origin,
	})
}

// accountRef is an account as an entry names it, "" for none.
func accountRef(accountID string) string {
	if accountID == "" {
		return ""
	}
	return "v1:accounts:account:" + accountID
}

func (i *Integration) writeAudit(ctx context.Context, c caller, action, targetType, targetID string, detail map[string]any) {
	if i == nil || i.store == nil || i.store.engine == nil {
		return
	}
	encoded, err := json.Marshal(detail)
	if err != nil {
		encoded = []byte("{}")
	}
	primaryEmail := ""
	if ac, ok := auth.AccessFromContext(ctx); ok && ac != nil {
		primaryEmail = ac.PrimaryEmail
	}
	query := fmt.Sprintf(
		`mutation createAuditEvent(eventId:%s, occurredAt:%s, category:%s, action:%s, actorUserId:%s, actorEmail:%s, actorRole:%s, targetType:%s, targetId:%s, outcome:%s, detail:%s)`,
		langparser.QuoteString("v1:identity:auditEvent:"+id.NewShortId()),
		langparser.QuoteString(i.now().Format(time.RFC3339Nano)),
		langparser.QuoteString("admin"),
		langparser.QuoteString(action),
		langparser.QuoteString(c.userID),
		langparser.QuoteString(primaryEmail),
		langparser.QuoteString(string(c.role)),
		langparser.QuoteString(targetType),
		langparser.QuoteString(targetID),
		langparser.QuoteString("success"),
		string(encoded))
	// Internal origin for this one write (memql#5624). This said the caller's
	// unstamped context was enough because auditEvent "is owned by
	// actorUserId"; it never was. The concept is cluster-owner-tier, and its
	// create now admits a cluster owner or server code and nobody else -- so
	// an admin managing groups wrote no trail at all. The statement is
	// composed above with every value quoted, so the stamp reaches this one
	// createAuditEvent; the actor it records is still the caller.
	if _, err := i.store.engine.Execute(auth.ContextWithInternalOrigin(ctx), query); err != nil && i.warn != nil {
		i.warn("groups: audit write failed", "action", action, "target", targetID, "error", err.Error())
	}
}
