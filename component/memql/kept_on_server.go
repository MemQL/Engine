package memql

// WHAT THE SERVER KEEPS FOR ITSELF. Some fields of a row are there for what the server does with
// them. They leave it with no row, whoever reads it: not with a read, the answer to a write, or
// the event of a change, nor with that to an automation that people write. What of them somebody may know, a call of its own tells whom it names:
// the list before somebody is taken off the team, the list of those who were, and the log.
//
// A question about such a field tells as much as an answer that holds it. So a client's read
// whose condition or order goes by one finds no row of the kind, as for the name of a row's
// maker (rowauthz_maker.go).

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

var keptOnServer = map[string][]string{
	conceptIdentityUser:            {"broughtInBy", "leavesAt", "removedAt", "removedBy", "removedByPlace", "removedPlace", "removedRoles", "removedPermissions", "erasedAt"},
	conceptIdentityGroupMembership: {"removedAt", "removedBy"},
}

// KeptOnServer is the fields of a kind that the server keeps for itself.
func KeptOnServer(concept string) []string { return slices.Clone(keptOnServer[concept]) }

// toldWhatIsKept reports whether this reader is told those fields of the kind: only the server is.
func toldWhatIsKept(ctx context.Context, concept string) bool {
	return len(keptOnServer[concept]) == 0 || auth.OriginFromContext(ctx).IsInternal()
}

// withoutWhatIsKept is a row without those fields, for whoever is not told them.
func withoutWhatIsKept(ctx context.Context, node memorynodes.MemoryNode) memorynodes.MemoryNode {
	if toldWhatIsKept(ctx, node.Concept) || len(node.Payload) == 0 {
		return node
	}
	var row map[string]json.RawMessage
	if json.Unmarshal(node.Payload, &row) != nil {
		node.Payload = json.RawMessage(`{}`)
		return node
	}
	held := len(row)
	for _, field := range keptOnServer[node.Concept] {
		delete(row, field)
	}
	if len(row) != held {
		node.Payload, _ = json.Marshal(row)
	}
	return node
}

// WithoutWhatIsKept takes those fields out of the event of a change to a row of the kind. It
// changes payload, which is the copy for one client.
func WithoutWhatIsKept(concept string, payload map[string]any) {
	row, _ := payload["payload"].(map[string]any)
	for _, field := range keptOnServer[concept] {
		delete(payload, field)
		delete(row, field)
	}
}

type asksWhatIsKeptKey struct{}

// contextAsking marks a read whose condition or order goes by what its reader may not be told:
// who made a row, or what the server keeps.
func contextAsking(ctx context.Context, by interface {
	goesByWhoMade() bool
	goesByWhatIsKept() bool
}) context.Context {
	if by.goesByWhoMade() {
		ctx = contextAskingWhoMade(ctx)
	}
	if by.goesByWhatIsKept() {
		ctx = context.WithValue(ctx, asksWhatIsKeptKey{}, true)
	}
	return ctx
}

func asksWhatIsKept(ctx context.Context) bool {
	asks, _ := ctx.Value(asksWhatIsKeptKey{}).(bool)
	return asks
}

// goesByWhatIsKept reports whether the condition names such a field. The name of a field is part
// of the text that the database is given, and a value never is.
func (c compiledExpression) goesByWhatIsKept() bool {
	for _, fields := range keptOnServer {
		if slices.ContainsFunc(fields, func(field string) bool { return strings.Contains(c.sql, field) }) {
			return true
		}
	}
	return false
}

// goesByWhatIsKept reports whether the order goes by such a field.
func (c *compiledSort) goesByWhatIsKept() bool {
	return c != nil && slices.ContainsFunc(c.fields, func(field compiledSortField) bool {
		if len(field.payloadPath) == 0 {
			return false
		}
		for _, fields := range keptOnServer {
			if slices.Contains(fields, field.payloadPath[0]) {
				return true
			}
		}
		return false
	})
}
