package app

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// noGrants fails, while it is set, whatever is asked about what was granted to people.
type noGrants struct{ atomic.Bool }

func (r *noGrants) BeforeQuery(ctx context.Context, q *bun.QueryEvent) context.Context {
	if r.Load() && strings.Contains(q.Query, "'v1:rbac:grant'") {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		return gone
	}
	return ctx
}

func (*noGrants) AfterQuery(context.Context, *bun.QueryEvent) {}

// A RIGHT THAT NOBODY CAN READ JUST NOW IS NOT ONE THAT IS MISSING, over either route. A
// writer gives people another name only where they were granted it, and is told that they may
// not until then. While nobody can read what they were granted, they are told to try again,
// as when their session cannot be checked, and nothing is stored.
func TestARightThatCannotBeReadIsNoRefusal(t *testing.T) {
	unread := &noGrants{}
	n := startRuleNode(t, func(a *App) { a.BunDB().AddQueryHook(unread) })
	rename := fmt.Sprintf(`builtin setUserDisplayName(userId: %s, displayName: "Renamed")`, langparser.QuoteString(n.reader.user))
	before := n.stored(t, personKind)
	for _, got := range n.writer.everyRoute(t, rename) {
		refusedWith(t, got, "PermissionDenied", memqlengine.CodeCapabilityNotHeld, got.route)
	}

	ok, reply := decided(t, n.owner.overTheStream(t, fmt.Sprintf(
		`builtin grantSet(subjectKind: "user", subjectId: %s, verb: "update", resourceType: "principal", effect: "allow")`, langparser.QuoteString(n.writer.user))))
	require.True(t, ok, reply)
	unread.Store(true)
	told := n.writer.everyRoute(t, rename)
	unread.Store(false)
	for _, got := range told {
		assert.Contains(t, got.text, "Unavailable", got.route)
		assert.Contains(t, got.text, "session_check_unavailable", got.route)
		assert.Contains(t, got.refused, "requires the update on principal capability", "%s: what the log says", got.route)
	}
	assert.Equal(t, before, n.stored(t, personKind), "what is stored")

	for _, got := range n.writer.everyRoute(t, rename) {
		assert.Empty(t, got.refused, "%s, once it can be read", got.route)
	}
}
