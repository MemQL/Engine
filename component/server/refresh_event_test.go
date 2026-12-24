package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
)

// timeToWrite is an activity log that notes how long an event may take.
type timeToWrite time.Duration

func (left *timeToWrite) WriteAuditEvent(ctx context.Context, _ identity.AuditEvent) error {
	until, _ := ctx.Deadline()
	*left = timeToWrite(time.Until(until))
	return nil
}

// A refresh gives new tokens, and a copy of the replaced one is known by its event. The
// answer waits for that event, longer than this server allows for an answer, so no new
// tokens go out while it is on its way. Whoever gives an answer more time has to give
// that event more, too.
func TestTheEventOfARefreshHasLongerThanItsAnswer(t *testing.T) {
	var left timeToWrite
	(&identity.SlogAuditLogger{Activity: &left}).Log(t.Context(), identity.AuditEvent{
		Stream: identity.StreamActivity, Action: "session_refreshed", RetiredHash: "a digest",
	})
	require.Greater(t, time.Duration(left), defaultConfig().writeTimeout)
}
