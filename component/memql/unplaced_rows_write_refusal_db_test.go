package memql

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
)

// UnplacedRowWriteRefusal is the rule for rows with no account asked before a
// write (unplaced_rows_write.go). A caller that must know before it writes
// asks it: a transfer of a leaver's rows leaves a row it refuses, listed,
// rather than writing it. So it must be the write's own answer: a question
// that said nil where the write refuses would stop the transfer at that row
// again, and one that refused where the write accepts would leave a row the
// transfer could have moved.
//
// The cast is unplacedWritesCast's, with the rule in force for bins. The
// write each answer is held to is such a transfer's: a raw insert naming only
// the owner field, under internal origin, in the name of the person running
// the transfer.
func TestUnplacedRowWriteRefusalIsWhatTheWriteReturns(t *testing.T) {
	e, vt := unplacedWritesCast(t)
	old, fresh := vt.Add(-time.Hour), vt.Add(time.Minute)
	own2 := func() context.Context { return ownSession(t, e, "own2", auth.RoleOwner) }
	transferWrite := func(ctx context.Context, id string) error {
		return writeOn(e, auth.ContextWithInternalOrigin(ctx), rawInsertOf(t, catalogBin, id, map[string]any{"ownerUserId": "dev"}))
	}

	for i, tc := range []struct {
		name string
		ctx  func() context.Context
		at   time.Time
		want error
	}{
		{"own2, an owner-role person who is not the primary owner, on a leftover", own2, old, ErrUnplacedRowRefused},
		{"own2 on a row the job has not judged", own2, fresh, nil},
		{"primary-owner, the primary owner, on a leftover", func() context.Context { return ownSession(t, e, "primary-owner", auth.RoleOwner) }, old, nil},
		{"the operator credential on a leftover", unplacedWriteOperatorContext, old, nil},
		{"member, whom the leftover names as its owner", func() context.Context { return ownSession(t, e, "member", auth.Role("viewer")) }, old, nil},
	} {
		id := fmt.Sprintf("bin-asked-%d", i)
		unplacedWriteBin(t, e, id, tc.at)
		before := unplacedWriteNewest(t, e, catalogBin, id)

		asked := e.UnplacedRowWriteRefusal(tc.ctx(), catalogBin, id)
		requireUnplacedWriteLeftNoVersion(t, e, before, tc.name+": asking wrote a version")
		written := transferWrite(tc.ctx(), id)
		if tc.want != nil {
			require.ErrorIs(t, asked, tc.want, tc.name)
			require.ErrorIs(t, written, tc.want, "%s: the question refused and the write did not", tc.name)
			requireUnplacedWriteLeftNoVersion(t, e, before, tc.name)
			continue
		}
		require.NoError(t, asked, tc.name)
		require.NoError(t, written, "%s: the question answered nil and the write was refused", tc.name)
		require.Equal(t, "dev", BareShortId(fmt.Sprint(storedVersionOf(t, e, catalogBin, id)["ownerUserId"])), tc.name)
	}

	// Nothing to judge: a row that is not stored, and a kind the rule does not
	// cover. Both answer nil, as the write's own read and the rule would.
	require.NoError(t, e.UnplacedRowWriteRefusal(own2(), catalogBin, "bin-never-written"))
	require.NoError(t, e.UnplacedRowWriteRefusal(own2(), catalogBoard, "board-never-written"))
}
