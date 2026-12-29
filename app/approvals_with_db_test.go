package app

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/memql"
)

// approvals_with_db_test.go -- what runs with an approval (Approvals.With), and that
// nothing else does: over a whole API node whose app asks, and runs its builtins behind
// the door.

// approvingNode is that node, with a person, their assistant and the app's approvals.
// another is a second app's.
type approvingNode struct {
	*notesNode
	*askingNode
	own     string // the token of the assistant
	another *Approvals
}

func newApprovingNode(t *testing.T, also ...func(*Wiring)) *approvingNode {
	t.Helper()
	n := &approvingNode{notesNode: startNotesNode(t, also...)}
	t.Setenv("MEMQL_IDENTITY_BASE_URL", exampleSignIn)
	n.of(t, "developer", "s1")
	n.askingNode = &askingNode{doorNode: n.notesNode.doorNode}
	var err error
	n.approvals, err = (&Wiring{app: n.notesNode.app, name: noteApp}).Approvals()
	require.NoError(t, err)
	n.another, err = (&Wiring{app: n.notesNode.app, name: "another"}).Approvals()
	require.NoError(t, err)
	return n
}

// of has the assistant be the one of a new person of this role, on a session of theirs.
func (n *approvingNode) of(t *testing.T, role, session string) {
	t.Helper()
	n.notesNode.user = n.notesPerson(t, role)
	n.give(t, n.notesNode.user, home())
	n.notesNode.connect(t, session, n.notesNode.user)
	n.own = n.notesNode.token(t, func(in *identity.AssistantIssueInput) {
		in.SessionId, in.Account, in.AccountName = session, home(), home()
	})
}

// at has the app do something with a request that came in at the door.
func (n *approvingNode) at(t *testing.T, token string, does func(*http.Request)) {
	t.Helper()
	_, err := n.atTheDoor(t, token, func(r *http.Request) (QueryResult, error) { does(r); return QueryResult{}, nil })
	require.NoError(t, err)
}

// asked is a request of the assistant, which its person approved.
func (n *approvingNode) approved(t *testing.T) (asked PendingApproval) {
	t.Helper()
	n.at(t, n.own, func(r *http.Request) {
		var err error
		asked, err = n.approvals.Ask(r, lending())
		require.NoError(t, err)
	})
	n.approve(t, asked.ID, n.notesNode.user)
	return asked
}

// runsWith is the approval that a builtin sees that runs for r.
func (n *approvingNode) runsWith(t *testing.T, r *http.Request) string {
	t.Helper()
	got, err := n.calls.Run(r, "whoAsks", nil, "")
	require.NoError(t, err)
	require.Len(t, got.Rows[0]["assistant"], 4, "whoever answers with its caller says nothing of an approval")
	approval, _ := got.Rows[0]["approval"].(string)
	return approval
}

// A CHANGE RUNS WITH THE APPROVAL IT WAS GIVEN, and only after Take gave it. The builtin
// sees which one it is, and so does one that it calls. Before, for something else, for
// another connection's request and for another app there is none.
func TestAnApprovedChangeRunsWithItsApproval(t *testing.T) {
	bothWays(t, anApprovedChangeRunsWithItsApproval)
}

func anApprovedChangeRunsWithItsApproval(t *testing.T) {
	n := newApprovingNode(t)
	asked := n.approved(t)
	row := memql.BareShortId(n.row(t, asked.ID).ID)

	n.at(t, n.own, func(r *http.Request) {
		require.Empty(t, n.runsWith(t, r))
		require.Empty(t, n.runsWith(t, n.approvals.With(r, asked.ID)), "nobody took the approval yet")
		state, err := n.approvals.Take(r, asked.ID, anotherDigest)
		require.NoError(t, err)
		require.Equal(t, ApprovalEnded, state)
		require.Empty(t, n.runsWith(t, n.approvals.With(r, asked.ID)), "it was not given out")

		state, err = n.approvals.Take(r, asked.ID, aDigest)
		require.NoError(t, err)
		require.Equal(t, ApprovalApproved, state)
		require.Empty(t, n.runsWith(t, r), "the request itself has none")
		marked := n.approvals.With(r, asked.ID)
		require.Equal(t, row, n.runsWith(t, marked))
		ctx, cancel := context.WithTimeout(marked.Context(), 20*time.Second)
		defer cancel()
		require.Equal(t, row, n.runsWith(t, marked.WithContext(ctx)), "a copy with less time")

		nested := ""
		app := n.plugin(t)
		app.acts = func(ctx context.Context) error {
			found, err := app.engine.Execute(ctx, "builtin whoAsks()")
			if err == nil {
				nested, _ = memql.MaterializeRows(found)[0]["approval"].(string)
			}
			return err
		}
		_, err = n.calls.Run(marked, "acts", nil, "")
		require.NoError(t, err)
		require.Equal(t, row, nested, "what the builtin calls")

		for name, with := range map[string]*http.Request{
			"another app":                       n.another.With(r, asked.ID),
			"an id that nobody has":             n.approvals.With(r, "nobodys"),
			"no id":                             n.approvals.With(r, ""),
			"the id of the row":                 n.approvals.With(r, row),
			"an unknown id over the right one":  n.approvals.With(marked, "nobodys"),
			"what an app writes on its context": r.WithContext(metadata.AppendToOutgoingContext(r.Context(), "memql-approval", row)),
		} {
			require.Empty(t, n.runsWith(t, with), name)
		}
	})

	// Later requests of the same connection have it, for its time. Those of another one do
	// not.
	n.at(t, n.own, func(r *http.Request) { require.Equal(t, row, n.runsWith(t, n.approvals.With(r, asked.ID))) })
	n.notesNode.connect(t, "s2", n.notesNode.user)
	other := n.notesNode.token(t, func(in *identity.AssistantIssueInput) {
		in.SessionId, in.Account, in.AccountName = "s2", home(), home()
	})
	n.at(t, other, func(r *http.Request) { require.Empty(t, n.runsWith(t, n.approvals.With(r, asked.ID))) })
}

// A change that starts right after an approval was taken in its request's last second runs
// with it. The approval is used up by then, and the person was told that it is done.
func TestAnApprovalOfTheLastSecondStillCounts(t *testing.T) {
	bothWays(t, anApprovalOfTheLastSecondStillCounts)
}

func anApprovalOfTheLastSecondStillCounts(t *testing.T) {
	n := newApprovingNode(t)
	asked := n.approved(t)
	_, err := n.askingNode.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{expiresAt}', to_jsonb(?::text)) WHERE concept = 'v1:identity:approvalRequest' AND payload->>'requestHash' = ?`,
		time.Now().Add(1500*time.Millisecond).UTC().Format(time.RFC3339Nano), identity.HashSessionToken(asked.ID))
	require.NoError(t, err)
	row := n.row(t, asked.ID)
	n.at(t, n.own, func(r *http.Request) {
		state, err := n.approvals.Take(r, asked.ID, aDigest)
		require.NoError(t, err)
		require.Equal(t, ApprovalApproved, state)
	})
	time.Sleep(time.Until(row.ExpiresAt) + 10*time.Millisecond)
	n.at(t, n.own, func(r *http.Request) {
		require.Equal(t, memql.BareShortId(row.ID), n.runsWith(t, n.approvals.With(r, asked.ID)))
		for key, given := range n.notesNode.app.approvalsTaken.taken {
			require.Equal(t, row.ExpiresAt.Add(time.Minute), given.until, "%v", key)
		}
	})
}

// An approval that is given out marks nothing once its time is over, and the node keeps
// none that is.
func TestAnApprovalIsNotKeptForGood(t *testing.T) {
	kept := &givenOut{}
	who := Assistant{UserID: "u1", SessionID: "s1", Account: "a1"}
	now := time.Now()
	kept.keep("system:app:notices", "one", takenApproval{row: "q1", by: who, until: now.Add(time.Minute)}, now)
	kept.keep("system:app:notices", "two", takenApproval{row: "q2", by: who, until: now.Add(time.Hour)}, now)
	require.Equal(t, "q1", kept.of("system:app:notices", "one", who, now))
	require.Empty(t, kept.of("system:app:notices", "one", who, now.Add(time.Minute)))
	for name, other := range map[string]Assistant{
		"another person":  {UserID: "u2", SessionID: "s1", Account: "a1"},
		"another session": {UserID: "u1", SessionID: "s2", Account: "a1"},
		"another account": {UserID: "u1", SessionID: "s1", Account: "a2"},
	} {
		require.Empty(t, kept.of("system:app:notices", "one", other, now), name)
	}
	require.Empty(t, kept.of("system:app:another", "one", who, now))

	kept.keep("system:app:notices", "three", takenApproval{row: "q3", by: who, until: now.Add(time.Hour)}, now.Add(2*time.Minute))
	require.Len(t, kept.taken, 2, "one that is over is still kept")
}

// AN APPROVAL IS NOT USED UP WHILE NOBODY CAN READ WHAT ITS PERSON MAY DO. The change it is for
// would be refused then, and they would have touched their passkey for nothing. The app is told
// that it could not be read, however often it asks, and the approval is there for the next try.
// Where it cannot be read once the approval is taken, the change does not run, and runs with the
// same approval later.
func TestAnApprovalWaitsWhileNobodyCanReadWhatItsPersonMayDo(t *testing.T) {
	bothWays(t, anApprovalWaitsWhileNobodyCanReadWhatItsPersonMayDo)
}

func anApprovalWaitsWhileNobodyCanReadWhatItsPersonMayDo(t *testing.T) {
	unread := &unreadable{}
	n := newApprovingNode(t, func(w *Wiring) { w.app.BunDB().AddQueryHook(unread) })
	rights, whose := "'v1:rbac:grant'", map[string][]string{
		// Their list says more of whom they may manage, so more is read for it.
		"developer": {"'v1:rbac:grant'", "'v1:identity:groupMembership'", "'v1:identity:invitation'", "'v1:identity:group'"},
		"user":      {"'v1:rbac:grant'", "'v1:identity:groupMembership'"},
		"viewer":    {"'v1:rbac:grant'", "'v1:identity:groupMembership'"},
	}
	if auth.PlacesDecide() {
		rights, whose = "'v1:rbac:tick'", map[string][]string{"user": {"'v1:rbac:tick'"}, "viewer": {"'v1:rbac:tick'"}}
	}
	for role, reads := range whose {
		n.of(t, role, "of-the-"+role)
		asked := n.approved(t)
		row := memql.BareShortId(n.row(t, asked.ID).ID)
		n.at(t, n.own, func(r *http.Request) {
			for _, rows := range reads {
				unread.Store(&rows)
				for range 2 {
					state, err := n.approvals.Take(r, asked.ID, aDigest)
					assert.Error(t, err, "%s, %s", role, rows)
					assert.Empty(t, state, "%s, %s", role, rows)
				}
				unread.Store(nil)
				assert.Equal(t, identity.ApprovalGiven, n.row(t, asked.ID).State, "%s, %s: what is kept of the request", role, rows)
				assert.Empty(t, n.runsWith(t, n.approvals.With(r, asked.ID)), "%s, %s: it was not given out", role, rows)
			}

			state, err := n.approvals.Take(r, asked.ID, aDigest)
			require.NoError(t, err, role)
			require.Equal(t, ApprovalApproved, state, role)
			marked := n.approvals.With(r, asked.ID)
			unread.Store(&rights)
			_, err = n.calls.Run(marked, "whoAsks", nil, "")
			unread.Store(nil)
			var refused *QueryRefusal
			require.ErrorAs(t, err, &refused, role)
			require.Equal(t, http.StatusServiceUnavailable, refused.Status, role)
			require.Equal(t, row, n.runsWith(t, marked), role)
		})
	}
}

// AN APPROVAL IS NOT GIVEN OUT ONCE ITS TIME IS OVER, however long the questions took that come
// before. Here the time runs out during the last one.
func TestAnApprovalWhoseTimeRunsOutMeanwhileIsNotGivenOut(t *testing.T) {
	n := newApprovingNode(t)
	asked := n.approved(t)
	var read *identity.ApprovalRequestRow
	state, given, err := n.approvals.take(t.Context(), asked.ID, aDigest, func(row *identity.ApprovalRequestRow) bool {
		read = row
		return true
	}, func() error {
		read.ExpiresAt = time.Now()
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, ApprovalEnded, state)
	require.Nil(t, given)
	require.Equal(t, identity.ApprovalGiven, n.row(t, asked.ID).State, "what is kept of the request")
}

// A request that did not come in at the door is given back as it is.
func TestWithNeedsADoorRequest(t *testing.T) {
	a := &Approvals{app: &App{}, actor: "system:app:notices"}
	r, err := http.NewRequest(http.MethodPost, exampleDoor, nil)
	require.NoError(t, err)
	require.Same(t, r, a.With(r, "x"))
}
