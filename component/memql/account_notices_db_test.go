package memql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// noticeRecord is one stored account_notice row.
type noticeRecord struct {
	ID        string          `bun:"id"`
	Account   string          `bun:"account_id"`
	Kind      string          `bun:"kind"`
	Recipient string          `bun:"recipient_user_id"`
	Facts     json.RawMessage `bun:"facts"`
	TriedAt   *time.Time      `bun:"tried_at"`
	SentAt    *time.Time      `bun:"sent_at"`
	Settled   *string         `bun:"settled"`
}

func storedNotices(t *testing.T, e *MemQLEngine) []noticeRecord {
	t.Helper()
	var out []noticeRecord
	require.NoError(t, e.database().NewRaw(`SELECT id, account_id, kind, recipient_user_id, facts, tried_at, sent_at, settled
		FROM account_notice ORDER BY created_at, id`).Scan(context.Background(), &out))
	return out
}

func storedNotice(t *testing.T, e *MemQLEngine, id string) noticeRecord {
	t.Helper()
	for _, n := range storedNotices(t, e) {
		if n.ID == id {
			return n
		}
	}
	t.Fatalf("no account_notice row %q", id)
	return noticeRecord{}
}

// oweNotice stores one owed notice directly, with its own id and time, so a
// test can say which is oldest.
func oweNotice(t *testing.T, e *MemQLEngine, id, kind, recipient string, at time.Time) {
	t.Helper()
	facts, err := json.Marshal(AccountNoticeFacts{AccountName: "Client", At: at})
	require.NoError(t, err)
	_, err = e.database().ExecContext(context.Background(),
		`INSERT INTO account_notice (id, account_id, kind, recipient_user_id, facts, created_at) VALUES (?, 'client', ?, ?, ?::jsonb, ?)`,
		id, kind, recipient, string(facts), at)
	require.NoError(t, err)
}

func noticeIDs(notices []AccountNotice) []string {
	ids := make([]string, 0, len(notices))
	for _, n := range notices {
		ids = append(ids, n.ID)
	}
	return ids
}

// noticeEngine is one engine on a schema of its own, holding the outbox and
// three people who can be told.
func noticeEngine(t *testing.T) *MemQLEngine {
	t.Helper()
	e := hierarchyTestEngine(t)
	for _, person := range []string{"dana", "erin", "finn"} {
		seedPrincipal(t, e, person, auth.Role("viewer"))
	}
	return e
}

func claimNotices(t *testing.T, e *MemQLEngine, limit int) []AccountNotice {
	t.Helper()
	claim, err := e.ClaimOwedAccountNotices(context.Background(), limit)
	require.NoError(t, err)
	return claim.Notices
}

func TestANoticeIsWrittenOnlyWithTheTransactionThatAnnouncesIt(t *testing.T) {
	e := noticeEngine(t)
	ctx := context.Background()
	at := time.Date(2026, 11, 29, 14, 30, 0, 0, time.UTC)
	facts := AccountNoticeFacts{
		AccountName:     "Client",
		By:              &NoticePerson{ID: "primary-owner", Name: "Pat Primary", Email: "pat@example.test", Role: "owner"},
		Previous:        &NoticePerson{ID: "client-owner", Name: "Olive", Email: "olive@example.test", Role: "owner"},
		New:             &NoticePerson{ID: "dana", Name: "Dana", Email: "dana@example.test", Role: "owner"},
		KeptAsDeveloper: true,
		PrimaryPeople:   []NoticePerson{{ID: "primary-owner", Name: "Pat Primary", Email: "pat@example.test", Role: "developer"}},
		At:              at,
	}

	// The change fails after the notice was written: neither commits.
	failed := errors.New("the change it announces failed")
	err := e.database().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		require.NoError(t, writeAccountNotice(ctx, tx, "client", AccountNoticeOwnerReplacedNew, "dana", facts))
		return failed
	})
	require.ErrorIs(t, err, failed)
	require.Empty(t, storedNotices(t, e), "a notice outlived the transaction that was to announce it")

	// The change commits: so does its notice, once, with the ids bare and the
	// facts as written.
	require.NoError(t, e.database().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		return writeAccountNotice(ctx, tx, conceptAccount+":client", AccountNoticeOwnerReplacedNew, conceptIdentityUser+":dana", facts)
	}))
	rows := storedNotices(t, e)
	require.Len(t, rows, 1)
	require.NotEmpty(t, rows[0].ID)
	require.Equal(t, "client", rows[0].Account)
	require.Equal(t, "dana", rows[0].Recipient)
	require.Equal(t, AccountNoticeOwnerReplacedNew, rows[0].Kind)
	require.Nil(t, rows[0].SentAt, "writing a notice sends nothing")
	require.Nil(t, rows[0].TriedAt, "writing a notice sends nothing")
	var stored AccountNoticeFacts
	require.NoError(t, json.Unmarshal(rows[0].Facts, &stored))
	require.True(t, stored.At.Equal(at), "facts.at = %v, want %v", stored.At, at)
	stored.At = at
	require.Equal(t, facts, stored)

	// An outbox that cannot be written fails the change: the change never
	// commits without its notice.
	_, err = e.database().ExecContext(ctx, `ALTER TABLE account_notice RENAME TO account_notice_away`)
	require.NoError(t, err)
	err = e.database().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		return writeAccountNotice(ctx, tx, "client", AccountNoticeOwnerReplacedNew, "dana", facts)
	})
	_, restore := e.database().ExecContext(ctx, `ALTER TABLE account_notice_away RENAME TO account_notice`)
	require.NoError(t, restore)
	require.Error(t, err, "a notice that could not be written was reported as written")

	// A kind outside the closed set is refused and not written.
	for _, kind := range []string{"owner-renamed", ""} {
		require.Error(t, writeAccountNotice(ctx, e.database(), "client", kind, "dana", facts), "kind %q", kind)
	}
	// A notice names the account and the person it tells.
	require.Error(t, writeAccountNotice(ctx, e.database(), "", AccountNoticeOwnerReplacedNew, "dana", facts))
	require.Error(t, writeAccountNotice(ctx, e.database(), "client", AccountNoticeOwnerReplacedNew, " ", facts))
	require.Len(t, storedNotices(t, e), 1, "a refused notice was written")
}

func TestClaimingTakesEachNoticeOnceAndWaitsAfterAFailure(t *testing.T) {
	e := noticeEngine(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	oweNotice(t, e, "n1", AccountNoticeOwnerReplacedNew, "dana", base)
	oweNotice(t, e, "n2", AccountNoticePersonPlaced, "erin", base.Add(time.Minute))
	oweNotice(t, e, "n3", AccountNoticeOwnerReplacedPrevious, "finn", base.Add(2*time.Minute))

	first := claimNotices(t, e, 2)
	require.Equal(t, []string{"n1", "n2"}, noticeIDs(first), "a claim takes the oldest notices first, at most limit of them")
	require.Equal(t, NoticePerson{ID: "dana", Name: "dana", Email: "dana@example.test"}, first[0].Recipient,
		"the recipient is resolved from their user row when claimed")
	require.Equal(t, AccountNoticeOwnerReplacedNew, first[0].Kind)
	require.Equal(t, "client", first[0].AccountID)
	require.Equal(t, "Client", first[0].Facts.AccountName)
	require.NotNil(t, storedNotice(t, e, "n1").TriedAt, "the claim stamps what it took")

	require.Equal(t, []string{"n3"}, noticeIDs(claimNotices(t, e, 2)), "a second claim takes what the first left")
	require.Empty(t, claimNotices(t, e, 2), "a claimed notice is not claimed again while its send may still be running")
	require.Empty(t, claimNotices(t, e, 0), "a claim of none takes none")

	// n1's send failed and nothing settled it. Half an hour after it was
	// tried, it is owed again; before that it is not.
	_, err := e.database().ExecContext(ctx, `UPDATE account_notice SET tried_at = clock_timestamp() - interval '29 minutes' WHERE id = 'n1'`)
	require.NoError(t, err)
	require.Empty(t, claimNotices(t, e, 50))
	_, err = e.database().ExecContext(ctx, `UPDATE account_notice SET tried_at = clock_timestamp() - interval '31 minutes' WHERE id = 'n1'`)
	require.NoError(t, err)
	require.Equal(t, []string{"n1"}, noticeIDs(claimNotices(t, e, 50)))
}

func TestTwoReplicasClaimDisjointNotices(t *testing.T) {
	eng, other, _, otherDB, _ := twoReplicaEngines(t)
	t.Cleanup(eng.cache.close)
	t.Cleanup(other.cache.close)
	people := []string{"dana", "erin", "finn", "gale"}
	for _, person := range people {
		seedPrincipal(t, eng, person, auth.Role("viewer"))
	}
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)

	// Both replicas claim at the same moment, round after round, so that
	// their statements overlap: no notice is answered to both.
	seen := map[string]int{}
	for round := 0; round < 5; round++ {
		for i := 0; i < 40; i++ {
			oweNotice(t, eng, fmt.Sprintf("r%d-%02d", round, i), AccountNoticePersonPlaced, people[i%len(people)], base.Add(time.Duration(round*40+i)*time.Millisecond))
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		answers := make([][]AccountNotice, 2)
		failures := make([]error, 2)
		for i, replica := range []*MemQLEngine{eng, other} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				claim, err := replica.ClaimOwedAccountNotices(ctx, 50)
				answers[i], failures[i] = claim.Notices, err
			}()
		}
		close(start)
		wg.Wait()
		require.NoError(t, failures[0])
		require.NoError(t, failures[1])
		got := 0
		for _, answer := range answers {
			for _, n := range answer {
				seen[n.ID]++
				got++
			}
		}
		require.Equal(t, 40, got, "round %d: the two claims answered %d notices, want the 40 owed", round, got)
	}
	for id, times := range seen {
		require.Equal(t, 1, times, "notice %s was claimed by both replicas", id)
	}
	require.Len(t, seen, 200)

	// A replica part way through its claim holds its rows. The other neither
	// takes them nor waits for them.
	for i := 0; i < 3; i++ {
		oweNotice(t, eng, fmt.Sprintf("held-%d", i), AccountNoticePersonPlaced, "dana", base.Add(time.Duration(i)*time.Second))
	}
	held, err := otherDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = held.ExecContext(ctx, `UPDATE account_notice SET tried_at = clock_timestamp() WHERE id IN ('held-0', 'held-1')`)
	require.NoError(t, err)
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	claim, err := eng.ClaimOwedAccountNotices(bounded, 50)
	cancel()
	notices := claim.Notices
	require.NoError(t, err, "a claim waited for rows another replica holds")
	require.Equal(t, []string{"held-2"}, noticeIDs(notices))
	require.NoError(t, held.Rollback())
	// The other replica never committed its claim, so its two rows are owed
	// and the next claim takes them.
	released := noticeIDs(claimNotices(t, eng, 50))
	sort.Strings(released)
	require.Equal(t, []string{"held-0", "held-1"}, released)
}

func TestANoticeNobodyCanReadIsSettledWithoutSending(t *testing.T) {
	e := noticeEngine(t)
	seedAuthorityFixture(t, e, conceptIdentityUser, "gone", map[string]any{"displayName": "Gone", "primaryEmail": "gone@example.test", "role": "viewer", "active": false})
	seedAuthorityFixture(t, e, conceptIdentityUser, "quiet", map[string]any{"displayName": "Quiet", "role": "viewer", "active": true})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	oweNotice(t, e, "inactive", AccountNoticeOwnerReplacedNew, "gone", base)
	oweNotice(t, e, "no-address", AccountNoticeOwnerReplacedNew, "quiet", base.Add(time.Second))
	oweNotice(t, e, "unknown", AccountNoticeOwnerReplacedNew, "nobody-here", base.Add(2*time.Second))
	oweNotice(t, e, "told", AccountNoticeOwnerReplacedNew, "dana", base.Add(3*time.Second))

	claim, err := e.ClaimOwedAccountNotices(context.Background(), 50)
	require.NoError(t, err)
	require.Equal(t, []string{"told"}, noticeIDs(claim.Notices), "a notice nobody can be told is not answered")
	require.Equal(t, 3, claim.Nobody)
	require.Zero(t, claim.Unread)
	for _, id := range []string{"inactive", "no-address", "unknown"} {
		row := storedNotice(t, e, id)
		require.NotNil(t, row.SentAt, "%s: settled, so no later pass asks about it again", id)
		require.NotNil(t, row.Settled)
		require.Equal(t, "nobody", *row.Settled, id)
	}
	require.Nil(t, storedNotice(t, e, "told").SentAt, "claiming a notice that can be told does not settle it")

	// Settled for good: half an hour on, none of them is claimed again.
	_, err = e.database().ExecContext(context.Background(), `UPDATE account_notice SET tried_at = clock_timestamp() - interval '31 minutes'`)
	require.NoError(t, err)
	require.Equal(t, []string{"told"}, noticeIDs(claimNotices(t, e, 50)))
}

func TestSettlingMarksANoticeSentOnce(t *testing.T) {
	e, _, _ := hierarchyFixture(t)
	ctx := context.Background()
	oweNotice(t, e, "n1", AccountNoticeOwnerReplacedNew, "member", time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond))

	notices := claimNotices(t, e, 50)
	require.Len(t, notices, 1)
	for _, n := range notices {
		require.NoError(t, e.SettleAccountNotice(ctx, n))
	}
	first := storedNotice(t, e, "n1")
	require.NotNil(t, first.SentAt)
	require.Equal(t, "sent", *first.Settled)

	// Settling again changes nothing.
	for _, n := range notices {
		require.NoError(t, e.SettleAccountNotice(ctx, n))
	}
	require.True(t, storedNotice(t, e, "n1").SentAt.Equal(*first.SentAt), "a second settle moved sent_at")

	// And no later claim answers it, however long ago it was tried.
	_, err := e.database().ExecContext(ctx, `UPDATE account_notice SET tried_at = clock_timestamp() - interval '2 hours'`)
	require.NoError(t, err)
	require.Empty(t, claimNotices(t, e, 50))

	// A notice of a kind that is no kind is not settled anywhere.
	require.Error(t, e.SettleAccountNotice(ctx, AccountNotice{ID: "n1", AccountID: "client", Kind: "owner-renamed"}))
}

// An engine claims only the kinds it has words for. A notice of a kind a
// later release added waits, untouched, for an engine of that release, rather
// than being claimed here, failing to send and waiting half an hour.
func TestANoticeOfAKindThisEngineDoesNotKnowIsLeftForOneThatDoes(t *testing.T) {
	e := noticeEngine(t)
	oweNotice(t, e, "later", "owner-renamed-in-a-later-release", "dana", time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond))
	require.Empty(t, claimNotices(t, e, 50))
	row := storedNotice(t, e, "later")
	require.Nil(t, row.TriedAt, "a kind this engine cannot word was claimed")
	require.Nil(t, row.SentAt)
}
