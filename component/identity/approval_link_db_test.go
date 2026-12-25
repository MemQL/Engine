package identity

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"

	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/secret"
)

// approval_link_db_test.go -- the one link that an approved change may leave for the
// person who approved it, over a real engine and a real database.

// exampleLink is what such a change leaves.
func exampleLink(request *ApprovalRequestRow) ApprovalLink {
	return ApprovalLink{URL: "https://id.example.test/invitation?code=the-secret", For: "ben@example.test", Until: request.ExpiresAt.Add(time.Hour).UTC()}
}

// takenRequest is a request that was approved and taken, as the store reads it.
func takenRequest(t *testing.T, store *Store, db *bun.DB, person string) *ApprovalRequestRow {
	t.Helper()
	row := asked(t, store, db, person)
	forgetRow(t, db, approvalLinkConcept, memqlengine.BareShortId(row.ID))
	if err := store.ApproveApprovalRequest(asServer(), row, time.Now(), person, "v1:identity:identity:pk", HashSessionToken("key")); err != nil {
		t.Fatal(err)
	}
	if err := store.TakeApprovalRequest(asServer(), requested(t, store, row.RequestHash), time.Now()); err != nil {
		t.Fatal(err)
	}
	return requested(t, store, row.RequestHash)
}

// linkRows is the payload of every row there is of the links of these requests.
func linkRows(t *testing.T, db *bun.DB, requests ...*ApprovalRequestRow) (payloads []string) {
	t.Helper()
	var ids []string
	for _, request := range requests {
		bare := memqlengine.BareShortId(request.ID)
		ids = append(ids, bare, approvalLinkConcept+":"+bare)
	}
	if err := db.NewRaw(`SELECT payload::text FROM "MemoryNodes" WHERE concept = ? AND id IN (?)`, approvalLinkConcept, bun.In(ids)).
		Scan(context.Background(), &payloads); err != nil {
		t.Fatal(err)
	}
	return payloads
}

func linkStore(t *testing.T) (*Store, *bun.DB, string) {
	t.Helper()
	t.Setenv(secret.EnvMasterKey, strings.Repeat("ab", 32))
	store, _, db := standingReplica(t)
	if store == nil {
		return nil, nil, ""
	}
	store.DirectDB = func() *sql.DB { return db.DB }
	_, person := limitPeople()
	return store, db, person
}

// AN APPROVAL IS USED ONCE, by one change, within its time and only once it was given out. Of any number at once one uses it.
func TestAnApprovalIsUsedOnce(t *testing.T) {
	store, db, person := linkStore(t)
	if store == nil {
		return
	}
	now := time.Now()
	waiting := asked(t, store, db, person)
	approved := asked(t, store, db, person)
	if err := store.ApproveApprovalRequest(asServer(), approved, now, person, "v1:identity:identity:pk", HashSessionToken("key")); err != nil {
		t.Fatal(err)
	}
	approved = requested(t, store, approved.RequestHash)
	if approved.ReaderHash != HashSessionToken("key") || !approved.UsedAt.IsZero() {
		t.Errorf("an approved request reads as %+v", approved)
	}
	taken := takenRequest(t, store, db, person)
	for name, err := range map[string]error{
		"one that waits":         store.UseApprovalRequest(asServer(), waiting, now),
		"one that nobody took":   store.UseApprovalRequest(asServer(), approved, now),
		"one whose time is over": store.UseApprovalRequest(asServer(), taken, taken.ServesUntil()),
	} {
		if !errors.Is(err, ErrApprovalRequestMoved) {
			t.Errorf("%s was used: %v, want ErrApprovalRequestMoved", name, err)
		}
	}
	// One that was taken in the request's last second is used by a change that runs after it.
	late := takenRequest(t, store, db, person)
	if err := store.UseApprovalRequest(asServer(), late, late.ExpiresAt.Add(time.Minute)); err != nil {
		t.Errorf("a change that ran after the last second: %v", err)
	}
	results := make(chan error, 4)
	for range cap(results) {
		go func() { results <- store.UseApprovalRequest(asServer(), taken, now) }()
	}
	used := 0
	for range cap(results) {
		if err := <-results; err == nil {
			used++
		} else if !errors.Is(err, ErrApprovalRequestMoved) {
			t.Errorf("a use that came late: %v", err)
		}
	}
	if used != 1 {
		t.Errorf("one approval was used %d times", used)
	}
	taken = requested(t, store, taken.RequestHash)
	if taken.UsedAt.IsZero() || taken.State != ApprovalTaken {
		t.Errorf("a used request reads as %+v", taken)
	}
	if err := store.UseApprovalRequest(asServer(), taken, now); !errors.Is(err, ErrApprovalRequestMoved) {
		t.Errorf("a used approval was used again: %v", err)
	}
}

// THE LINK IS SEALED WHILE IT WAITS, AND GONE ONCE IT IS READ: no version of it is left
// in the table, and nobody else reads it.
func TestALinkIsReadOnceAndThenGone(t *testing.T) {
	store, db, person := linkStore(t)
	if store == nil {
		return
	}
	request, other := takenRequest(t, store, db, person), takenRequest(t, store, db, person)
	if link, err := store.TakeApprovalLink(asServer(), request); link != nil || err != nil {
		t.Fatalf("before there is a link: %+v, %v", link, err)
	}
	want := exampleLink(request)
	if err := store.LeaveApprovalLink(asServer(), request, want); err != nil {
		t.Fatal(err)
	}
	rows := linkRows(t, db, request)
	if len(rows) != 1 {
		t.Fatalf("a link has %d rows, want one", len(rows))
	}
	for _, open := range []string{"the-secret", "id.example.test", "ben@", "cret"} {
		if strings.Contains(rows[0], open) {
			t.Errorf("the row holds %q in clear: %s", open, rows[0])
		}
	}
	if link, err := store.TakeApprovalLink(asServer(), other); link != nil || err != nil {
		t.Errorf("another request has the link too: %+v, %v", link, err)
	}

	// All four have found the link before any of them can delete it.
	holds, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holds.Rollback() }()
	bare := memqlengine.BareShortId(request.ID)
	if _, err := holds.ExecContext(context.Background(), `SELECT 1 FROM "MemoryNodes" WHERE concept = ? AND id IN (?) FOR UPDATE`,
		approvalLinkConcept, bun.In([]string{bare, approvalLinkConcept + ":" + bare})); err != nil {
		t.Fatal(err)
	}
	got := make(chan *ApprovalLink, 4)
	for range cap(got) {
		go func() {
			link, err := store.TakeApprovalLink(asServer(), request)
			if err != nil {
				t.Error(err)
			}
			got <- link
		}()
	}
	for tries, waiting := 0, 0; waiting < cap(got); tries++ {
		if err := db.NewRaw(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE 'DELETE%' AND query LIKE ?`, "%"+bare+"%").Scan(context.Background(), &waiting); err != nil || tries > 1000 {
			t.Fatalf("%d wait to delete the link: %v", waiting, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := holds.Rollback(); err != nil {
		t.Fatal(err)
	}
	var read []*ApprovalLink
	for range cap(got) {
		if link := <-got; link != nil {
			read = append(read, link)
		}
	}
	if len(read) != 1 || read[0].URL != want.URL || read[0].For != want.For || !read[0].Until.Equal(want.Until) {
		t.Errorf("four at once read %+v, want the link once", read)
	}
	if rows := linkRows(t, db, request); len(rows) != 0 {
		t.Errorf("after the link was read %d rows of it are left", len(rows))
	}
}

// Reading a link deletes it, so a node that cannot open it leaves it to one that can: one
// without a key, or with another one, as while the key is being changed.
func TestANodeWithoutTheKeyLeavesTheLink(t *testing.T) {
	store, db, person := linkStore(t)
	if store == nil {
		return
	}
	request := takenRequest(t, store, db, person)
	if err := store.LeaveApprovalLink(asServer(), request, ApprovalLink{URL: "https://a.link"}); err != nil {
		t.Fatal(err)
	}
	key := os.Getenv(secret.EnvMasterKey)
	for _, other := range []string{"", strings.Repeat("cd", 32)} {
		t.Setenv(secret.EnvMasterKey, other)
		if link, err := store.TakeApprovalLink(asServer(), request); link != nil || err == nil {
			t.Errorf("a node with the key %q read %+v, %v", other, link, err)
		}
	}
	t.Setenv(secret.EnvMasterKey, key)
	if link, err := store.TakeApprovalLink(asServer(), request); link == nil || err != nil {
		t.Errorf("the link was gone for the node that can read it: %v", err)
	}
}

// A link is read for the request that it was left for, whatever row it is found in.
func TestALinkUnderAnotherRequestIsNotRead(t *testing.T) {
	store, db, person := linkStore(t)
	if store == nil {
		return
	}
	request, other := takenRequest(t, store, db, person), takenRequest(t, store, db, person)
	for _, row := range []*ApprovalRequestRow{request, other} {
		if err := store.LeaveApprovalLink(asServer(), row, exampleLink(row)); err != nil {
			t.Fatal(err)
		}
	}
	bare := memqlengine.BareShortId
	if _, err := db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = (SELECT payload FROM "MemoryNodes" WHERE concept = ? AND id IN (?)) WHERE concept = ? AND id IN (?)`,
		approvalLinkConcept, bun.In([]string{bare(request.ID), approvalLinkConcept + ":" + bare(request.ID)}),
		approvalLinkConcept, bun.In([]string{bare(other.ID), approvalLinkConcept + ":" + bare(other.ID)})); err != nil {
		t.Fatal(err)
	}
	link, err := store.TakeApprovalLink(asServer(), other)
	if err == nil || link != nil {
		t.Fatalf("the link of another request was read: %+v", link)
	}
	if strings.Contains(err.Error(), "the-secret") {
		t.Errorf("the error holds the link: %v", err)
	}
}

// Without the key that secrets are sealed with nothing is left, and whoever would leave
// a link can ask before.
func TestALinkIsNeverLeftInClear(t *testing.T) {
	store, db, person := linkStore(t)
	if store == nil {
		return
	}
	if err := store.CanLeaveApprovalLink(); err != nil {
		t.Errorf("with the key: %v", err)
	}
	request := takenRequest(t, store, db, person)
	t.Setenv(secret.EnvMasterKey, "")
	if err := store.CanLeaveApprovalLink(); err == nil {
		t.Error("without the key it says that a link can be left")
	}
	if err := store.LeaveApprovalLink(asServer(), request, exampleLink(request)); err == nil {
		t.Error("a link was left without the key")
	}
	if rows := linkRows(t, db, request); len(rows) != 0 {
		t.Errorf("without the key a row was written: %s", rows)
	}
}

// A LINK THAT NOBODY READ GOES WHEN THE TIME OF ITS REQUEST IS OVER, and the sweep takes
// nothing else.
func TestTheSweepRemovesLinksWhoseTimeIsOver(t *testing.T) {
	store, db, person := linkStore(t)
	if store == nil {
		return
	}
	over, live := takenRequest(t, store, db, person), takenRequest(t, store, db, person)
	for _, row := range []*ApprovalRequestRow{over, live} {
		if err := store.LeaveApprovalLink(asServer(), row, exampleLink(row)); err != nil {
			t.Fatal(err)
		}
	}
	if !over.ExpiresAt.Before(live.ExpiresAt) {
		t.Fatal("the two requests end at the same time")
	}
	if _, err := store.SweepApprovalLinks(context.Background(), over.ServesUntil().Add(-time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n := len(linkRows(t, db, over, live)); n != 2 {
		t.Errorf("before their time was over %d links are left, want both", n)
	}
	if deleted, err := store.SweepApprovalLinks(context.Background(), over.ServesUntil()); err != nil || deleted < 1 {
		t.Errorf("the sweep: %d, %v", deleted, err)
	}
	if n := len(linkRows(t, db, over)); n != 0 {
		t.Error("a link whose time is over is left")
	}
	if n := len(linkRows(t, db, live)); n != 1 {
		t.Error("a link whose time is not over is gone")
	}
	requested(t, store, over.RequestHash)
}

func TestLinksWithoutADatabaseAreRefused(t *testing.T) {
	t.Setenv(secret.EnvMasterKey, strings.Repeat("ab", 32))
	request := &ApprovalRequestRow{ID: "r1", State: ApprovalTaken, ExpiresAt: time.Now().Add(time.Minute), version: time.Now()}
	for _, store := range []*Store{nil, {}} {
		_, read := store.TakeApprovalLink(asServer(), request)
		_, sweep := store.SweepApprovalLinks(context.Background(), time.Now())
		if slices.Contains([]error{read, sweep, store.LeaveApprovalLink(asServer(), request, exampleLink(request)), store.UseApprovalRequest(asServer(), request, time.Now())}, nil) {
			t.Error("a store with nothing behind it answers without an error")
		}
	}
}
