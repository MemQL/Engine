package identity

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// approval_store_db_test.go -- the rows of what a person is asked to approve,
// over a real engine and a real database, for assistant_store_db_test.go's
// reasons: that one approval is given and taken once is decided in the rows.

// askedOf is a request that the made-up assistant makes of person, live for as
// long as one lives. What it says is what no page and no statement may read as
// anything but words.
func askedOf(t *testing.T, db *bun.DB, person string) ApprovalRequestRow {
	t.Helper()
	requestId := id.NewShortId()
	forgetRow(t, db, "v1:identity:approvalRequest", requestId)
	return ApprovalRequestRow{
		ID: requestId, RequestHash: HashSessionToken("request-" + requestId),
		Says:    `Lend "Ana's <b>Mac</b>" \ to שלום`,
		Details: []string{`From today, "18:00"`, `until\ <i>tomorrow</i>`},
		Digest:  HashSessionToken("what is to be done"), Subject: "notices.noticeAnswer", Number: "042917",
		Assistant: "Helper", UserId: person, SessionId: "v1:identity:authSession:" + id.NewShortId(), Account: "a1", AccountName: `Acme "R&D"`,
		State: ApprovalWaiting, ExpiresAt: time.Now().Add(ApprovalRequestTTL),
	}
}

// asked writes such a request, and returns it as the store reads it.
func asked(t *testing.T, store *Store, db *bun.DB, person string) *ApprovalRequestRow {
	t.Helper()
	in := askedOf(t, db, person)
	if err := store.CreateApprovalRequest(asServer(), in); err != nil {
		t.Fatal(err)
	}
	return requested(t, store, in.RequestHash)
}

// requested is the request with this hash, as it is now.
func requested(t *testing.T, store *Store, hash string) *ApprovalRequestRow {
	t.Helper()
	row, err := store.LookupApprovalRequest(asServer(), hash)
	if err != nil || row == nil {
		t.Fatalf("the request is not found by its hash: %v %v", row, err)
	}
	return row
}

func asServer() context.Context { return ContextWithSystemActor(context.Background()) }

func TestAnApprovalIsGivenAndTakenOnce(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	in := askedOf(t, db, person)
	if err := store.CreateApprovalRequest(asServer(), in); err != nil {
		t.Fatal(err)
	}

	row := requested(t, store, in.RequestHash)
	if !row.ExpiresAt.Equal(in.ExpiresAt) {
		t.Errorf("expires %v, want %v", row.ExpiresAt, in.ExpiresAt)
	}
	got := *row
	got.ID, got.ExpiresAt, got.version = memqlengine.BareShortId(row.ID), in.ExpiresAt, time.Time{}
	if !reflect.DeepEqual(got, in) {
		t.Errorf("the request reads back as\n%+v\nwant\n%+v", got, in)
	}
	fields := shaped(t, auth.ContextWithInternalOrigin(asServer()), store,
		`query approvalRequestByHash(requestHash: `+dslJSONString(in.RequestHash)+`)`)
	for _, name := range []string{"id", "requestHash", "says", "details", "digest", "subject", "number", "assistant", "userId",
		"sessionId", "account", "accountName", "state", "approvedBy", "identityId", "readerHash", "usedAt", "wrongNumbers", "expiresAt", "createdAt"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("its shape leaves out %s", name)
		}
	}

	now, passkey := time.Now(), "v1:identity:identity:"+id.NewShortId()
	if err := store.TakeApprovalRequest(asServer(), row, now); !errors.Is(err, ErrApprovalRequestMoved) {
		t.Errorf("a request nobody approved was taken: %v", err)
	}
	if err := store.ApproveApprovalRequest(asServer(), row, now, person, passkey, ""); err != nil {
		t.Fatalf("the approval: %v", err)
	}
	byId, err := store.LookupApprovalRequestById(asServer(), row.ID)
	if err != nil || byId == nil || byId.State != ApprovalGiven || byId.ApprovedBy != person || byId.IdentityId != passkey || byId.Says != in.Says {
		t.Fatalf("an approved request reads as %+v, %v", byId, err)
	}
	// Whoever read it while it waited is late, whatever they want of it.
	for name, late := range map[string]error{
		"a second approval":     store.ApproveApprovalRequest(asServer(), row, now, person, passkey, ""),
		"declining":             store.DeclineApprovalRequest(asServer(), row, now),
		"declining it as it is": store.DeclineApprovalRequest(asServer(), byId, now),
	} {
		if !errors.Is(late, ErrApprovalRequestMoved) {
			t.Errorf("%s: %v, want ErrApprovalRequestMoved", name, late)
		}
	}
	if err := store.TakeApprovalRequest(asServer(), byId, now); err != nil {
		t.Fatalf("the first taking: %v", err)
	}
	for _, read := range []*ApprovalRequestRow{byId, requested(t, store, in.RequestHash)} {
		if err := store.TakeApprovalRequest(asServer(), read, now); !errors.Is(err, ErrApprovalRequestMoved) {
			t.Errorf("the second taking: %v, want ErrApprovalRequestMoved", err)
		}
	}
	if taken := requested(t, store, in.RequestHash); taken.State != ApprovalTaken || taken.ApprovedBy != person {
		t.Errorf("a taken request reads as %+v", taken)
	}
}

// A DECLINED REQUEST STAYS DECLINED: it is not approved afterwards, and nothing is
// taken from it.
func TestADeclinedRequestIsNotApproved(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	row, now := asked(t, store, db, person), time.Now()
	if err := store.DeclineApprovalRequest(asServer(), row, now); err != nil {
		t.Fatal(err)
	}
	declined := requested(t, store, row.RequestHash)
	if declined.State != ApprovalRefused || declined.ApprovedBy != "" {
		t.Errorf("a declined request reads as %+v", declined)
	}
	for _, read := range []*ApprovalRequestRow{row, declined} {
		if err := store.ApproveApprovalRequest(asServer(), read, now, person, "v1:identity:identity:pk", ""); !errors.Is(err, ErrApprovalRequestMoved) {
			t.Errorf("approving a declined request: %v, want ErrApprovalRequestMoved", err)
		}
		if err := store.TakeApprovalRequest(asServer(), read, now); !errors.Is(err, ErrApprovalRequestMoved) {
			t.Errorf("taking a declined request: %v, want ErrApprovalRequestMoved", err)
		}
	}
}

// OF WHAT ARRIVES TOGETHER, ONE THING HAPPENS. Two tabs approve and decline the same
// request at two identity processes, and then who asked takes it many times at once.
func TestARequestIsAnsweredAndTakenOnceHoweverManyArrive(t *testing.T) {
	first, _, db := standingReplica(t)
	if first == nil {
		return
	}
	second, _, _ := standingReplica(t)
	_, person := limitPeople()
	won := func(errs []error) (n int) {
		t.Helper()
		for i, err := range errs {
			switch {
			case err == nil:
				n++
			case !errors.Is(err, ErrApprovalRequestMoved):
				t.Errorf("call %d failed for another reason: %v", i, err)
			}
		}
		return n
	}
	for range 5 {
		row, now := asked(t, first, db, person), time.Now()
		errs := make([]error, 8)
		atOnce(len(errs), func(i int) {
			store := []*Store{first, second}[i%2]
			if i%4 < 2 {
				errs[i] = store.ApproveApprovalRequest(asServer(), row, now, person, "v1:identity:identity:pk", "")
				return
			}
			errs[i] = store.DeclineApprovalRequest(asServer(), row, now)
		})
		if n := won(errs); n != 1 {
			t.Fatalf("the request was answered %d times, want once", n)
		}
	}

	row, now := asked(t, first, db, person), time.Now()
	if err := first.ApproveApprovalRequest(asServer(), row, now, person, "v1:identity:identity:pk", ""); err != nil {
		t.Fatal(err)
	}
	errs := make([]error, 8)
	atOnce(len(errs), func(i int) {
		store := []*Store{first, second}[i%2]
		read, err := store.LookupApprovalRequest(asServer(), row.RequestHash)
		if err != nil || read == nil {
			errs[i] = errors.Join(errors.New("the request cannot be read"), err)
			return
		}
		errs[i] = store.TakeApprovalRequest(asServer(), read, now)
	})
	if n := won(errs); n != 1 {
		t.Fatalf("the approval was taken %d times, want once", n)
	}
}

// A REQUEST LIVES TEN MINUTES, approved or not. After that nobody approves it,
// declines it or takes it, and what its row says is not what it is good for.
func TestARequestLivesTenMinutes(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	waiting, approved := asked(t, store, db, person), asked(t, store, db, person)
	nearly, over := waiting.ExpiresAt.Add(-time.Second), waiting.ExpiresAt
	if got := time.Until(over); got <= 9*time.Minute || got > 10*time.Minute {
		t.Errorf("a new request lives for %v, want ten minutes", got)
	}
	if got := waiting.StateAt(nearly); got != ApprovalWaiting {
		t.Errorf("a second before its end it is %q", got)
	}
	if err := store.ApproveApprovalRequest(asServer(), approved, approved.ExpiresAt.Add(-time.Second), person, "v1:identity:identity:pk", ""); err != nil {
		t.Errorf("an approval a second before the end: %v", err)
	}
	approved = requested(t, store, approved.RequestHash)
	if got := approved.StateAt(approved.ExpiresAt); got != ApprovalExpired {
		t.Errorf("an approval that nobody took in ten minutes is %q", got)
	}
	for _, final := range []string{ApprovalRefused, ApprovalTaken} {
		row := ApprovalRequestRow{State: final, ExpiresAt: over}
		if got := row.StateAt(over); got != final {
			t.Errorf("a request that was %s before its time was over is %q afterwards", final, got)
		}
	}
	for name, err := range map[string]error{
		"approving": store.ApproveApprovalRequest(asServer(), waiting, over, person, "v1:identity:identity:pk", ""),
		"declining": store.DeclineApprovalRequest(asServer(), waiting, over),
		"taking":    store.TakeApprovalRequest(asServer(), approved, approved.ExpiresAt),
	} {
		if !errors.Is(err, ErrApprovalRequestMoved) {
			t.Errorf("%s an expired request: %v, want ErrApprovalRequestMoved", name, err)
		}
	}
	if row := requested(t, store, waiting.RequestHash); row.State != ApprovalWaiting {
		t.Errorf("after the refusals the request reads as %+v; want it as it was", row)
	}
}

// A REQUEST IS WRITTEN WHOLE OR NOT AT ALL, and holds the hash of its id and never the
// id. One of an assistant says whose it is, in which session and in which account. One
// of a device says none of them: half of it would be a request that anybody approves
// for somebody else's assistant.
func TestARequestWithAPartMissingIsRefused(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	device := func(in *ApprovalRequestRow) { in.Assistant, in.UserId, in.SessionId, in.Account = "", "", "", "" }
	for name, spoil := range map[string]func(*ApprovalRequestRow){
		"no id":                     func(in *ApprovalRequestRow) { in.ID = "" },
		"the id in clear":           func(in *ApprovalRequestRow) { in.RequestHash = "request-" + in.ID },
		"no sentence":               func(in *ApprovalRequestRow) { in.Says = " " },
		"no digest":                 func(in *ApprovalRequestRow) { in.Digest = "" },
		"what is to be done":        func(in *ApprovalRequestRow) { in.Digest = "lend the Mac" },
		"no subject":                func(in *ApprovalRequestRow) { in.Subject = "" },
		"no expiry":                 func(in *ApprovalRequestRow) { in.ExpiresAt = time.Time{} },
		"no person":                 func(in *ApprovalRequestRow) { in.UserId = "" },
		"no session":                func(in *ApprovalRequestRow) { in.SessionId = "" },
		"no account":                func(in *ApprovalRequestRow) { in.Account = "" },
		"no name for the assistant": func(in *ApprovalRequestRow) { in.Assistant = "" },
		"a device's with a session": func(in *ApprovalRequestRow) { session := in.SessionId; device(in); in.SessionId = session },
	} {
		in := askedOf(t, db, person)
		spoil(&in)
		if err := store.CreateApprovalRequest(asServer(), in); err == nil {
			t.Errorf("a request with %s was written", name)
		}
		if row, err := store.LookupApprovalRequest(asServer(), in.RequestHash); err != nil || row != nil {
			t.Errorf("a request with %s: %+v, %v; want no row", name, row, err)
		}
	}

	in := askedOf(t, db, person)
	device(&in)
	in.Details, in.Number = nil, ""
	if err := store.CreateApprovalRequest(asServer(), in); err != nil {
		t.Fatalf("a device's request: %v", err)
	}
	if row := requested(t, store, in.RequestHash); row.UserId != "" || len(row.Details) != 0 || row.Number != "" {
		t.Errorf("a device's request reads as %+v", row)
	}
	if err := store.ApproveApprovalRequest(asServer(), requested(t, store, in.RequestHash), time.Now(), person, "v1:identity:identity:pk", "the value in clear"); err == nil {
		t.Error("an approval was written with the reader's value in clear")
	}
	for name, spoil := range map[string]func(who, passkey *string){
		"no person":  func(who, _ *string) { *who = "" },
		"no passkey": func(_, passkey *string) { *passkey = " " },
	} {
		who, passkey := person, "v1:identity:identity:pk"
		spoil(&who, &passkey)
		if err := store.ApproveApprovalRequest(asServer(), requested(t, store, in.RequestHash), time.Now(), who, passkey, ""); err == nil {
			t.Errorf("an approval by %s was written", name)
		}
	}
}

// THE NUMBER OF A DEVICE IS TYPED RIGHT, OR THE REQUEST IS OVER AT THE FIFTH WRONG TRY,
// for good: it is not approved with the right one afterwards, and not after its time.
func TestAFifthWrongNumberEndsARequest(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	now := time.Now()
	try := func(row *ApprovalRequestRow, typed string) bool {
		t.Helper()
		right, err := store.TryApprovalNumber(asServer(), row, now, typed)
		if err != nil {
			t.Fatalf("a try: %v", err)
		}
		return right
	}
	row := asked(t, store, db, person)
	if row.Number != "042917" {
		t.Fatalf("the request has the number %q", row.Number)
	}
	early := row
	for i := 1; i <= 4; i++ {
		if try(row, "042918") {
			t.Fatal("a wrong number was right")
		}
		if row = requested(t, store, row.RequestHash); row.WrongNumbers != i || row.StateAt(now) != ApprovalWaiting {
			t.Fatalf("after %d wrong tries it reads as %+v", i, row)
		}
	}
	if !try(row, "042917") {
		t.Error("the right number was wrong")
	}
	if row = requested(t, store, row.RequestHash); row.WrongNumbers != 4 || row.StateAt(now) != ApprovalWaiting {
		t.Errorf("after the right number it reads as %+v", row)
	}
	fourth := row
	if try(row, "") {
		t.Fatal("no number was right")
	}
	row = requested(t, store, row.RequestHash)
	for name, at := range map[string]time.Time{"now": now, "after its time": row.ExpiresAt} {
		if got := row.StateAt(at); got != ApprovalRefused {
			t.Errorf("after the fifth wrong try it is %q %s, want declined", got, name)
		}
	}

	// Whoever read the row before the others tried is late as well, with the right number
	// and with a touch. Else any number of tries at once would be compared with it.
	for name, read := range map[string]*ApprovalRequestRow{"first": early, "fourth": fourth, "last": row} {
		right, err := store.TryApprovalNumber(asServer(), read, now, "042917")
		if right || !errors.Is(err, ErrApprovalRequestMoved) {
			t.Errorf("the right number for the row as read %s: %v, %v; want ErrApprovalRequestMoved", name, right, err)
		}
		if err := store.ApproveApprovalRequest(asServer(), read, now, person, "v1:identity:identity:pk", ""); !errors.Is(err, ErrApprovalRequestMoved) {
			t.Errorf("an approval of the row as read %s: %v, want ErrApprovalRequestMoved", name, err)
		}
	}
}

// WHAT A REQUEST SAID DOES NOT STAY. The sweep deletes every version of the requests
// that ended long ago, and touches no other request and nothing of another kind.
func TestTheSweepDeletesWhatEndedLongAgo(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	store.DirectDB = func() *sql.DB { return db.DB }
	_, person := limitPeople()
	old, live := asked(t, store, db, person), asked(t, store, db, person)
	if err := store.ApproveApprovalRequest(asServer(), old, time.Now(), person, "v1:identity:identity:pk", ""); err != nil {
		t.Fatal(err)
	}
	ticket := helperTicket(t, db, person)
	if err := store.CreateConnectTicket(asServer(), ticket); err != nil {
		t.Fatal(err)
	}
	// Both were made the day before: the table's rows go by when they were made, and
	// one is moved by writing it again.
	for _, statement := range []string{
		`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, metadata, "type", concept, provenance)
			SELECT id, "createdAt" - interval '25 hours', "createdBy", schema, payload, metadata, "type", concept, provenance FROM "MemoryNodes" WHERE id IN (?, ?)`,
		`DELETE FROM "MemoryNodes" WHERE id IN (?, ?) AND "createdAt" > now() - interval '1 hour'`,
	} {
		if _, err := db.ExecContext(context.Background(), statement, old.ID, connectTicketConcept+":"+ticket.ID); err != nil {
			t.Fatal(err)
		}
	}
	versions := func(id string) (n int) {
		t.Helper()
		if err := db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE id = ?`, id).Scan(context.Background(), &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := versions(old.ID); n != 2 {
		t.Fatalf("the approved request has %d versions, want 2", n)
	}
	if _, err := store.SweepApprovalRequests(context.Background(), time.Now().Add(-ApprovalRequestKept)); err != nil {
		t.Fatal(err)
	}
	if n := versions(old.ID); n != 0 {
		t.Errorf("%d versions of a request of yesterday are left", n)
	}
	if n := versions(live.ID); n != 1 {
		t.Errorf("a request of now has %d versions, want its one", n)
	}
	if n := versions(connectTicketConcept + ":" + ticket.ID); n != 1 {
		t.Errorf("a ticket of yesterday has %d versions, want its one: the sweep is for requests", n)
	}
	// One that is too near is a mistake of the caller's: a request that a person is
	// reading would go.
	if _, err := store.SweepApprovalRequests(context.Background(), time.Now()); err == nil {
		t.Error("a sweep of requests that may still wait was made")
	}
	if n := versions(live.ID); n != 1 {
		t.Errorf("a request of now has %d versions after the refused sweep, want its one", n)
	}
}

// Without an engine or a database the store says so, and answers nothing.
func TestApprovalsWithoutAnEngineAreRefused(t *testing.T) {
	for _, store := range []*Store{nil, {}} {
		_, lookup := store.LookupApprovalRequest(asServer(), strings.Repeat("a", 64))
		_, byId := store.LookupApprovalRequestById(asServer(), "r1")
		_, sweep := store.SweepApprovalRequests(context.Background(), time.Now().Add(-ApprovalRequestKept))
		waiting := &ApprovalRequestRow{ID: "r1", State: ApprovalWaiting, ExpiresAt: time.Now().Add(time.Minute), version: time.Now()}
		for name, err := range map[string]error{
			"create": store.CreateApprovalRequest(asServer(), ApprovalRequestRow{}), "by hash": lookup, "by id": byId, "sweep": sweep,
			"decline": store.DeclineApprovalRequest(asServer(), waiting, time.Now()),
		} {
			if err == nil {
				t.Errorf("%s: no error", name)
			}
		}
	}
}
