package identity

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/core/id"
)

// session_limit_db_test.go -- a registered client's session limit, over a
// real engine and a real database.
//
// POSTGRES-GATED for the standing reads' reason: what is under test is what
// the rows say, and the lock that makes a count and a write one step across
// two identity processes is a database lock. Two stores over one database,
// each with its own pool and engine, are two processes here.

// limitedStore is one identity process with the direct handle the limit's
// gate locks on.
func limitedStore(t *testing.T) (*Store, *bun.DB) {
	t.Helper()
	store, _, db := standingReplica(t)
	if store == nil {
		return nil, nil
	}
	store.DirectDB = func() *sql.DB { return db.DB }
	return store, db
}

// limitSession is one session a token grant issues to person in client, live
// for an hour. Its rows are removed when the test ends.
func limitSession(t *testing.T, db *bun.DB, clientId, person string) NewAuthSession {
	t.Helper()
	sid, err := NewRandomId("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND id IN (?, ?)`,
			sid, "v1:identity:authSession:"+sid)
	})
	return NewAuthSession{
		SessionId:   sid,
		Subject:     person,
		TokenHash:   HashSessionToken("first-token-" + sid),
		Source:      "bff_exchange",
		UserId:      person,
		ClientLabel: "test",
		ExpiresAt:   time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
		ClientId:    clientId,
	}
}

// liveSessions is the count the limit compares with, read fresh.
func liveSessions(t *testing.T, store *Store, clientId, person string) int {
	t.Helper()
	n, err := store.liveClientSessions(context.Background(), clientId, person)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func limitPeople() (client, person string) {
	return "board-" + id.NewShortId(), "v1:identity:user:" + id.NewShortId()
}

// ONE SLOT LEFT, MANY ISSUERS, ONE SESSION. Sign-ins race for the last slot
// from two identity processes at once; exactly one gets it.
func TestIssuersRacingForTheLastSlotCreateOneSession(t *testing.T) {
	first, db := limitedStore(t)
	if first == nil {
		return
	}
	second, _ := limitedStore(t)
	client, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	if err := first.CreateClientAuthSession(ctx, 2, limitSession(t, db, client, person)); err != nil {
		t.Fatal(err)
	}

	const racers = 8
	sessions := make([]NewAuthSession, racers)
	for i := range sessions {
		sessions[i] = limitSession(t, db, client, person)
	}
	start := make(chan struct{})
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := range sessions {
		store := first
		if i%2 == 1 {
			store = second
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = store.CreateClientAuthSession(ctx, 2, sessions[i])
		}()
	}
	close(start)
	wg.Wait()

	won := 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
		case errors.Is(err, ErrSessionLimitReached):
		default:
			t.Errorf("racer %d failed for another reason: %v", i, err)
		}
	}
	if won != 1 {
		t.Fatalf("%d racers took the last slot, want exactly 1", won)
	}
	if n := liveSessions(t, second, client, person); n != 2 {
		t.Fatalf("live sessions = %d, want the limit, 2", n)
	}
}

// THE LIMIT COUNTS ONE CLIENT AND ONE PERSON. Another client's sessions,
// another person's, and the first-party sign-in's, which no client holds,
// take none of its slots.
func TestASessionLimitCountsOneClientAndOnePerson(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	client, person := limitPeople()
	other, someoneElse := limitPeople()
	ctx := ContextWithSystemActor(context.Background())

	if err := store.CreateClientAuthSession(ctx, 1, limitSession(t, db, client, person)); err != nil {
		t.Fatal(err)
	}
	firstParty := limitSession(t, db, "", person)
	if err := store.CreateAuthSession(ctx, firstParty.SessionId, firstParty.Subject, firstParty.TokenHash, "oidc_cookie",
		firstParty.UserId, "", firstParty.ClientLabel, firstParty.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateClientAuthSession(ctx, 1, limitSession(t, db, other, person)); err != nil {
		t.Fatalf("the person's session in another client was refused: %v", err)
	}
	if err := store.CreateClientAuthSession(ctx, 1, limitSession(t, db, client, someoneElse)); err != nil {
		t.Fatalf("another person's session in the client was refused: %v", err)
	}

	err := store.CreateClientAuthSession(ctx, 1, limitSession(t, db, client, person))
	if !errors.Is(err, ErrSessionLimitReached) {
		t.Fatalf("a second session at a limit of 1: %v, want ErrSessionLimitReached", err)
	}
	if n := liveSessions(t, store, client, person); n != 1 {
		t.Fatalf("live sessions of the person in the client = %d, want 1", n)
	}
}

// BOTH SPELLINGS OF A PERSON ARE ONE PERSON. The sign-in that creates a
// person writes the bare id, and later ones the canonical id; counting one
// spelling would give a person a second set of slots.
func TestBothSpellingsOfAPersonShareTheirSlots(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	client, _ := limitPeople()
	short := id.NewShortId()
	ctx := ContextWithSystemActor(context.Background())

	if err := store.CreateClientAuthSession(ctx, 1, limitSession(t, db, client, short)); err != nil {
		t.Fatal(err)
	}
	err := store.CreateClientAuthSession(ctx, 1, limitSession(t, db, client, "v1:identity:user:"+short))
	if !errors.Is(err, ErrSessionLimitReached) {
		t.Fatalf("the canonical spelling got a second slot: %v, want ErrSessionLimitReached", err)
	}
}

// A SLOT FREES WHEN ITS SESSION ENDS: when it is revoked, and when it is past
// its expiry.
func TestASlotFreesWhenItsSessionEnds(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	client, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())

	held := limitSession(t, db, client, person)
	if err := store.CreateClientAuthSession(ctx, 1, held); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeAuthSession(ctx, held.SessionId, "user_action"); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateClientAuthSession(ctx, 1, limitSession(t, db, client, person)); err != nil {
		t.Fatalf("the revoked session still held its slot: %v", err)
	}

	other, _ := limitPeople()
	expired := limitSession(t, db, other, person)
	expired.ExpiresAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	if err := store.CreateClientAuthSession(ctx, 0, expired); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateClientAuthSession(ctx, 1, limitSession(t, db, other, person)); err != nil {
		t.Fatalf("the expired session still held its slot: %v", err)
	}
}

// A LIMIT WITHOUT ITS GATE REFUSES THE SIGN-IN. Without the lock the count and
// the write are not one step, so a limit that cannot be held is not quietly
// skipped: the sign-in fails, for a reason other than the limit, and nothing
// is written.
func TestALimitWithoutItsGateRefusesTheSignIn(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	store.DirectDB = nil
	client, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())

	err := store.CreateClientAuthSession(ctx, 1, limitSession(t, db, client, person))
	if err == nil || errors.Is(err, ErrSessionLimitReached) {
		t.Fatalf("a limit with no gate: %v, want a failure that is not the limit", err)
	}
	if n := liveSessions(t, store, client, person); n != 0 {
		t.Fatalf("live sessions = %d after the refused sign-in, want 0", n)
	}
}

// NO LIMIT IS TODAY'S SIGN-IN: no gate is taken, so none is needed, and every
// session is written, each recording the client it was issued to.
func TestWithNoLimitEverySessionIsWritten(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	store.DirectDB = nil
	client, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())

	for i := 0; i < 3; i++ {
		if err := store.CreateClientAuthSession(ctx, 0, limitSession(t, db, client, person)); err != nil {
			t.Fatal(err)
		}
	}
	if n := liveSessions(t, store, client, person); n != 3 {
		t.Fatalf("live sessions = %d, want all 3", n)
	}
}
