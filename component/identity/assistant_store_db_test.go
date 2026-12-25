package identity

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// assistant_store_db_test.go -- the rows of a connection, over a real engine
// and a real database.
//
// POSTGRES-GATED for session_limit_db_test.go's reasons: what is under test is
// what the rows say, and that a limit and a one-time ticket hold when requests
// arrive together. Two stores over one database are two identity processes.

// forgetRow removes every version of one row when the test ends, under either
// spelling of its id.
func forgetRow(t *testing.T, db *bun.DB, concept, bare string) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept=? AND id IN (?, ?)`,
			concept, bare, concept+":"+bare)
	})
}

const helperChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

// helperState is the state of a request, which its sender chooses freely. It
// goes back to the client as it came, and must not reach into the statement
// that writes it.
const helperState = `s1", userId: "somebody\`

// helperCode is one code the made-up assistant gets for person, live for a
// minute.
func helperCode(t *testing.T, db *bun.DB, person string) NewAssistantAuthCode {
	t.Helper()
	codeId := id.NewShortId()
	forgetRow(t, db, "v1:identity:authCode", codeId)
	return NewAssistantAuthCode{
		CodeId: codeId, CodeHash: HashSessionToken("code-" + codeId),
		ClientId: helper.ClientId, RedirectURI: helper.RedirectURIs[0], State: helperState,
		CodeChallenge: helperChallenge, CodeChallengeMethod: "S256",
		UserId: person, IdentityId: "v1:identity:identity:" + id.NewShortId(),
		Account: "a1", Resource: helperDoor,
		ExpiresAt: time.Now().Add(time.Minute),
	}
}

// helperSession is one session the made-up assistant gets for person, live
// for an hour. Its Source is a person's sign-in's, which is not what the row
// may say.
func helperSession(t *testing.T, db *bun.DB, person string) NewAuthSession {
	t.Helper()
	in := limitSession(t, db, helper.ClientId, person)
	in.IdentityId = "v1:identity:identity:" + id.NewShortId()
	in.RefreshTokenHash = HashSessionToken("first-refresh-token-" + in.SessionId)
	in.Assistant, in.Account, in.Resource = helper.Assistant, "a1", helperDoor
	return in
}

// helperTicket is a ticket the approval page gets for person, live for as long
// as a ticket lives.
func helperTicket(t *testing.T, db *bun.DB, person string) ConnectTicketRow {
	t.Helper()
	ticketId := id.NewShortId()
	forgetRow(t, db, "v1:identity:connectTicket", ticketId)
	return ConnectTicketRow{
		ID: ticketId, TicketHash: HashSessionToken("ticket-" + ticketId), Purpose: "connect",
		ClientId: helper.ClientId, RedirectURI: helper.RedirectURIs[0], State: helperState,
		CodeChallenge: helperChallenge, CodeChallengeMethod: "S256", Resource: helperDoor,
		UserId: person, IdentityId: "v1:identity:identity:" + id.NewShortId(),
		ExpiresAt: time.Now().Add(ConnectTicketTTL),
	}
}

// connectHelper makes one connection of person under the default limit and
// returns its session's id, with the ids of the sessions it ended.
func connectHelper(t *testing.T, store *Store, db *bun.DB, person string) (sid string, replaced []string) {
	t.Helper()
	in := helperSession(t, db, person)
	replaced, err := store.CreateAssistantSession(ContextWithSystemActor(context.Background()), DefaultAssistantSessions, in)
	if err != nil {
		t.Fatal(err)
	}
	return in.SessionId, replaced
}

// connectionsOf lists the ids of the person's live assistant sessions, in the
// store's order.
func connectionsOf(t *testing.T, store *Store, person string) []string {
	t.Helper()
	rows, err := store.ListAssistantSessions(context.Background(), person)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, memqlengine.BareShortId(row.ID))
	}
	return ids
}

// shaped is the one row a query answers with, as its shape writes it. The
// store reads whole rows, so a field its shape leaves out is missed only by
// whoever gets the shaped answer.
func shaped(t *testing.T, ctx context.Context, store *Store, query string) map[string]any {
	t.Helper()
	res, err := store.Engine.Execute(ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	_, rows, err := res.ToAPIResult()
	if err != nil || len(rows) != 1 {
		t.Fatalf("%s: %d rows, %v; want one", query, len(rows), err)
	}
	return rows[0].GetStructValue().AsMap()
}

// atOnce runs fn n times, all released together, and returns when every run
// has.
func atOnce(n int, fn func(i int)) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			fn(i)
		})
	}
	close(start)
	wg.Wait()
}

// A CODE KEEPS WHAT WAS APPROVED: the account the assistant works in and the
// address it works at, beside the request's own challenge, callback and state.
func TestAssistantCodeRoundTrip(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	in := helperCode(t, db, person)
	if err := store.CreateAssistantAuthCode(ctx, in); err != nil {
		t.Fatal(err)
	}

	row, err := store.LookupAuthCodeByCodeHash(ctx, in.CodeHash)
	if err != nil || row == nil {
		t.Fatalf("the code is not found by its hash: %v %v", row, err)
	}
	got := NewAssistantAuthCode{
		CodeId: memqlengine.BareShortId(row.ID), CodeHash: row.CodeHash,
		ClientId: row.ClientId, RedirectURI: row.RedirectURI, State: row.State,
		CodeChallenge: row.CodeChallenge, CodeChallengeMethod: row.CodeChallengeMethod,
		UserId: row.UserId, IdentityId: row.IdentityId, Account: row.Account, Resource: row.Resource,
		ExpiresAt: in.ExpiresAt,
	}
	if got != in {
		t.Errorf("the code reads back as\n%+v\nwant\n%+v", got, in)
	}
	if !row.ExpiresAt.Equal(in.ExpiresAt) || !row.ConsumedAt.IsZero() {
		t.Errorf("expires %v, consumed %v; want %v and not consumed", row.ExpiresAt, row.ConsumedAt, in.ExpiresAt)
	}
	fields := shaped(t, auth.ContextWithInternalOrigin(ctx), store, `query authCodeByCodeHash(codeHash: `+dslJSONString(in.CodeHash)+`)`)
	if fields["account"] != "a1" || fields["resource"] != helperDoor {
		t.Errorf("its shape reads account=%v resource=%v", fields["account"], fields["resource"])
	}
}

// A SESSION SAYS WHAT CONNECTION IT IS: the client, the assistant's label, the
// account and the address. Its source is the assistant's own, whatever the
// caller put there.
func TestAssistantSessionRoundTrip(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	in := helperSession(t, db, person)
	if replaced, err := store.CreateAssistantSession(ctx, DefaultAssistantSessions, in); err != nil || len(replaced) != 0 {
		t.Fatalf("the first connection: replaced %v, %v", replaced, err)
	}

	row, err := store.LookupAuthSessionById(ctx, in.SessionId)
	if err != nil || row == nil {
		t.Fatalf("the session is not found by its id: %v %v", row, err)
	}
	want := in
	want.Source = "assistant"
	got := NewAuthSession{
		SessionId: memqlengine.BareShortId(row.ID), Subject: row.Subject, TokenHash: in.TokenHash, Source: row.Source,
		UserId: row.UserId, IdentityId: row.IdentityId, ClientLabel: row.ClientLabel,
		ExpiresAt: row.ExpiresAt.Format(time.RFC3339Nano), RefreshTokenHash: row.RefreshTokenHash,
		ClientId: row.ClientId, Assistant: row.Assistant, Account: row.Account, Resource: row.Resource,
	}
	if got != want {
		t.Errorf("the session reads back as\n%+v\nwant\n%+v", got, want)
	}
	if row.FirstAuthAt.IsZero() || !row.LastRefreshedAt.Equal(row.FirstAuthAt) || !row.RevokedAt.IsZero() {
		t.Errorf("connected at %v, last refreshed at %v, revoked at %v; want one time and none", row.FirstAuthAt, row.LastRefreshedAt, row.RevokedAt)
	}
	if byRefresh, err := store.LookupAuthSessionByRefreshTokenHash(ctx, in.RefreshTokenHash); err != nil || byRefresh == nil || byRefresh.ID != row.ID {
		t.Errorf("the session is not found by its first refresh token's hash: %v %v", byRefresh, err)
	}
	if byHash, err := store.LookupAuthSessionByTokenHash(ctx, in.TokenHash); err != nil || byHash == nil || byHash.ID != row.ID {
		t.Errorf("the session is not found by its first token's hash: %v %v", byHash, err)
	}
	fields := shaped(t, auth.ContextWithInternalOrigin(ctx), store, `query authSessionByTokenHash(tokenHash: `+dslJSONString(in.TokenHash)+`)`)
	if fields["clientId"] != helper.ClientId || fields["assistant"] != "helper" || fields["account"] != "a1" || fields["resource"] != helperDoor {
		t.Errorf("its shape reads clientId=%v assistant=%v account=%v resource=%v",
			fields["clientId"], fields["assistant"], fields["account"], fields["resource"])
	}
}

// AN ADMINISTRATOR SEES THAT A PERSON CONNECTED AN ASSISTANT, AND WHICH, but
// not the account it works in: which accounts a person belongs to is not part
// of managing their sessions. It is the shaped answer that is checked, since
// that is what a client receives.
func TestAnAdministratorsListNamesTheAssistantAndNotItsAccount(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	connectHelper(t, store, db, person)
	administrator := auth.ContextWithClientOrigin(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "v1:identity:user:" + id.NewShortId(), Role: auth.RoleAdmin}))

	row := shaped(t, administrator, store, fmt.Sprintf(`query sessionsForSubjectAdmin(subject: %s)`, dslJSONString(person)))
	if row["source"] != "assistant" || row["assistant"] != "helper" || row["clientId"] != helper.ClientId {
		t.Errorf("the list reads source=%v assistant=%v clientId=%v", row["source"], row["assistant"], row["clientId"])
	}
	for _, field := range []string{"account", "resource"} {
		if value, ok := row[field]; ok {
			t.Errorf("the list holds %s, %v", field, value)
		}
	}
}

// ONE MORE THAN THE LIMIT ENDS THE OLDEST, and says which it was.
func TestTheSixthConnectionEndsTheOldest(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	var made []string
	for i := 1; i <= 5; i++ {
		sid, replaced := connectHelper(t, store, db, person)
		if len(replaced) != 0 {
			t.Fatalf("connection %d ended %v, with room for it", i, replaced)
		}
		made = append(made, sid)
	}

	sixth, replaced := connectHelper(t, store, db, person)
	if !slices.Equal(replaced, made[:1]) {
		t.Fatalf("the sixth connection ended %v, want the first, %v", replaced, made[:1])
	}
	found, revoked, reason, err := store.SessionRevocation(context.Background(), made[0])
	if err != nil || !found || !revoked || reason != "replaced" {
		t.Errorf("the first: found=%v revoked=%v reason=%q err=%v, want revoked as replaced", found, revoked, reason, err)
	}
	if got, want := connectionsOf(t, store, person), []string{sixth, made[4], made[3], made[2], made[1]}; !slices.Equal(got, want) {
		t.Errorf("live, newest first: %v, want %v", got, want)
	}
}

// THE OLDEST IS THE ONE CONNECTED FIRST, however recently it was used. A
// refresh writes a new version of the row, which changes neither when the
// person connected nor what the connection is.
func TestTheSixthConnectionEndsTheOldestThoughItWasJustRefreshed(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	var made []string
	for range 5 {
		sid, _ := connectHelper(t, store, db, person)
		made = append(made, sid)
	}
	expires := time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339Nano)
	if err := store.RotateAuthSession(ctx, made[0], HashSessionToken("refresh-"+made[0]), "", expires); err != nil {
		t.Fatal(err)
	}

	row, err := store.LookupAuthSessionById(ctx, made[0])
	if err != nil || row == nil {
		t.Fatalf("the refreshed session is not found: %v %v", row, err)
	}
	if row.Source != "assistant" || row.ClientId != helper.ClientId || row.Assistant != "helper" || row.Account != "a1" || row.Resource != helperDoor {
		t.Errorf("a refresh changed what the connection is: %+v", row)
	}
	if _, replaced := connectHelper(t, store, db, person); !slices.Equal(replaced, made[:1]) {
		t.Errorf("the sixth connection ended %v, want the first, %v", replaced, made[:1])
	}
}

// CONNECTIONS MADE AT ONCE STAY WITHIN THE LIMIT. They arrive together at two
// identity processes, one slot free; five are live afterwards, and each of the
// others was ended once.
func TestAssistantSessionsMadeAtOnceStayWithinTheLimit(t *testing.T) {
	first, db := limitedStore(t)
	if first == nil {
		return
	}
	second, _ := limitedStore(t)
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	for range 4 {
		connectHelper(t, first, db, person)
	}

	const racers = 8
	sessions := make([]NewAuthSession, racers)
	for i := range sessions {
		sessions[i] = helperSession(t, db, person)
	}
	replaced := make([][]string, racers)
	errs := make([]error, racers)
	atOnce(racers, func(i int) {
		replaced[i], errs[i] = []*Store{first, second}[i%2].CreateAssistantSession(ctx, DefaultAssistantSessions, sessions[i])
	})

	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	if live := connectionsOf(t, second, person); len(live) != 5 {
		t.Errorf("%d connections are live, want the limit, 5", len(live))
	}
	ended := slices.Concat(replaced...)
	slices.Sort(ended)
	if distinct := slices.Compact(slices.Clone(ended)); len(ended) != 7 || len(distinct) != 7 {
		t.Errorf("%d endings of %d sessions, want 7 of 7", len(ended), len(distinct))
	}
}

// A PERSON'S SIGN-INS AND THEIR ASSISTANTS ARE LIMITED APART, even when one
// client holds both. Connections past their limit end no sign-in, and take
// none of the sign-ins' slots.
func TestAssistantSessionsAndSignInsAreLimitedApart(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	signIn := limitSession(t, db, helper.ClientId, person)
	if err := store.CreateClientAuthSession(ctx, 2, signIn); err != nil {
		t.Fatal(err)
	}
	for range 6 {
		connectHelper(t, store, db, person)
	}

	if _, revoked, reason, err := store.SessionRevocation(ctx, signIn.SessionId); err != nil || revoked {
		t.Errorf("the connections ended the person's own sign-in: revoked=%v reason=%q err=%v", revoked, reason, err)
	}
	if err := store.CreateClientAuthSession(ctx, 2, limitSession(t, db, helper.ClientId, person)); err != nil {
		t.Errorf("the connections took a sign-in's slot: %v", err)
	}
	if err := store.CreateClientAuthSession(ctx, 2, limitSession(t, db, helper.ClientId, person)); !errors.Is(err, ErrSessionLimitReached) {
		t.Errorf("a third sign-in at a limit of 2: %v, want ErrSessionLimitReached", err)
	}
	if live := connectionsOf(t, store, person); len(live) != 5 {
		t.Errorf("%d connections are live after the sign-ins, want 5", len(live))
	}
}

// THE LIMIT COUNTS ONE CLIENT AND ONE PERSON, and a person is one person in
// either spelling of their id.
func TestAnAssistantLimitCountsOneClientAndOnePerson(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	otherClient, person := limitPeople()
	_, someoneElse := limitPeople()
	connect := func(clientId, person string) (sid string, replaced []string) {
		t.Helper()
		in := helperSession(t, db, person)
		in.ClientId = clientId
		replaced, err := store.CreateAssistantSession(ContextWithSystemActor(context.Background()), 1, in)
		if err != nil {
			t.Fatal(err)
		}
		return in.SessionId, replaced
	}

	first, _ := connect(helper.ClientId, memqlengine.BareShortId(person))
	if _, replaced := connect(otherClient, person); len(replaced) != 0 {
		t.Errorf("a connection of another client ended %v", replaced)
	}
	if _, replaced := connect(helper.ClientId, someoneElse); len(replaced) != 0 {
		t.Errorf("another person's connection ended %v", replaced)
	}
	if _, replaced := connect(helper.ClientId, person); !slices.Equal(replaced, []string{first}) {
		t.Errorf("a second connection at a limit of 1 ended %v, want the first, %s", replaced, first)
	}
}

// A LOWERED LIMIT HOLDS FROM THE NEXT CONNECTION ON, which ends every session
// beyond it, the oldest first. A limit nobody set is the default one, never
// none.
func TestAnAssistantLimitThatWasLoweredEndsEveryOneBeyondIt(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	var made []string
	connect := func(limit int) (replaced []string) {
		t.Helper()
		in := helperSession(t, db, person)
		replaced, err := store.CreateAssistantSession(ctx, limit, in)
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, in.SessionId)
		return replaced
	}
	for range 5 {
		connect(0)
	}
	if replaced := connect(0); !slices.Equal(replaced, made[:1]) {
		t.Fatalf("the sixth connection with no limit set ended %v, want the first, %v", replaced, made[:1])
	}
	if replaced := connect(2); !slices.Equal(replaced, made[1:5]) {
		t.Errorf("a connection at a limit of 2 ended %v, want %v", replaced, made[1:5])
	}
	if got, want := connectionsOf(t, store, person), []string{made[6], made[5]}; !slices.Equal(got, want) {
		t.Errorf("live, newest first: %v, want %v", got, want)
	}
}

// failingOn is an engine that fails every call of one construct.
type failingOn struct {
	EngineExecutor
	construct string
}

func (e failingOn) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(query, e.construct+"(") {
		return nil, errors.New("the engine failed")
	}
	return e.EngineExecutor.Execute(ctx, query)
}

// A SESSION THAT ENDED IS REPORTED, even when the connection it made room for
// then fails: it is ended either way, and the caller records it.
func TestAnAssistantSessionEndedForNothingIsStillReported(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	first, _ := connectHelper(t, store, db, person)
	store.Engine = failingOn{store.Engine, "createAssistantAuthSession"}

	replaced, err := store.CreateAssistantSession(ContextWithSystemActor(context.Background()), 1, helperSession(t, db, person))
	if err == nil || !slices.Equal(replaced, []string{first}) {
		t.Errorf("replaced %v, %v; want the first, %s, and a failure", replaced, err, first)
	}
}

// One that somebody else ended at that moment made room as well, and is not
// reported: whoever ended it records it.
func TestAnAssistantSessionEndedByAnotherIsNotReported(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	first, _ := connectHelper(t, store, db, person)
	ctx, engine := ContextWithSystemActor(context.Background()), store.Engine
	store.Engine = &overtaken{EngineExecutor: engine, times: 1, by: func() {
		if _, err := (&Store{Engine: engine}).RevokeAuthSession(ctx, first, "user_action"); err != nil {
			t.Error(err)
		}
	}}

	in := helperSession(t, db, person)
	replaced, err := store.CreateAssistantSession(ctx, 1, in)
	if err != nil || len(replaced) != 0 {
		t.Errorf("replaced %v, %v; want none", replaced, err)
	}
	if live := connectionsOf(t, store, person); !slices.Equal(live, []string{in.SessionId}) {
		t.Errorf("live: %v, want the new one alone, %s", live, in.SessionId)
	}
	if _, revoked, reason, err := store.SessionRevocation(ctx, first); err != nil || !revoked || reason != "user_action" {
		t.Errorf("the first: revoked=%v reason=%q err=%v, want as the person ended it", revoked, reason, err)
	}
}

// A LIMIT THAT CANNOT BE HELD REFUSES THE CONNECTION. Without its lock the
// ending and the write are not one step, so neither is done.
func TestAnAssistantLimitWithoutItsGateRefusesTheConnection(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	first, _ := connectHelper(t, store, db, person)
	store.DirectDB = nil

	replaced, err := store.CreateAssistantSession(ContextWithSystemActor(context.Background()), 1, helperSession(t, db, person))
	if err == nil || len(replaced) != 0 {
		t.Errorf("with no gate: replaced %v, %v; want a failure that ended nothing", replaced, err)
	}
	if live := connectionsOf(t, store, person); !slices.Equal(live, []string{first}) {
		t.Errorf("live after the refusal: %v, want the first alone, %s", live, first)
	}
}

// A PERSON'S CONNECTIONS ARE THEIR LIVE ASSISTANT SESSIONS: not their own
// sign-ins, not a connection that ended or ran out, not somebody else's. Every
// one is listed, past the read's first page too.
func TestListAssistantSessions(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	_, someoneElse := limitPeople()
	ctx := ContextWithSystemActor(context.Background())

	if err := store.CreateClientAuthSession(ctx, 0, limitSession(t, db, helper.ClientId, person)); err != nil {
		t.Fatal(err)
	}
	ended, _ := connectHelper(t, store, db, person)
	if _, err := store.RevokeAuthSession(ctx, ended, "user_action"); err != nil {
		t.Fatal(err)
	}
	ranOut := helperSession(t, db, person)
	ranOut.ExpiresAt = time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
	if _, err := store.CreateAssistantSession(ctx, 100, ranOut); err != nil {
		t.Fatal(err)
	}
	connectHelper(t, store, db, someoneElse)

	var want []string
	for range 52 {
		in := helperSession(t, db, person)
		if _, err := store.CreateAssistantSession(ctx, 100, in); err != nil {
			t.Fatal(err)
		}
		want = append([]string{in.SessionId}, want...)
	}
	for _, spelled := range []string{person, memqlengine.BareShortId(person)} {
		if got := connectionsOf(t, store, spelled); !slices.Equal(got, want) {
			t.Errorf("connections of %s:\n%v\nwant, newest first:\n%v", spelled, got, want)
		}
	}
	if got := connectionsOf(t, store, ""); len(got) != 0 {
		t.Errorf("nobody has connections: %v", got)
	}
}

// WHAT ENDS A PERSON'S SESSIONS ENDS AN ASSISTANT'S TOO. "Sign out everywhere"
// and ending one session go by the caller's own list, an administrator by the
// person's; both hold the connection, and it stops when its row is revoked. (A
// changed role and a deactivated person are judged by the person, not by the
// session: verifier/assistant_test.go.)
func TestAnAssistantSessionIsInEveryListSessionsAreEndedFrom(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	sid, _ := connectHelper(t, store, db, person)
	administrator := auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: "v1:identity:user:" + id.NewShortId(), Role: auth.RoleOwner})

	for name, list := range map[string]struct {
		ctx   context.Context
		query string
	}{
		"the person's own, to end": {auth.ContextWithUserActor(context.Background(), person), `query authSessionsForSelfIncludingRevoked()`},
		"the administrator's":      {administrator, fmt.Sprintf(`query sessionsForSubjectAdmin(subject: %s)`, dslJSONString(memqlengine.BareShortId(person)))},
	} {
		nodes, err := store.executeAndExtract(list.ctx, list.query)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(nodes) != 1 || memqlengine.BareShortId(nodes[0].GetId()) != sid {
			t.Errorf("%s: %v, want the connection %s", name, nodes, sid)
		}
	}
	if _, err := store.RevokeAuthSession(ContextWithSystemActor(context.Background()), sid, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, revoked, reason, err := store.SessionRevocation(context.Background(), sid); err != nil || !revoked || reason != "admin" {
		t.Errorf("after an administrator ended it: revoked=%v reason=%q err=%v", revoked, reason, err)
	}
	if live := connectionsOf(t, store, person); len(live) != 0 {
		t.Errorf("an ended connection is still listed: %v", live)
	}
}

// A PERSON'S OWN LIST OF SESSIONS NAMES THE ASSISTANT, so an assistant's
// session does not read as one of their devices. It is the shaped answer that
// is checked, since that is what a client receives.
func TestAPersonsSessionListNamesTheAssistant(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	connectHelper(t, store, db, person)

	row := shaped(t, auth.ContextWithClientOrigin(auth.ContextWithUserActor(context.Background(), person)), store, `query authSessionsForSelf()`)
	if row["source"] != "assistant" || row["assistant"] != "helper" || row["clientId"] != helper.ClientId {
		t.Errorf("the list reads source=%v assistant=%v clientId=%v", row["source"], row["assistant"], row["clientId"])
	}
	for field := range row {
		if strings.Contains(strings.ToLower(field), "hash") {
			t.Errorf("the list holds %s", field)
		}
	}
}

// A PERSON'S OWN SIGN-IN WRITES NO FIELD OF A CONNECTION, not even an empty
// one. While an instance is upgraded, a node of the release before may redeem
// the code or refresh the session, and it refuses to write a row that holds a
// field it does not know.
func TestAPersonsOwnSignInWritesNoAssistantFields(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	code := helperCode(t, db, person)
	if err := store.CreateAuthCode(ctx, code.CodeId, code.CodeHash, code.ClientId, code.RedirectURI, code.State,
		code.CodeChallenge, code.CodeChallengeMethod, code.UserId, code.IdentityId, "", code.ExpiresAt.UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	session := helperSession(t, db, person)
	if err := store.CreateClientAuthSession(ctx, 0, session); err != nil {
		t.Fatal(err)
	}

	for concept, bare := range map[string]string{"v1:identity:authCode": code.CodeId, "v1:identity:authSession": session.SessionId} {
		var written, naming int
		if err := db.NewRaw(`SELECT count(*), count(*) FILTER (WHERE jsonb_exists_any(payload, ARRAY['assistant','account','resource']))
			FROM "MemoryNodes" WHERE id=?`, concept+":"+bare).Scan(context.Background(), &written, &naming); err != nil {
			t.Fatal(err)
		}
		if written != 1 || naming != 0 {
			t.Errorf("%s: %d rows, %d with a connection's field; want 1 and 0", concept, written, naming)
		}
	}
	row, err := store.LookupAuthCodeByCodeHash(ctx, code.CodeHash)
	if err != nil || row == nil || row.Account != "" || row.Resource != "" {
		t.Errorf("a code nobody approved an assistant with reads as %+v, %v", row, err)
	}
}

// A TICKET WORKS ONCE, and keeps the request it was made for until then.
func TestAConnectTicketWorksOnce(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	in := helperTicket(t, db, person)
	if err := store.CreateConnectTicket(ctx, in); err != nil {
		t.Fatal(err)
	}

	row, err := store.LookupConnectTicket(ctx, in.TicketHash)
	if err != nil || row == nil {
		t.Fatalf("the ticket is not found by its hash: %v %v", row, err)
	}
	if !row.ExpiresAt.Equal(in.ExpiresAt) {
		t.Errorf("expires %v, want %v", row.ExpiresAt, in.ExpiresAt)
	}
	got := *row
	got.ID, got.ExpiresAt = memqlengine.BareShortId(row.ID), in.ExpiresAt
	if got != in {
		t.Errorf("the ticket reads back as\n%+v\nwant\n%+v", got, in)
	}
	fields := shaped(t, auth.ContextWithInternalOrigin(ctx), store,
		`query connectTicketByHash(ticketHash: `+dslJSONString(in.TicketHash)+`)`)
	for _, name := range []string{"id", "ticketHash", "purpose", "clientId", "redirectURI", "state", "codeChallenge",
		"codeChallengeMethod", "resource", "userId", "identityId", "expiresAt", "consumedAt", "createdAt"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("its shape leaves out %s", name)
		}
	}

	if err := store.ConsumeConnectTicket(ctx, row.ID); err != nil {
		t.Fatalf("the first use: %v", err)
	}
	if err := store.ConsumeConnectTicket(ctx, row.ID); !errors.Is(err, ErrConnectTicketAlreadyConsumed) {
		t.Errorf("the second use: %v, want ErrConnectTicketAlreadyConsumed", err)
	}
	if row, err := store.LookupConnectTicket(ctx, in.TicketHash); err != nil || row == nil || row.ConsumedAt.IsZero() {
		t.Errorf("a used ticket reads as %+v, %v; want when it was used", row, err)
	}

	if row, err := store.LookupConnectTicket(ctx, HashSessionToken("nobody's")); err != nil || row != nil {
		t.Errorf("a hash no ticket has found %+v, %v", row, err)
	}
	if err := store.ConsumeConnectTicket(ctx, id.NewShortId()); !errors.Is(err, ErrConnectTicketNotFound) {
		t.Errorf("a ticket that does not exist: %v, want ErrConnectTicketNotFound", err)
	}
}

// TWO USES AT ONCE ARE STILL ONE. The same ticket arrives several times
// together at two identity processes; exactly one of them uses it.
func TestAConnectTicketUsedManyTimesAtOnceWorksOnce(t *testing.T) {
	first, _, db := standingReplica(t)
	if first == nil {
		return
	}
	second, _, _ := standingReplica(t)
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	for range 5 {
		in := helperTicket(t, db, person)
		if err := first.CreateConnectTicket(ctx, in); err != nil {
			t.Fatal(err)
		}
		errs := make([]error, 8)
		atOnce(len(errs), func(i int) {
			errs[i] = []*Store{first, second}[i%2].ConsumeConnectTicket(ctx, in.ID)
		})
		won := 0
		for i, err := range errs {
			switch {
			case err == nil:
				won++
			case !errors.Is(err, ErrConnectTicketAlreadyConsumed):
				t.Errorf("use %d failed for another reason: %v", i, err)
			}
		}
		if won != 1 {
			t.Fatalf("the ticket worked %d times, want once", won)
		}
	}
}

// A TICKET LIVES FIVE MINUTES, used or not: a person who takes four and a half
// over the page still finishes, and one who takes longer starts again.
func TestAConnectTicketLivesFiveMinutes(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	madeAgo := func(ago time.Duration) ConnectTicketRow {
		in := helperTicket(t, db, person)
		in.ExpiresAt = time.Now().Add(-ago).Add(ConnectTicketTTL)
		if err := store.CreateConnectTicket(ctx, in); err != nil {
			t.Fatal(err)
		}
		return in
	}

	if err := store.ConsumeConnectTicket(ctx, madeAgo(4*time.Minute+30*time.Second).ID); err != nil {
		t.Errorf("a ticket made four and a half minutes ago: %v, want it to work", err)
	}
	in := madeAgo(5*time.Minute + time.Second)
	if err := store.ConsumeConnectTicket(ctx, in.ID); !errors.Is(err, ErrConnectTicketExpired) {
		t.Errorf("a ticket made five minutes and a second ago: %v, want ErrConnectTicketExpired", err)
	}
	if row, err := store.LookupConnectTicket(ctx, in.TicketHash); err != nil || row == nil || !row.ConsumedAt.IsZero() {
		t.Errorf("after the refusal the ticket reads as %+v, %v; want it not used", row, err)
	}
}

// THE LIST OF CONNECTIONS HAS A TICKET TOO, and so has replacing the master key,
// where one lives for an hour. Neither names a client, and reading one, however
// often, does not use it up.
func TestAConnectTicketMayNameNoClient(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	for purpose, works := range map[string]time.Duration{"connections": ConnectTicketTTL, "master-key": time.Hour} {
		whole := helperTicket(t, db, person)
		in := ConnectTicketRow{ID: whole.ID, TicketHash: whole.TicketHash, Purpose: purpose,
			UserId: whole.UserId, IdentityId: whole.IdentityId, ExpiresAt: time.Now().Add(works).UTC().Truncate(time.Microsecond)}
		if err := store.CreateConnectTicket(ctx, in); err != nil {
			t.Errorf("a ticket for %s: %v", purpose, err)
			continue
		}
		want := in
		want.ID = "v1:identity:connectTicket:" + in.ID
		for range 2 {
			if row, err := store.LookupConnectTicket(ctx, in.TicketHash); err != nil || row == nil || *row != want {
				t.Errorf("the ticket for %s reads as %+v, %v; want %+v", purpose, row, err, want)
			}
		}
	}
}

// A ROW IS WRITTEN WHOLE OR NOT AT ALL, and holds a secret's hash, never the
// secret. A connection that is refused ends none that stand.
func TestAnAssistantRowOrConnectTicketWithAPartMissingIsRefused(t *testing.T) {
	store, db := limitedStore(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	_, someoneElse := limitPeople()
	ctx := ContextWithSystemActor(context.Background())

	for name, spoil := range map[string]func(*NewAssistantAuthCode){
		"no id":             func(in *NewAssistantAuthCode) { in.CodeId = "" },
		"the code in clear": func(in *NewAssistantAuthCode) { in.CodeHash = "code-" + in.CodeId },
		"no client":         func(in *NewAssistantAuthCode) { in.ClientId = "" },
		"no callback":       func(in *NewAssistantAuthCode) { in.RedirectURI = "" },
		"no challenge":      func(in *NewAssistantAuthCode) { in.CodeChallenge = "" },
		"no method":         func(in *NewAssistantAuthCode) { in.CodeChallengeMethod = "" },
		"no person":         func(in *NewAssistantAuthCode) { in.UserId = "" },
		"no passkey":        func(in *NewAssistantAuthCode) { in.IdentityId = "" },
		"no account":        func(in *NewAssistantAuthCode) { in.Account = " " },
		"no resource":       func(in *NewAssistantAuthCode) { in.Resource = "" },
		"no expiry":         func(in *NewAssistantAuthCode) { in.ExpiresAt = time.Time{} },
	} {
		in := helperCode(t, db, person)
		spoil(&in)
		if err := store.CreateAssistantAuthCode(ctx, in); err == nil {
			t.Errorf("a code with %s was written", name)
		}
		if row, err := store.LookupAuthCodeByCodeHash(ctx, in.CodeHash); err != nil || row != nil {
			t.Errorf("a code with %s: %+v, %v; want no row", name, row, err)
		}
	}

	standing, _ := connectHelper(t, store, db, person)
	for name, spoil := range map[string]func(*NewAuthSession){
		"no id":              func(in *NewAuthSession) { in.SessionId = "" },
		"the token in clear": func(in *NewAuthSession) { in.TokenHash = "first-token-" + in.SessionId },
		"no refresh token":   func(in *NewAuthSession) { in.RefreshTokenHash = "" },
		"a refresh token in clear": func(in *NewAuthSession) {
			in.RefreshTokenHash = "first-refresh-token-" + in.SessionId
		},
		"no subject":         func(in *NewAuthSession) { in.Subject = "" },
		"no person":          func(in *NewAuthSession) { in.UserId = "" },
		"two persons":        func(in *NewAuthSession) { in.Subject = someoneElse },
		"no client":          func(in *NewAuthSession) { in.ClientId = "" },
		"no assistant":       func(in *NewAuthSession) { in.Assistant = "" },
		"no account":         func(in *NewAuthSession) { in.Account = "" },
		"no resource":        func(in *NewAuthSession) { in.Resource = "" },
		"no expiry":          func(in *NewAuthSession) { in.ExpiresAt = "" },
		"an unusable expiry": func(in *NewAuthSession) { in.ExpiresAt = "in an hour" },
	} {
		in := helperSession(t, db, person)
		spoil(&in)
		if replaced, err := store.CreateAssistantSession(ctx, 1, in); err == nil || len(replaced) != 0 {
			t.Errorf("a session with %s: replaced %v, %v; want a refusal that ended nothing", name, replaced, err)
		}
	}
	if live := connectionsOf(t, store, person); !slices.Equal(live, []string{standing}) {
		t.Errorf("live after the refusals: %v, want the one that stood, %s", live, standing)
	}

	for name, spoil := range map[string]func(*ConnectTicketRow){
		"no id":               func(in *ConnectTicketRow) { in.ID = "" },
		"the ticket in clear": func(in *ConnectTicketRow) { in.TicketHash = "ticket-" + in.ID },
		"no purpose":          func(in *ConnectTicketRow) { in.Purpose = "" },
		"an unknown purpose":  func(in *ConnectTicketRow) { in.Purpose = "sign-in" },
		"no client":           func(in *ConnectTicketRow) { in.ClientId = "" },
		"no callback":         func(in *ConnectTicketRow) { in.RedirectURI = "" },
		"no challenge":        func(in *ConnectTicketRow) { in.CodeChallenge = "" },
		"no method":           func(in *ConnectTicketRow) { in.CodeChallengeMethod = " " },
		"no resource":         func(in *ConnectTicketRow) { in.Resource = "" },
		"no person":           func(in *ConnectTicketRow) { in.UserId = "" },
		"no passkey":          func(in *ConnectTicketRow) { in.IdentityId = "" },
		"no expiry":           func(in *ConnectTicketRow) { in.ExpiresAt = time.Time{} },
	} {
		in := helperTicket(t, db, person)
		spoil(&in)
		if err := store.CreateConnectTicket(ctx, in); err == nil {
			t.Errorf("a ticket with %s was written", name)
		}
		if row, err := store.LookupConnectTicket(ctx, in.TicketHash); err != nil || row != nil {
			t.Errorf("a ticket with %s: %+v, %v; want no row", name, row, err)
		}
	}

	// A request need not carry a state, so a ticket without one is whole.
	stateless := helperTicket(t, db, person)
	stateless.State = ""
	if err := store.CreateConnectTicket(ctx, stateless); err != nil {
		t.Errorf("a ticket of a request that has no state: %v", err)
	}
}

// ONLY THE SERVER CALLS THESE CONSTRUCTS, AND ONLY IT WRITES A TICKET. A ticket
// a caller could write would approve an assistant as anybody it names, so not
// even an owner may write one, by name or as a bare insert. And nobody reads one,
// the owner included.
func TestAssistantConstructsAndConnectTicketsAreTheServersAlone(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	_, person := limitPeople()
	in := helperTicket(t, db, person)
	if err := store.CreateConnectTicket(ContextWithSystemActor(context.Background()), in); err != nil {
		t.Fatal(err)
	}
	callerOf := func(role auth.Role) context.Context {
		who := "v1:identity:user:" + id.NewShortId()
		ctx := auth.ContextWithToken(context.Background(), &auth.TokenInfo{Subject: who})
		return auth.ContextWithClientOrigin(auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: who, Role: role}))
	}

	expires := dslJSONString(time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano))
	hash := dslJSONString(HashSessionToken("a caller's own"))
	for construct, call := range map[string]string{
		"createAssistantAuthCode": `mutation createAssistantAuthCode(codeId: "c1", codeHash: ` + hash + `, clientId: "c", redirectURI: "r", codeChallenge: "x",
			codeChallengeMethod: "S256", userId: "u1", identityId: "i1", account: "a1", resource: "d", expiresAt: ` + expires + `)`,
		"createAssistantAuthSession": `mutation createAssistantAuthSession(sessionId: "s1", subject: "u1", tokenHash: ` + hash + `, refreshTokenHash: ` + hash + `, userId: "u1",
			clientId: "c", assistant: "helper", account: "a1", resource: "d", expiresAt: ` + expires + `)`,
		"createConnectTicket": `mutation createConnectTicket(ticketId: "t1", ticketHash: ` + hash + `, purpose: "connect", userId: "u1", identityId: "i1",
			expiresAt: ` + expires + `)`,
		"consumeConnectTicket":     `mutation consumeConnectTicket(ticketId: ` + dslJSONString(in.ID) + `)`,
		"assistantSessionsForUser": `query assistantSessionsForUser(userId: "u1")`,
		"connectTicketByHash":      `query connectTicketByHash(ticketHash: ` + dslJSONString(in.TicketHash) + `)`,
		"connectTicketById":        `query connectTicketById(ticketId: ` + dslJSONString(in.ID) + `)`,
	} {
		_, err := store.Engine.Execute(callerOf(auth.RoleOwner), call)
		if want := fmt.Sprintf("function %q is server-only", construct); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s from a client: %v, want %q", construct, err, want)
		}
	}

	forged := id.NewShortId()
	forgetRow(t, db, "v1:identity:connectTicket", forged)
	_, err := store.Engine.Execute(callerOf(auth.RoleOwner), fmt.Sprintf(
		`insert("v1:identity:connectTicket", id=%s, payload={"ticketHash":%s,"purpose":"connect","userId":"u1","identityId":"i1","expiresAt":%s})`,
		dslJSONString(forged), hash, expires))
	if err == nil || !strings.Contains(err.Error(), "@serverWritten") {
		t.Errorf("a ticket inserted by an owner: %v, want the refusal of a server-written row", err)
	}
	for _, role := range []auth.Role{auth.RoleOwner, auth.RoleAdmin} {
		nodes, err := store.executeAndExtract(callerOf(role), `concept==v1:identity:connectTicket`)
		if err != nil || len(nodes) != 0 {
			t.Errorf("a caller with the role %s reads %d tickets, %v; want none", role, len(nodes), err)
		}
	}
}
