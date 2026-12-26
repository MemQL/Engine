package http

// passkeys_db_test.go -- a person removes a passkey on the page at /passkeys, and the owner of
// the instance somebody else's: driven as that page drives it, on two sign-in nodes over one
// database.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/oidc"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// newAtPasskeys is a person at their page, or nil when there is no database to run on.
func newAtPasskeys(t *testing.T) *atConnections {
	t.Helper()
	c := newAtConnections(t)
	if c != nil {
		c.ask = WebAuthnLoginBeginRequest{Purpose: "passkeys"}
	}
	return c
}

func (c *connecting) removes(ticket, address, passkey string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.post("/passkeys/remove", map[string]string{"ticket": ticket, "address": address, "passkeyId": passkey})
}

func (c *connecting) finds(ticket, address string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.post("/passkeys/find", map[string]string{"ticket": ticket, "address": address})
}

// passkeysShown requires an answer with passkeys, and returns it with their ids in its order.
func (c *connecting) passkeysShown(rec *httptest.ResponseRecorder) (WebAuthnLoginFinishResponse, []string) {
	c.t.Helper()
	require.Equal(c.t, http.StatusOK, rec.Code, rec.Body.String())
	setsNoCookie(c.t, "a list of passkeys", rec)
	require.Equal(c.t, "no-store", rec.Header().Get("Cache-Control"))
	var answer WebAuthnLoginFinishResponse
	require.NoError(c.t, json.Unmarshal(rec.Body.Bytes(), &answer))
	require.True(c.t, answer.Success)
	require.NotNil(c.t, answer.Passkeys, "an answer without a list: %s", rec.Body)
	ids := []string{}
	for _, passkey := range answer.Passkeys {
		ids = append(ids, "v1:identity:identity:"+passkey.ID)
	}
	return answer, ids
}

func (c *connecting) notShownPasskeys(rec *httptest.ResponseRecorder, status int, code, reason string) identity.AuditEvent {
	c.t.Helper()
	return c.refusedAs("passkeys_refused", rec, status, code, reason)
}

// removals is what the audit log says of the person's passkeys that were removed.
func (c *atConnections) removals(person string) (entries []map[string]any) {
	c.t.Helper()
	return entriesAbout(c.t, c.db, "passkey_removed", person)
}

// entriesAbout is what the audit log has of one action and one person, the first one first.
func entriesAbout(t *testing.T, db *bun.DB, action, person string) (entries []map[string]any) {
	t.Helper()
	var rows []string
	require.NoError(t, db.NewRaw(`SELECT payload::text FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' = ? AND payload->'detail'->>'userId' = ? ORDER BY "createdAt"`, action, person).
		Scan(context.Background(), &rows))
	for _, row := range rows {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(row), &entry))
		entries = append(entries, entry)
	}
	return entries
}

// is changes the person's row where it is stored.
func (c *atConnections) is(fields string) {
	c.t.Helper()
	_, err := c.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || ?::jsonb WHERE concept='v1:identity:user' AND id=?`, fields, c.person)
	require.NoError(c.t, err)
}

// THE PROOF: somebody has two passkeys and removes the one that they no longer have. It opens
// nothing from then on, on no node, and what was signed in with it is over.
func TestAPersonRemovesAPasskeyThatTheyNoLongerHave(t *testing.T) {
	c := newAtPasskeys(t)
	if c == nil {
		return
	}
	mine := passkeysOf(t, c.db, c.person)[0]
	gone, lost := anotherPasskey(t, c.nodes[0], c.person)
	c.forgetSessionsOf(c.person)
	signedIn := func(with string) (session string) {
		session = id.NewShortId()
		require.NoError(t, c.nodes[0].Store.CreateAuthSession(identity.ContextWithSystemActor(context.Background()), session, c.person,
			identity.HashSessionToken("first"), "bff_exchange", c.person, with, "A browser", time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)))
		return session
	}
	session, byLetter, other := signedIn(lost), signedIn(""), signedIn(mine)

	rec := c.connect()
	answer, shown := c.passkeysShown(rec)
	require.Equal(t, []string{lost, mine}, shown, "the latest added first")
	require.NotEmpty(t, answer.Ticket)
	require.False(t, answer.AnybodysPasskeys)
	// The names that the page's script reads.
	require.JSONEq(t, `{"success": true, "ticket": "`+answer.Ticket+`", "passkeys": [
		{"id": "`+answer.Passkeys[0].ID+`", "label": "Another one", "since": "`+answer.Passkeys[0].Since+`"},
		{"id": "`+answer.Passkeys[1].ID+`", "label": "Ana's phone", "since": "`+answer.Passkeys[1].Since+`", "touched": true}]}`, rec.Body.String())
	require.Zero(t, codesOf(t, c.db, c.person), "the touch is no sign-in")

	c.node = c.nodes[1]
	left, shown := c.passkeysShown(c.removes(answer.Ticket, "", answer.Passkeys[0].ID))
	require.Equal(t, []string{mine}, shown)
	require.Empty(t, left.Ticket, "the page has its ticket")
	require.NotEmpty(t, left.Passkeys[0].LastUsed, "it was used a moment ago")
	require.Equal(t, "user_action", c.row(session).RevokedReason)
	require.Equal(t, "user_action", c.row(byLetter).RevokedReason, "the lost device may be signed in by email as well")
	c.stands(other)
	entries := c.removals(c.person)
	require.Len(t, entries, 1)
	require.Equal(t, c.person, entries[0]["actorUserId"])
	require.Equal(t, lost, entries[0]["targetId"])

	kept := c.passkey
	gone.origin, gone.rpID, c.passkey = kept.origin, kept.rpID, gone
	for _, node := range c.nodes {
		c.node = node
		for name, ask := range map[string]WebAuthnLoginBeginRequest{
			"a sign-in": {ClientId: boardClient.ClientId, RedirectURI: boardClient.RedirectURIs[0], State: "s1", CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256"},
			"the page":  {Purpose: "passkeys"},
		} {
			c.ask = ask
			rec := c.connect()
			answered(t, rec, http.StatusUnauthorized, codedShape, "assertion_rejected", "")
			require.Empty(t, rec.Header().Values("Set-Cookie"), name)
		}
	}
	require.Zero(t, codesOf(t, c.db, c.person))
}

// Two pages may show the same passkey. The second to remove it is shown what is left.
func TestAPasskeyThatWasRemovedStaysAsItWas(t *testing.T) {
	c := newAtPasskeys(t)
	if c == nil {
		return
	}
	mine := passkeysOf(t, c.db, c.person)
	_, lost := anotherPasskey(t, c.nodes[0], c.person)
	answer, _ := c.passkeysShown(c.connect())
	for range 2 {
		_, shown := c.passkeysShown(c.removes(answer.Ticket, "", lost))
		require.Equal(t, mine, shown)
	}
	require.Len(t, c.removals(c.person), 1)
}

// Whoever closes the page right after they pressed "Remove" has removed the passkey.
func TestARemovalGoesOnWhenThePageIsClosed(t *testing.T) {
	c := newAtPasskeys(t)
	if c == nil {
		return
	}
	mine := passkeysOf(t, c.db, c.person)
	_, lost := anotherPasskey(t, c.nodes[0], c.person)
	removal := c.request("/passkeys/remove", map[string]string{"ticket": c.ticket(c.connect()), "passkeyId": lost})
	closed, closes := context.WithCancel(removal.Context())
	closes()
	_, left := c.passkeysShown(c.send(removal.WithContext(closed)))
	require.Equal(t, mine, left)
}

// The only way in stays, and the page is told so. One that would let its person in again
// does not have to be another passkey: an email does it that would really go out.
func TestTheOnlyWayInIsNotRemovedOnThePage(t *testing.T) {
	c := newAtPasskeys(t)
	if c == nil {
		return
	}
	only := passkeysOf(t, c.db, c.person)
	answer, _ := c.passkeysShown(c.connect())
	event := c.notShownPasskeys(c.removes(answer.Ticket, "", only[0]), http.StatusConflict, "last_way_in", "last_way_in")
	require.Equal(t, c.person, event.ActorUserId)
	require.Equal(t, only[0], event.Detail["passkeyId"])
	require.Equal(t, only, passkeysOf(t, c.db, c.person))

	c.node.MLIssuer = &magiclink.Issuer{Sender: struct{ magiclink.Sender }{}}
	_, shown := c.passkeysShown(c.removes(answer.Ticket, "", only[0]))
	require.Empty(t, shown)
	c.notShownPasskeys(c.finds(answer.Ticket, ""), http.StatusBadRequest, "invalid_ticket", "ticket_used")
}

// Which other ways in there are goes by the instance's settings. One on somebody's own computer
// asks no directory, whatever else is set.
func TestTheOtherWaysInOfAnInstance(t *testing.T) {
	directory := identity.Config{OIDC: oidc.Config{Enabled: true, Issuer: "https://directory.example.test", ClientID: "memql"}}
	own := directory
	own.DeployProvider = "docker-local"
	for name, c := range map[string]struct {
		node *Server
		want memqlengine.WaysIn
	}{
		"none":                    {node: &Server{}},
		"letters":                 {node: &Server{MLIssuer: &magiclink.Issuer{Sender: struct{ magiclink.Sender }{}}}, want: memqlengine.WaysIn{Letters: true}},
		"a directory":             {node: &Server{Cfg: directory}, want: memqlengine.WaysIn{Directory: true}},
		"somebody's own computer": {node: &Server{Cfg: own}},
	} {
		require.Equal(t, c.want, c.node.waysIn(), name)
	}
}

// THE LAST PASSKEY AND THE SIGN-IN LETTERS DO NOT GO AT THE SAME MOMENT. Each may go because the
// other is there: whichever is stored second is refused.
func TestTheLettersAndTheLastPasskeyDoNotGoTogether(t *testing.T) {
	c := newAtPasskeys(t)
	if c == nil {
		return
	}
	removes := func(node *Server) error {
		_, err := node.Store.RemovePasskey(context.Background(), memqlengine.PasskeyRemoval{
			PasskeyID: passkeysOf(t, c.db, c.person)[0], Person: c.person, By: c.person, Ways: memqlengine.WaysIn{Letters: true}})
		return err
	}
	lettersOff := func(engine identity.EngineExecutor) adminops.Result {
		page, err := adminops.New(&adminops.Service{Engine: engine, Audit: c.audit})
		require.NoError(t, err)
		return page.SetOwnSignInPolicy(auth.ContextWithToken(auth.ContextWithAccess(context.Background(),
			&auth.AccessContext{UserId: c.person, Role: auth.RoleWriter}), &auth.TokenInfo{Subject: c.person}), identity.SignInPolicyPasskeyOnly)
	}
	meanwhile := &showsMeanwhile{EngineExecutor: c.nodes[0].Store.Engine, word: "mutation updateUser", show: func() { require.NoError(t, removes(c.nodes[1])) }}
	require.False(t, lettersOff(meanwhile).OK, "the letters are off, and the passkey is gone")
	require.Nil(t, meanwhile.show, "it was not removed at that moment")
	require.Empty(t, passkeysOf(t, c.db, c.person))
	person, err := c.nodes[0].Store.LookupUserById(identity.ContextWithSystemActor(context.Background()), c.person)
	require.NoError(t, err)
	require.NotEqual(t, identity.SignInPolicyPasskeyOnly, person.SignInPolicy)

	anotherPasskey(t, c.nodes[0], c.person)
	require.True(t, lettersOff(c.nodes[0].Store.Engine).OK)
	require.ErrorIs(t, removes(c.nodes[1]), memqlengine.ErrLastWayIn)
}

// Somebody else's are the owner's of the instance to find and to remove, and nobody else's.
// For everybody else it is as if they had not been asked for.
func TestTheOwnerOfTheInstanceRemovesSomebodyElsesPasskeys(t *testing.T) {
	c := newAtPasskeys(t)
	if c == nil {
		return
	}
	theirs, _, _ := newConnectingOnReplicas(t)
	only := passkeysOf(t, c.db, theirs.person)
	row, err := c.nodes[0].Store.LookupUserById(identity.ContextWithSystemActor(context.Background()), theirs.person)
	require.NoError(t, err)
	address := strings.ToUpper(row.PrimaryEmail)

	for _, role := range []string{"writer", "admin", "developer"} {
		c.is(`{"role": "` + role + `"}`)
		answer, own := c.passkeysShown(c.connect())
		require.False(t, answer.AnybodysPasskeys, role)
		c.notShownPasskeys(c.finds(answer.Ticket, address), http.StatusForbidden, "instance_owner_required", "instance_owner_required")
		c.notShownPasskeys(c.removes(answer.Ticket, address, only[0]), http.StatusForbidden, "instance_owner_required", "instance_owner_required")
		c.notShownPasskeys(c.removes(answer.Ticket, "", only[0]), http.StatusNotFound, "unknown_passkey", "unknown_passkey")
		require.Equal(t, passkeysOf(t, c.db, c.person), own)
	}
	require.Equal(t, only, passkeysOf(t, c.db, theirs.person))

	c.is(`{"role": "owner"}`)
	answer, _ := c.passkeysShown(c.connect())
	require.True(t, answer.AnybodysPasskeys)
	found, shown := c.passkeysShown(c.finds(answer.Ticket, address))
	require.Equal(t, only, shown)
	require.Equal(t, "Ana", found.Passkeys[0].Person)
	c.notShownPasskeys(c.finds(answer.Ticket, "nobody@example.test"), http.StatusNotFound, "unknown_person", "unknown_person")
	c.notShownPasskeys(c.removes(answer.Ticket, "", only[0]), http.StatusNotFound, "unknown_passkey", "unknown_passkey")
	removed, shown := c.passkeysShown(c.removes(answer.Ticket, address, only[0]))
	require.Empty(t, shown, "the last one too: the owner can give them a new way in")
	require.True(t, removed.EverySignInEnded)
	entries := c.removals(theirs.person)
	require.Len(t, entries, 1)
	require.Equal(t, c.person, entries[0]["actorUserId"])
	require.NotContains(t, strings.ToLower(toJSON(t, entries[0])), strings.ToLower(address))

	// By their own address they find their own, and their other sign-ins go on.
	_, spare := anotherPasskey(t, c.nodes[0], c.person)
	me, err := c.nodes[0].Store.LookupUserById(identity.ContextWithSystemActor(context.Background()), c.person)
	require.NoError(t, err)
	removed, shown = c.passkeysShown(c.removes(answer.Ticket, me.PrimaryEmail, spare))
	require.Equal(t, passkeysOf(t, c.db, c.person), shown)
	require.False(t, removed.EverySignInEnded)

	theirs.node = c.nodes[1]
	theirs.ask = WebAuthnLoginBeginRequest{Purpose: "passkeys"}
	answered(t, theirs.connect(), http.StatusUnauthorized, codedShape, "assertion_rejected", "")
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return string(raw)
}

// A FRESH TOUCH of this page is what removes a passkey: the ticket of another page does not,
// nor one that is five minutes old, and nobody who was switched off meanwhile.
func TestRemovingAPasskeyTakesAFreshTouchOfItsPage(t *testing.T) {
	c := newAtPasskeys(t)
	if c == nil {
		return
	}
	_, lost := anotherPasskey(t, c.nodes[0], c.person)
	before := passkeysOf(t, c.db, c.person)
	c.notShownPasskeys(c.removes("", "", lost), http.StatusBadRequest, "invalid_ticket", "ticket_unknown")
	c.ask.Purpose = "connections"
	c.notShownPasskeys(c.removes(c.ticket(c.connect()), "", lost), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_page")
	c.ask.Purpose = "passkeys"
	c.notShown(c.end(c.ticket(c.connect()), "a-session"), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_page")

	ticket := c.ticket(c.connect())
	c.standAt(accountPage, "memql.acme.test")
	c.notShownPasskeys(c.removes(ticket, "", lost), http.StatusBadRequest, "invalid_ticket", "ticket_of_another_host")
	c.standAt(instancePage, "identity.example.test")
	c.passkey.origin = instanceShell
	c.notShownPasskeys(c.connect(), http.StatusForbidden, "assistant_elsewhere", "assistant_elsewhere")
	c.passkey.origin = instancePage
	c.clock = c.clock.Add(5*time.Minute + time.Second)
	c.notShownPasskeys(c.removes(ticket, "", lost), http.StatusBadRequest, "invalid_ticket", "ticket_expired")
	c.clock = c.clock.Add(-5 * time.Minute)
	c.is(`{"active": false}`)
	c.notShownPasskeys(c.removes(ticket, "", lost), http.StatusForbidden, "person_inactive", "person_inactive")
	c.notShownPasskeys(c.finds(ticket, ""), http.StatusForbidden, "person_inactive", "person_inactive")
	require.Equal(t, before, passkeysOf(t, c.db, c.person))
	require.Empty(t, c.removals(c.person))
}

// What could not be read or stored is no refusal and no empty list: the page asks for another
// try, and nothing was removed.
func TestAPasskeysListThatCannotBeReadIsNoEmptyOne(t *testing.T) {
	c := newAtPasskeys(t)
	if c == nil {
		return
	}
	_, lost := anotherPasskey(t, c.nodes[0], c.person)
	before := passkeysOf(t, c.db, c.person)
	ticket := c.ticket(c.connect())
	engine := c.node.Store.Engine
	for word, code := range map[string]string{"query passkeysForSelf": "lookup_failed", "query userByIdSystem": "lookup_failed"} {
		c.node.Store.Engine = failsAt{engine, word}
		event := c.notShownPasskeys(c.removes(ticket, "", lost), http.StatusInternalServerError, code, code)
		require.Equal(t, identity.AuditOutcomeFailure, event.Outcome, word)
	}
	c.node.Store.Engine = failsAt{engine, "nothing"} // which has no RemovePasskey
	c.notShownPasskeys(c.removes(ticket, "", lost), http.StatusInternalServerError, "persist_failed", "persist_failed")
	c.node.Store.Engine = engine
	require.Equal(t, before, passkeysOf(t, c.db, c.person))
	_, shown := c.passkeysShown(c.removes(ticket, "", lost))
	require.NotContains(t, shown, lost)
}

// failsAt is an engine that cannot do one thing, and does the rest.
type failsAt struct {
	identity.EngineExecutor
	word string
}

func (f failsAt) Execute(ctx context.Context, text string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(text, f.word) {
		return nil, errors.New("the database does not answer")
	}
	return f.EngineExecutor.Execute(ctx, text)
}

// The page is there on an instance that accepts no assistant, whose people have passkeys too.
func TestPasskeysAreRemovedWithoutAssistantsToo(t *testing.T) {
	c := newAtPasskeys(t)
	if c == nil {
		return
	}
	for _, node := range c.nodes {
		node.Cfg.AssistantDoorURL, node.Cfg.RegisteredClients = "", []identity.RegisteredClient{boardClient}
		require.False(t, node.Cfg.AssistantsOn())
	}
	_, lost := anotherPasskey(t, c.nodes[0], c.person)
	_, shown := c.passkeysShown(c.removes(c.ticket(c.connect()), "", lost))
	require.NotContains(t, shown, lost)
	answered(t, c.post("/auth/webauthn/login/begin", WebAuthnLoginBeginRequest{Purpose: "connections"}), http.StatusBadRequest, codedShape, "unknown_purpose", "")
}
