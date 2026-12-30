package http

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/refresh"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// connect_letter_db_test.go -- "Sign in by email" on the connect page, over two sign-in nodes
// and one database. Every step goes to another node than the one before it.

const shellOrigin = "https://interface.test"

// lettered is a person at the connect page of an instance that sends letters.
type lettered struct {
	*connecting
	nodes []*Server
	db    *bun.DB
	box   capturedMail
	email string
	node  int
}

func newLettered(t *testing.T) *lettered {
	t.Helper()
	c, nodes, db := newConnectingOnReplicas(t)
	if nodes == nil {
		return nil
	}
	l := &lettered{connecting: c, nodes: nodes, db: db, box: make(capturedMail, 4)}
	require.NoError(t, db.NewRaw(`SELECT payload->>'primaryEmail' FROM "MemoryNodes" WHERE id=? LIMIT 1`, c.person).Scan(context.Background(), &l.email))
	budget := abuse.NewIPRateLimiter(100, nil)
	for _, s := range nodes {
		s.Cfg.CORSAllowedOrigins, s.BrowserOrigin = []string{shellOrigin}, shellOrigin
		s.BrowserIssuer = &magiclink.Issuer{Cfg: s.Cfg, Store: s.Store, Sender: l.box, IsBootstrapped: func(context.Context) bool { return true }}
		s.MLVerifier = &magiclink.Verifier{Cfg: s.Cfg, Store: s.Store}
		s.Abuse = &abuse.Middleware{IPLimiter: budget}
		s.Rotator = &refresh.Rotator{Cfg: s.Cfg, Store: s.Store, Issuer: s.Issuer}
		s.Now = nil
	}
	return l
}

// step sends one request of the page to the next node, from the browser with this cookie.
func (l *lettered) step(path string, body any, kept *http.Cookie, change ...func(*http.Request)) *httptest.ResponseRecorder {
	l.t.Helper()
	l.node = 1 - l.node
	l.connecting.node = l.nodes[l.node]
	r := l.request(path, body)
	r.Header.Set("Origin", l.page)
	if kept != nil {
		r.AddCookie(kept)
	}
	for _, one := range change {
		one(r)
	}
	return l.send(r)
}

func (l *lettered) asks(email string) map[string]string {
	return map[string]string{"email": email, "clientId": l.ask.ClientId, "redirectUri": l.ask.RedirectURI, "state": l.ask.State,
		"codeChallenge": l.ask.CodeChallenge, "codeChallengeMethod": l.ask.CodeChallengeMethod, "resource": l.ask.Resource}
}

// binding is the cookie that an answer binds a letter to this browser with.
func (l *lettered) binding(rec *httptest.ResponseRecorder) *http.Cookie {
	l.t.Helper()
	require.Equal(l.t, http.StatusOK, rec.Code, rec.Body.String())
	cookies := rec.Result().Cookies()
	require.Len(l.t, cookies, 1)
	c := cookies[0]
	require.Equal(l.t, connectLetterCookie, c.Name)
	require.True(l.t, c.Secure && c.HttpOnly && c.SameSite == http.SameSiteStrictMode)
	return c
}

// letter asks for one and returns the browser's cookie and the link's token.
func (l *lettered) letter() (*http.Cookie, map[string]string) {
	l.t.Helper()
	kept := l.binding(l.step("/authorize/letter/request", l.asks(l.email), nil))
	return kept, l.arrives()
}

func (l *lettered) arrives() map[string]string {
	l.t.Helper()
	select {
	case link := <-l.box:
		token, ok := strings.CutPrefix(link, instancePage+"/authorize/letter#signin=")
		require.True(l.t, ok, "the letter leads to %s", link)
		return map[string]string{"token": token}
	case <-time.After(20 * time.Second):
		l.t.Fatal("no letter came")
		return nil
	}
}

func (l *lettered) noLetter() {
	l.t.Helper()
	select {
	case link := <-l.box:
		l.t.Fatalf("a letter went out: %s", link)
	case <-time.After(400 * time.Millisecond):
	}
}

// back is the answer that leads back to the request.
func (l *lettered) back(rec *httptest.ResponseRecorder) (answer ConnectLetterAnswer) {
	l.t.Helper()
	require.Equal(l.t, http.StatusOK, rec.Code, rec.Body.String())
	for _, c := range rec.Result().Cookies() {
		require.True(l.t, c.Name == connectLetterCookie && c.MaxAge < 0, "the answer sets %s", c.Name)
	}
	var all map[string]any
	require.NoError(l.t, json.Unmarshal(rec.Body.Bytes(), &all))
	require.NotContains(l.t, all, "ticket")
	require.NotContains(l.t, all, "redirectTo")
	require.NoError(l.t, json.Unmarshal(rec.Body.Bytes(), &answer))
	require.NotEmpty(l.t, answer.EnrolmentCode)
	return answer
}

// calledOff has the browser with the cookie kept end the letter that came with the cookie of, as
// "Back" does. It ends when both are one letter's, and otherwise nothing does.
func (l *lettered) calledOff(kept, of *http.Cookie, ends bool) {
	l.t.Helper()
	rec := l.step("/authorize/letter/cancel", map[string]string{"letter": of.Value[44:]}, kept)
	require.Equal(l.t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(l.t, ends, len(rec.Result().Cookies()) == 1, "the cookie goes with its own letter alone")
}

// spent waits until no letter to the person works any more. The answer that ends one does not
// wait for it.
func (l *lettered) spent() {
	l.t.Helper()
	require.Eventually(l.t, func() bool {
		var open int
		err := l.db.NewRaw(`SELECT count(*) FROM (SELECT DISTINCT ON (id) payload FROM "MemoryNodes" WHERE concept='v1:identity:magicLinkRequest' AND payload->>'email'=? ORDER BY id, "createdAt" DESC) AS now
			WHERE coalesce(payload->>'consumedAt', '') = ''`, l.email).Scan(context.Background(), &open)
		return err == nil && open == 0
	}, time.Minute, 50*time.Millisecond)
}

func (l *lettered) is(rec *httptest.ResponseRecorder, status int, code string) {
	l.t.Helper()
	answered(l.t, rec, status, codedShape, code, "")
}

func (l *lettered) withoutPasskey() {
	l.t.Helper()
	_, err := l.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:identity' AND payload->>'userId'=?`, l.person)
	require.NoError(l.t, err)
}

// adds registers a new passkey with what the letter gave, and has the person hold that one.
func (l *lettered) adds(enrolmentCode string) *httptest.ResponseRecorder {
	l.t.Helper()
	with := func(r *http.Request) { r.Header.Set("Authorization", "Enrolment "+enrolmentCode) }
	rec := l.step("/auth/webauthn/register/begin", map[string]string{}, nil, with)
	if rec.Code != http.StatusOK {
		return rec
	}
	begun, made := decodeBegin(l.t, rec), newHTTPSoftwareAuthenticator(l.t)
	made.origin, made.rpID = l.passkey.origin, l.passkey.rpID
	rec = l.step("/auth/webauthn/register/finish", WebAuthnRegisterFinishRequest{
		ChallengeId: begun.ChallengeId, Credential: made.create(begun.CreationOptions.Response.Challenge.String())}, nil, with)
	if rec.Code == http.StatusOK {
		l.passkey = made
	}
	return rec
}

// connectsBy is the clients of the kind that has to be approved with a passkey: the instance's
// own app in a browser, and an agent provider.
func connectsBy(t *testing.T, run func(t *testing.T, l *lettered)) {
	for name, client := range map[string]identity.RegisteredClient{
		"the instance's own app": {ClientId: "https://app.example.test/client.json", RedirectURIs: []string{"https://app.example.test/_app/callback"}, Name: "Example OS", Assistant: "os"},
		"an agent provider":      helperClient,
	} {
		t.Run(name, func(t *testing.T) {
			l := newLettered(t)
			if l == nil {
				return
			}
			for _, s := range l.nodes {
				s.Cfg.RegisteredClients = []identity.RegisteredClient{boardClient, client}
			}
			l.ask.ClientId, l.ask.RedirectURI = client.ClientId, client.RedirectURIs[0]
			run(t, l)
		})
	}
}

// THE LETTER LEADS TO A PASSKEY, AND THE PASSKEY APPROVES. The person comes back to the request
// that they had begun, unchanged down to the spaces in its state, and touches the passkey that
// they have just made. Until then there is no code, no ticket and no session.
func TestALetterLeadsToAPasskeyThatApprovesTheRequest(t *testing.T) {
	connectsBy(t, func(t *testing.T, l *lettered) {
		l.withoutPasskey()
		l.accounts = []identity.AccountChoice{acme}
		l.ask.State = ` s=1&"é"\#+ 2 `
		kept, link := l.letter()
		answer := l.back(l.step("/authorize/letter/complete", link, kept))
		require.Equal(t, "Ana", answer.Person)
		require.False(t, answer.HasPasskey)
		require.NotEmpty(t, answer.Assistant)

		back, err := url.Parse(answer.ReturnTo)
		require.NoError(t, err)
		require.Equal(t, "", back.Scheme+back.Host)
		require.Equal(t, "/authorize", back.Path)
		require.Equal(t, url.Values{
			"response_type": {"code"}, "client_id": {l.ask.ClientId}, "redirect_uri": {l.ask.RedirectURI}, "state": {l.ask.State},
			"code_challenge": {l.ask.CodeChallenge}, "code_challenge_method": {"S256"}, "resource": {l.ask.Resource},
		}, back.Query())
		l.makesNothing(t)

		added := l.adds(answer.EnrolmentCode)
		require.Equal(t, http.StatusOK, added.Code, added.Body.String())
		l.makesNothing(t)
		l.is(l.adds(answer.EnrolmentCode), http.StatusConflict, "enrolment_already_used")

		done := l.connect()
		require.Equal(t, http.StatusOK, done.Code, done.Body.String())
		callback, err := url.Parse(decodeLoginFinish(t, done).RedirectTo)
		require.NoError(t, err)
		require.Equal(t, l.ask.State, callback.Query().Get("state"))
		row, err := l.nodes[0].Store.LookupAuthCodeByCodeHash(identity.ContextWithSystemActor(context.Background()), hashCode(callback.Query().Get("code")))
		require.NoError(t, err)
		require.NotNil(t, row)
		require.Equal(t, l.ask.CodeChallenge, row.CodeChallenge)
		require.Equal(t, l.person, row.UserId)
	})
}

// makesNothing requires that the person has no code, no ticket and no session.
func (l *lettered) makesNothing(t *testing.T) {
	t.Helper()
	var rows int
	require.NoError(t, l.db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept IN ('v1:identity:authCode', 'v1:identity:connectTicket', 'v1:identity:authSession')
		AND (payload->>'userId'=? OR payload->>'subject'=?)`, l.person, l.person).Scan(context.Background(), &rows))
	require.Zero(t, rows)
}

// A LETTER WITHOUT A NEW PASSKEY IS NO APPROVAL, whichever address it is tried at. What the
// letter gives is no ticket, and neither is the link itself. It opens none of the pages that ask
// for a touch either.
func TestALetterAloneApprovesNothing(t *testing.T) {
	connectsBy(t, func(t *testing.T, l *lettered) {
		kept, link := l.letter()
		tries := []string{link["token"], kept.Value, l.back(l.step("/authorize/letter/complete", link, kept)).EnrolmentCode}
		for _, tried := range tries {
			for _, ticket := range []string{tried, instancePage + "#" + tried} {
				l.is(l.step("/authorize/approve", map[string]string{"ticket": ticket, "accountId": "a1"}, kept), http.StatusBadRequest, "invalid_ticket")
				l.is(l.step("/connections/end", map[string]string{"ticket": ticket, "sessionId": "s"}, kept), http.StatusBadRequest, "invalid_ticket")
				l.is(l.step("/passkeys/remove", map[string]string{"ticket": ticket, "passkeyId": "p"}, kept), http.StatusBadRequest, "invalid_ticket")
			}
		}
		l.makesNothing(t)
	})
}

// A SESSION THAT A LETTER OPENED AT THE SHELL APPROVES NOTHING EITHER. Its cookies and its token
// go along with each request that could, and none of them reads one.
func TestASessionFromALetterApprovesNothing(t *testing.T) {
	connectsBy(t, func(t *testing.T, l *lettered) {
		shell := func(path string, body any, kept ...*http.Cookie) *httptest.ResponseRecorder {
			return l.step(path, body, nil, func(r *http.Request) {
				r.Header.Set("Origin", shellOrigin)
				for _, c := range kept {
					r.AddCookie(c)
				}
			})
		}
		asked := shell("/auth/email/request", map[string]string{"email": l.email})
		require.Equal(t, http.StatusNoContent, asked.Code)
		_, token, _ := strings.Cut(<-l.box, "#signin=")
		in := shell("/auth/email/complete", map[string]string{"token": token}, asked.Result().Cookies()...)
		require.Equal(t, http.StatusNoContent, in.Code)
		session := in.Result().Cookies()
		access := tokens(t, shell("/auth/refresh", map[string]string{}, session...)).AccessToken
		signedIn := func(r *http.Request) {
			bearer(access)(r)
			for _, c := range session {
				r.AddCookie(c)
			}
		}
		for _, ticket := range []string{"", access, instancePage + "#" + access} {
			l.is(l.step("/authorize/approve", map[string]string{"ticket": ticket, "accountId": "a1"}, nil, signedIn), http.StatusBadRequest, "invalid_ticket")
		}
		begun := l.step("/auth/webauthn/login/begin", l.ask, nil, signedIn)
		require.Equal(t, http.StatusOK, begun.Code)
		l.is(l.step("/auth/webauthn/login/finish", WebAuthnLoginFinishRequest{ChallengeId: decodeLoginBegin(t, begun).ChallengeId, Credential: json.RawMessage(`{}`)}, nil, signedIn),
			http.StatusUnauthorized, "assertion_rejected")
		require.Zero(t, codesOf(t, l.db, l.person))
	})
}

// NOBODY LEARNS WHO HAS AN ACCOUNT. Every address gets the same answer: one that nobody has,
// one of somebody who signs in with a passkey only, and one of somebody who is suspended.
func TestAnUnknownAddressGetsTheAnswerOfAKnownOne(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	known := l.step("/authorize/letter/request", l.asks(l.email), nil)
	first := l.binding(known)
	l.arrives()
	// The id of the letter is another one each time, whoever the address is of.
	letterIDs := map[string]bool{}
	says := func(rec *httptest.ResponseRecorder) (answer ConnectLetterAnswer) {
		t.Helper()
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
		require.Regexp(t, "^[0-9a-f-]{36}$", answer.Letter)
		letterIDs[answer.Letter] = true
		answer.Letter = ""
		return answer
	}
	same := func(email string) {
		t.Helper()
		got := l.step("/authorize/letter/request", l.asks(email), nil)
		cookie := l.binding(got)
		require.Equal(t, says(known), says(got))
		require.Equal(t, len(first.Value), len(cookie.Value))
		require.Equal(t, first.MaxAge, cookie.MaxAge)
		l.noLetter()
		l.is(l.step("/authorize/letter/redeem", map[string]string{"code": "12345678"}, cookie), http.StatusUnauthorized, "code_wrong")
	}
	same("nobody-" + l.email)
	same("no address")
	defer func() { require.Len(t, letterIDs, 5) }()
	for _, change := range []string{`{"signInPolicy":"passkey_only"}`, `{"signInPolicy":"", "active":false}`} {
		_, err := l.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || ?::jsonb WHERE id=?`, change, l.person)
		require.NoError(t, err)
		same(l.email)
	}
}

// A LETTER WORKS ONCE.
func TestALetterOpenedTwiceWorksOnce(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	kept, link := l.letter()
	l.back(l.step("/authorize/letter/complete", link, kept))
	l.is(l.step("/authorize/letter/complete", link, kept), http.StatusGone, "letter_over")
	l.is(l.step("/authorize/letter/complete", link, nil), http.StatusGone, "letter_over")
	l.is(l.step("/authorize/letter/code", link, nil), http.StatusGone, "letter_over")

	answers := make(chan int, 2)
	kept, link = l.letter()
	for _, s := range l.nodes {
		there := *l.connecting
		there.node = s
		r := l.request("/authorize/letter/complete", link)
		r.Header.Set("Origin", l.page)
		r.AddCookie(kept)
		go func() { answers <- there.send(r).Code }()
	}
	require.ElementsMatch(t, []int{http.StatusOK, http.StatusGone}, []int{<-answers, <-answers})
}

// ANOTHER BROWSER GETS A CODE AND NOTHING ELSE. The code works in the browser that began the
// request, and there alone. It has the limits that the shell's has: five wrong tries end every
// code of this letter, and the link goes on working where it was asked for.
func TestALetterOpenedInAnotherBrowserEndsWhereItBegan(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	code := func(link map[string]string) map[string]string {
		t.Helper()
		rec := l.step("/authorize/letter/code", link, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		setsNoCookie(t, "a code", rec)
		var answer ConnectLetterAnswer
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
		require.Len(t, answer.Code, 8)
		require.Positive(t, answer.Seconds)
		require.Empty(t, answer.EnrolmentCode+answer.Person+answer.ReturnTo)
		return map[string]string{"code": answer.Code}
	}
	kept, link := l.letter()
	other, otherLink := l.letter()
	for _, browser := range []*http.Cookie{nil, other, {Name: connectLetterCookie, Value: strings.Repeat("z", 43) + kept.Value[43:]}} {
		l.is(l.step("/authorize/letter/complete", link, browser), http.StatusConflict, "letter_elsewhere")
	}
	l.is(l.step("/authorize/letter/code", link, kept), http.StatusGone, "letter_over")
	typed := code(link)
	for _, browser := range []*http.Cookie{nil, other} {
		l.is(l.step("/authorize/letter/redeem", typed, browser), http.StatusUnauthorized, "code_wrong")
	}
	l.back(l.step("/authorize/letter/redeem", typed, kept))
	l.is(l.step("/authorize/letter/redeem", typed, kept), http.StatusUnauthorized, "code_wrong")
	l.is(l.step("/authorize/letter/complete", link, kept), http.StatusGone, "letter_over")

	typed = code(otherLink)
	wrong := map[string]string{"code": "00000000"}
	if typed["code"] == wrong["code"] {
		wrong["code"] = "11111111"
	}
	for range 5 {
		l.is(l.step("/authorize/letter/redeem", wrong, other), http.StatusUnauthorized, "code_wrong")
	}
	l.is(l.step("/authorize/letter/redeem", typed, other), http.StatusUnauthorized, "code_wrong")
	l.is(l.step("/authorize/letter/code", otherLink, nil), http.StatusGone, "letter_over")
	l.back(l.step("/authorize/letter/complete", otherLink, other))
}

// A REQUEST THAT HAS ENDED GIVES NOTHING: neither a passkey, nor a way back.
func TestARequestThatEndedMeanwhileGivesNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		ends   func(l *lettered, kept *http.Cookie)
		status int
		code   string
	}{
		"called off on the page": {func(l *lettered, kept *http.Cookie) {
			l.calledOff(kept, kept, true)
			l.spent()
		}, http.StatusGone, "letter_over"},
		"another letter was asked for": {func(l *lettered, kept *http.Cookie) {
			l.binding(l.step("/authorize/letter/request", l.asks("nobody-"+l.email), kept))
			l.spent()
		}, http.StatusGone, "letter_over"},
		"ten minutes are over": {func(l *lettered, _ *http.Cookie) {
			_, err := l.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || jsonb_build_object('expiresAt', ?::text)
				WHERE concept='v1:identity:magicLinkRequest' AND payload->>'email'=?`, time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano), l.email)
			require.NoError(l.t, err)
		}, http.StatusGone, "letter_over"},
		"the person was signed out everywhere": {func(l *lettered, _ *http.Cookie) {
			_, err := l.db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || '{"revocationEpoch": 7}' WHERE id=?`, l.person)
			require.NoError(l.t, err)
		}, http.StatusGone, "letter_over"},
		"the app is no longer let in": {func(l *lettered, _ *http.Cookie) {
			other := helperClient
			other.ClientId = "https://other.example/client.json"
			for _, s := range l.nodes {
				s.Cfg.RegisteredClients = []identity.RegisteredClient{boardClient, other}
			}
		}, http.StatusGone, "request_ended"},
		"its callback is no longer listed": {func(l *lettered, _ *http.Cookie) {
			moved := helperClient
			moved.RedirectURIs = []string{"https://assistant.example/moved"}
			for _, s := range l.nodes {
				s.Cfg.RegisteredClients = []identity.RegisteredClient{boardClient, moved}
			}
		}, http.StatusGone, "request_ended"},
		"its door is gone": {func(l *lettered, _ *http.Cookie) {
			for _, s := range l.nodes {
				s.Cfg.AssistantDoorURL = "https://api.moved.test/mcp"
			}
		}, http.StatusGone, "request_ended"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLettered(t)
			if l == nil {
				return
			}
			kept, link := l.letter()
			tc.ends(l, kept)
			rec := l.step("/authorize/letter/complete", link, kept)
			l.is(rec, tc.status, tc.code)
			require.NotContains(t, rec.Body.String(), "enrolmentCode")
			l.makesNothing(t)
		})
	}
}

// WHAT IS NOT LET IN BY THE PAGE GETS NO LETTER: the rules for the client, its callback, PKCE and
// the door are those of a touch. A tool on the person's computer and an ordinary client are none
// of this page.
func TestALetterIsAskedForWhatThePageIsDrawnFor(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	for name, tc := range map[string]struct{ field, value, code string }{
		"another callback":     {"redirectUri", "https://elsewhere.example/callback", "invalid_client"},
		"no callback":          {"redirectUri", "", "invalid_client"},
		"another client":       {"clientId", "https://other.example/client.json", "invalid_client"},
		"an ordinary client":   {"clientId", boardClient.ClientId, "invalid_client"},
		"no challenge":         {"codeChallenge", "", "challenge_required"},
		"a challenge in clear": {"codeChallengeMethod", "plain", "challenge_required"},
		"another door":         {"resource", "https://api.other.test/mcp", "invalid_target"},
		"a door whose people sign in on another host": {"resource", accountDoor, "invalid_target"},
	} {
		t.Run(name, func(t *testing.T) {
			asks := l.asks(l.email)
			asks[tc.field] = tc.value
			rec := l.step("/authorize/letter/request", asks, nil)
			l.is(rec, http.StatusBadRequest, tc.code)
			setsNoCookie(t, name, rec)
		})
	}
	l.noLetter()
}

// ONLY THE PAGE ITSELF ASKS, and only where letters go out.
func TestALetterIsAskedForOnThePageAlone(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	for _, origin := range []string{shellOrigin, "https://elsewhere.example", ""} {
		l.is(l.step("/authorize/letter/request", l.asks(l.email), nil, func(r *http.Request) { r.Header.Set("Origin", origin) }), http.StatusForbidden, "letters_unavailable")
	}
	require.Equal(t, http.StatusUnsupportedMediaType, l.step("/authorize/letter/request", l.asks(l.email), nil, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }).Code)
	for _, s := range l.nodes {
		s.BrowserIssuer.Sender = nil
	}
	l.is(l.step("/authorize/letter/request", l.asks(l.email), nil), http.StatusForbidden, "letters_unavailable")
	l.noLetter()
}

// THE LIMIT IS ONE FOR BOTH PAGES: what somebody asks for at the shell counts here.
func TestALetterCountsAgainstTheShellsLimit(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	budget := abuse.NewIPRateLimiter(2, nil)
	for _, s := range l.nodes {
		s.Abuse = &abuse.Middleware{IPLimiter: budget}
	}
	fromTheShell := func(r *http.Request) { r.Header.Set("Origin", shellOrigin) }
	require.Equal(t, http.StatusNoContent, l.step("/auth/email/request", map[string]string{"email": "nobody@example.test"}, nil, fromTheShell).Code)
	l.binding(l.step("/authorize/letter/request", l.asks("nobody@example.test"), nil))
	require.Equal(t, http.StatusTooManyRequests, l.step("/authorize/letter/request", l.asks("nobody@example.test"), nil).Code)
}

// NEITHER LETTER WORKS IN THE PLACE OF THE OTHER, also where both pages are on one host.
func TestALetterOfOnePageDoesNotWorkOnTheOther(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	for _, s := range l.nodes {
		s.BrowserOrigin, s.Cfg.CORSAllowedOrigins = instancePage, []string{instancePage}
	}
	kept, link := l.letter()
	asShell := &http.Cookie{Name: emailBinding, Value: kept.Value}
	require.Equal(t, http.StatusUnauthorized, l.step("/auth/email/complete", link, asShell).Code)
	require.Equal(t, http.StatusUnauthorized, l.step("/auth/email/generate", link, nil).Code)

	asked := l.step("/auth/email/request", map[string]string{"email": l.email}, nil)
	_, token, _ := strings.Cut(<-l.box, "#signin=")
	shells, here := map[string]string{"token": token}, &http.Cookie{Name: connectLetterCookie, Value: asked.Result().Cookies()[0].Value}
	l.is(l.step("/authorize/letter/complete", shells, here), http.StatusGone, "letter_over")
	l.is(l.step("/authorize/letter/code", shells, nil), http.StatusGone, "letter_over")
	require.Equal(t, http.StatusNoContent, l.step("/auth/email/complete", shells, asked.Result().Cookies()[0]).Code)
	l.back(l.step("/authorize/letter/complete", link, kept))
}

// Whoever has a passkey is told so. They add another one by the rule for that: right after the
// letter, and with a code that lives as long as the rule says.
func TestSomebodyWithAPasskeyAddsAnotherOneRightAfterTheLetter(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	kept, link := l.letter()
	answer := l.back(l.step("/authorize/letter/complete", link, kept))
	require.True(t, answer.HasPasskey)
	var row struct{ IssuedBy, ExpiresAt string }
	require.NoError(t, l.db.NewRaw(`SELECT payload->>'issuedBy', payload->>'expiresAt' FROM "MemoryNodes" WHERE concept='v1:identity:enrolmentToken' AND payload->>'userId'=?`, l.person).
		Scan(context.Background(), &row.IssuedBy, &row.ExpiresAt))
	require.Equal(t, l.person, row.IssuedBy)
	until, err := time.Parse(time.RFC3339Nano, row.ExpiresAt)
	require.NoError(t, err)
	require.LessOrEqual(t, time.Until(until), identity.FreshSignInWindow)
	rec := l.adds(answer.EnrolmentCode)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// "BACK" ENDS THE LETTER OF ITS OWN PAGE. A browser keeps one cookie, for the letter that it
// asked for last. "Back" on a page that asked before that ends neither that letter nor the cookie.
func TestBackEndsNoLetterOfAnotherPage(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	asked := l.step("/authorize/letter/request", l.asks(l.email), nil)
	first := l.binding(asked)
	l.arrives()
	var answer ConnectLetterAnswer
	require.NoError(t, json.Unmarshal(asked.Body.Bytes(), &answer))
	require.Equal(t, first.Value[44:], answer.Letter, "the answer names the letter that its cookie is for")

	second := l.binding(l.step("/authorize/letter/request", l.asks(l.email), first))
	link := l.arrives()
	l.calledOff(second, first, false)
	rec := l.step("/authorize/letter/cancel", map[string]string{}, second)
	require.Empty(t, rec.Result().Cookies(), "a request that names no letter ends none")
	l.back(l.step("/authorize/letter/complete", link, second))
}

// breaking is an engine that cannot do one thing.
type breaking struct {
	*memqlengine.MemQLEngine
	at string

	// used is there for a statement that fails only once the letter is used up.
	used *atomic.Bool
}

func (f breaking) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(q, f.at) && (f.used == nil || f.used.Load()) {
		return nil, errors.New("the database is away")
	}
	result, err := f.MemQLEngine.Execute(ctx, q)
	if f.used != nil && err == nil && strings.Contains(q, "consumeMagicLinkRequest") {
		f.used.Store(true)
	}
	return result, err
}

// A LETTER THAT IS USED UP BY A FAILURE SAYS SO. It works once, so whoever tries it again would
// read that it is over. They get the way back instead, to ask for a new one, and so does whoever
// typed the code.
func TestALetterThatAFailureUsedUpSaysSo(t *testing.T) {
	for _, at := range []string{"userByEmail", "createEnrolmentToken", "signInIdentitiesForUser"} {
		for _, step := range []string{"complete", "redeem"} {
			t.Run(at+", "+step, func(t *testing.T) {
				l := newLettered(t)
				if l == nil {
					return
				}
				kept, body := l.letter()
				if step == "redeem" {
					var answer ConnectLetterAnswer
					require.NoError(t, json.Unmarshal(l.step("/authorize/letter/code", body, nil).Body.Bytes(), &answer))
					body = map[string]string{"code": answer.Code}
				}
				used := new(atomic.Bool)
				for _, s := range l.nodes {
					s.Store.Engine = breaking{s.Store.Engine.(*memqlengine.MemQLEngine), at, used}
				}
				rec := l.step("/authorize/letter/"+step, body, kept)
				require.Equal(t, http.StatusInternalServerError, rec.Code)
				var says struct{ ErrorCode, ErrorId, ReturnTo, EnrolmentCode string }
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &says))
				require.Equal(t, "letter_spent", says.ErrorCode)
				require.NotEmpty(t, says.ErrorId)
				require.True(t, strings.HasPrefix(says.ReturnTo, "/authorize?"), says.ReturnTo)
				require.Empty(t, says.EnrolmentCode)
				l.makesNothing(t)
			})
		}
	}
}

// ending ends the person's access at the moment when what adds their passkey is written.
type ending struct {
	*memqlengine.MemQLEngine
	ends func()
}

func (e ending) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(q, "createEnrolmentToken") {
		e.ends()
	}
	return e.MemQLEngine.Execute(ctx, q)
}

// WHOSE ACCESS CHANGES WHILE THEY FOLLOW A LETTER READS THAT, and not that this node failed. It
// may have ended, or they were signed out everywhere, or have another role. The way back is there.
func TestALetterOfSomebodyWhoseAccessChangesMeanwhileSaysSo(t *testing.T) {
	for _, step := range []string{"complete", "redeem"} {
		t.Run(step, func(t *testing.T) {
			l := newLettered(t)
			if l == nil {
				return
			}
			kept, body := l.letter()
			if step == "redeem" {
				var answer ConnectLetterAnswer
				require.NoError(t, json.Unmarshal(l.step("/authorize/letter/code", body, nil).Body.Bytes(), &answer))
				body = map[string]string{"code": answer.Code}
			}
			for _, s := range l.nodes {
				s.Store.Engine = ending{s.Store.Engine.(*memqlengine.MemQLEngine), func() {
					_, err := l.db.ExecContext(context.Background(), `INSERT INTO "MemoryNodes" SELECT (jsonb_populate_record(n, jsonb_build_object(
						'createdAt', clock_timestamp(), 'payload', n.payload || '{"revocationEpoch": 7}'))).* FROM "MemoryNodes" n WHERE id=? ORDER BY "createdAt" DESC LIMIT 1`, l.person)
					require.NoError(t, err)
				}}
			}
			rec := l.step("/authorize/letter/"+step, body, kept)
			require.Equal(t, http.StatusForbidden, rec.Code)
			var says struct{ ErrorCode, ErrorId, ReturnTo, EnrolmentCode string }
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &says))
			require.Equal(t, "access_changed", says.ErrorCode)
			require.NotEmpty(t, says.ErrorId)
			require.True(t, strings.HasPrefix(says.ReturnTo, "/authorize?"), says.ReturnTo)
			require.Empty(t, says.EnrolmentCode)
			require.NotEmpty(t, rec.Result().Cookies(), "the letter is used up, so its cookie goes")
			for _, c := range rec.Result().Cookies() {
				require.Negative(t, c.MaxAge)
			}
			last := l.audit.events[len(l.audit.events)-1]
			require.Equal(t, "access_changed", last.FailureReason)
			require.Equal(t, identity.AuditOutcomeBlocked, last.Outcome)
			l.makesNothing(t)
		})
	}
}

// The event of a letter names the code that it gave, by its id, as that of a link does.
func TestTheEventOfALetterNamesWhatItGave(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	kept, link := l.letter()
	answer := l.back(l.step("/authorize/letter/complete", link, kept))
	var id string
	require.NoError(t, l.db.NewRaw(`SELECT id FROM "MemoryNodes" WHERE concept='v1:identity:enrolmentToken' AND payload->>'userId'=?`, l.person).Scan(context.Background(), &id))
	events := l.audit.events
	last := events[len(events)-1]
	require.Equal(t, "magic_link_completed", last.Action)
	require.Equal(t, id, last.Detail["enrolmentTokenId"])
	require.NotContains(t, fmt.Sprint(last), answer.EnrolmentCode)
}

// A WRONG CODE ASKS THE DATABASE THE SAME THINGS whether a letter went out or not, so that the
// time of the answer says nothing about the address.
func TestAWrongCodeAsksTheSameForEveryAddress(t *testing.T) {
	l := newLettered(t)
	if l == nil {
		return
	}
	known, _ := l.letter()
	unknown := l.binding(l.step("/authorize/letter/request", l.asks("nobody-"+l.email), nil))
	asked := func(kept *http.Cookie) (statements []string) {
		t.Helper()
		for _, s := range l.nodes { // a store of its own: letters may still be on their way out
			listens := *s.Store
			listens.Engine = heard{s.Store.Engine.(*memqlengine.MemQLEngine), &statements}
			s.MLVerifier = &magiclink.Verifier{Cfg: s.Cfg, Store: &listens}
		}
		l.is(l.step("/authorize/letter/redeem", map[string]string{"code": "12345678"}, kept), http.StatusUnauthorized, "code_wrong")
		return statements
	}
	of := asked(known)
	require.Len(t, of, 2)
	require.Equal(t, of, asked(unknown))
}

// heard is an engine that keeps the name of what it is asked.
type heard struct {
	*memqlengine.MemQLEngine
	names *[]string
}

func (h heard) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	name, _, _ := strings.Cut(q, "(")
	*h.names = append(*h.names, name)
	return h.MemQLEngine.Execute(ctx, q)
}
