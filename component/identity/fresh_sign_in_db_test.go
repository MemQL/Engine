package identity_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// fresh_sign_in_db_test.go -- whether a person may add another passkey.
//
// Over a real engine and real rows, because the answer is what the rows say: which
// passkeys a person has, and what their session began with. One node writes them
// and another one is asked, as a sign-in and what follows it may reach two.

// signingIn is a person, their ways in, and the sessions they open with them.
type signingIn struct {
	t      *testing.T
	node   *identity.Store // writes what a sign-in leaves
	other  *identity.Store // is asked
	db     *bun.DB
	person string
}

func newSigningIn(t *testing.T) *signingIn {
	t.Helper()
	engine, db := signInEngine(t)
	another, _ := signInEngine(t)
	p := &signingIn{t: t, db: db, other: &identity.Store{Engine: another},
		node: &identity.Store{Engine: engine, DirectDB: func() *sql.DB { return db.DB }}}
	return p.somebody()
}

// somebody is another person at the same two nodes.
func (p *signingIn) somebody() *signingIn {
	p.t.Helper()
	next := *p
	next.person = "v1:identity:user:" + id.NewShortId()
	p.t.Cleanup(func() {
		_, err := p.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?
			OR (concept IN ('v1:identity:identity', 'v1:identity:authSession') AND payload->>'userId' = ?)
			OR (concept = 'v1:identity:authSession' AND payload->>'subject' IN (?, ?))`,
			next.person, next.person, next.person, memqlengine.BareShortId(next.person))
		assert.NoError(p.t, err)
	})
	require.NoError(p.t, authtest.FromBefore(func() error {
		return p.node.CreateUserOnFirstLogin(theServer(), next.person, "Ana", "ana-"+id.NewShortId()+"@example.test", "writer", false,
			identity.UserProfileSeed{})
	}))
	return &next
}

// theServer is the context in which a node writes what a sign-in leaves.
func theServer() context.Context {
	return auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
}

func inAnHour() string { return time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano) }

// passkey registers a passkey for the person and returns its id.
func (p *signingIn) passkey() string {
	p.t.Helper()
	passkey := id.NewShortId()
	require.NoError(p.t, (&webauthn.Store{Engine: p.node.Engine}).Create(theServer(), passkey, p.person, "A passkey",
		&webauthn.RegisteredCredential{CredentialId: "credential-" + passkey, PublicKey: "a key"}, p.person))
	return passkey
}

// loses is the person removing a passkey, which may be the last one: the letters let them in.
func (p *signingIn) loses(passkey string) {
	p.t.Helper()
	_, err := p.node.RemovePasskey(context.Background(),
		memqlengine.PasskeyRemoval{PasskeyID: passkey, Person: p.person, By: p.person, Ways: memqlengine.WaysIn{Letters: true}})
	require.NoError(p.t, err)
}

// letter is the person's address as a way in, and returns its id.
func (p *signingIn) letter() string {
	p.t.Helper()
	letter := id.NewShortId()
	require.NoError(p.t, p.node.CreateIdentityMagicLink(theServer(), letter, p.person, "Magic-link sign-in"))
	return letter
}

// directory is the person's link to their company's directory, and returns its id. It
// goes into the table as it is, because the kind's schema describes no such form
// (TestWhatASignInPresentsIsFoundWhileNobodyIsSignedIn).
func (p *signingIn) directory() string {
	p.t.Helper()
	link := id.NewShortId()
	payload, err := json.Marshal(map[string]any{"userId": p.person, "identityType": "oidc", "label": "Directory", "active": true,
		"credentials": map[string]any{"issuer": "https://directory.example.test", "subject": link}})
	require.NoError(p.t, err)
	_, err = p.db.NewInsert().Model(&concept.MemoryNode{ID: "v1:identity:identity:" + link, Concept: "v1:identity:identity", Type: concept.NodeTypeObject,
		CreatedAt: time.Now().UTC(), CreatedBy: "test", Schema: []byte(`{}`), Payload: payload}).Exec(context.Background())
	require.NoError(p.t, err)
	return link
}

// signIn opens a session with one of the three, or with "" as a sign-in does that
// names none. It returns the session's id and when the person signed in.
func (p *signingIn) signIn(with string) (session string, at time.Time) {
	p.t.Helper()
	session = id.NewShortId()
	require.NoError(p.t, p.node.CreateAuthSession(identity.ContextWithSystemActor(context.Background()), session, p.person,
		identity.HashSessionToken(session), "bff_exchange", p.person, with, "A browser", inAnHour()))
	row, err := p.node.LookupAuthSessionById(context.Background(), session)
	require.NoError(p.t, err)
	require.NotNil(p.t, row)
	require.WithinDuration(p.t, time.Now(), row.FirstAuthAt, time.Minute)
	return session, row.FirstAuthAt
}

// signedIn is the id alone.
func (p *signingIn) signedIn(with string) string {
	p.t.Helper()
	session, _ := p.signIn(with)
	return session
}

// session writes a session's row that says what a test gives, beside what every
// row has to say.
func (p *signingIn) session(says map[string]any) string {
	p.t.Helper()
	session := id.NewShortId()
	row := map[string]any{"subject": p.person, "tokenHash": identity.HashSessionToken(session), "source": "bff_exchange", "expiresAt": inAnHour()}
	for field, value := range says {
		row[field] = value
	}
	payload, err := json.Marshal(row)
	require.NoError(p.t, err)
	_, err = p.node.Engine.Execute(auth.ContextWithInternalOrigin(identity.ContextWithSystemActor(context.Background())),
		fmt.Sprintf(`insert("v1:identity:authSession", id=%q, payload=%s)`, session, payload))
	require.NoError(p.t, err)
	return session
}

// asks is what the other node answers whoever asks as the person, in a session, to
// add another passkey.
func (p *signingIn) asks(session string, now time.Time, slack time.Duration) error {
	return p.other.MayAddAnotherPasskey(auth.ContextWithClientOrigin(context.Background()), p.person, session, now, slack)
}

// THE FIRST PASSKEY needs no fresh sign-in: there is none yet to touch, and a person
// without one may have no letter either. It is so whatever session they ask from, and
// again once every passkey of theirs has ended.
func TestTheFirstPasskeyNeedsNoFreshSignIn(t *testing.T) {
	p := newSigningIn(t)
	p.letter()
	p.directory()
	p.somebody().passkey()
	session, at := p.signIn("")
	asked := func(refused bool, when string) {
		t.Helper()
		for name, session := range map[string]string{"an old session": session, "no session": "", "a session that no row has": "no-such-session"} {
			err := p.asks(session, at.Add(24*time.Hour), 0)
			if refused {
				assert.ErrorIs(t, err, identity.ErrFreshSignInRequired, "%s, %s", name, when)
			} else {
				assert.NoError(t, err, "%s, %s", name, when)
			}
		}
	}

	asked(false, "with no passkey")
	passkey := p.passkey()
	asked(true, "with a passkey")
	p.loses(passkey)
	asked(false, "with a passkey that has ended")
}

// ANOTHER PASSKEY IS ADDED WITHIN FIVE MINUTES of a touch or of a sign-in letter. A
// ceremony that is allowed longer to end gets that much more, and the clocks of two
// nodes may differ by half a minute.
func TestAnotherPasskeyIsAddedWithinFiveMinutesOfASignIn(t *testing.T) {
	p := newSigningIn(t)
	for way, with := range map[string]string{"a touch": p.passkey(), "a sign-in letter": p.letter()} {
		session, at := p.signIn(with)
		for _, tc := range []struct {
			name         string
			after, slack time.Duration
			refused      bool
		}{
			{"at once", 0, 0, false},
			{"after 4:59", 4*time.Minute + 59*time.Second, 0, false},
			{"after 5:00", 5 * time.Minute, 0, false},
			{"after 5:01", 5*time.Minute + time.Second, 0, true},
			{"after a day", 24 * time.Hour, 0, true},
			{"after 9:59, for a ceremony of five minutes", 9*time.Minute + 59*time.Second, 5 * time.Minute, false},
			{"after 10:01, for a ceremony of five minutes", 10*time.Minute + time.Second, 5 * time.Minute, true},
			{"by a clock 29 seconds behind", -29 * time.Second, 0, false},
			{"by a clock 31 seconds behind", -31 * time.Second, 0, true},
			{"by a clock 31 seconds behind, for a ceremony of five minutes", -31 * time.Second, 5 * time.Minute, true},
		} {
			err := p.asks(session, at.Add(tc.after), tc.slack)
			if tc.refused {
				assert.ErrorIs(t, err, identity.ErrFreshSignInRequired, "%s, %s", way, tc.name)
			} else {
				assert.NoError(t, err, "%s, %s", way, tc.name)
			}
		}
	}
}

// NOTHING ELSE COUNTS, however new it is: a session that began with neither, somebody
// else's session or way in, and one that has ended.
func TestOnlyATouchOrALetterOfTheirOwnIsAFreshSignIn(t *testing.T) {
	p := newSigningIn(t)
	passkey, lost := p.passkey(), p.passkey()
	now := time.Now().UTC()
	colleague := p.somebody()
	theirs := colleague.passkey()

	over := p.signedIn(passkey)
	p.loses(lost)
	ended, err := p.node.RevokeAuthSession(theServer(), over, "user_action")
	require.NoError(t, err)
	require.True(t, ended)
	assistants := id.NewShortId()
	_, err = p.node.CreateAssistantSession(identity.ContextWithSystemActor(context.Background()), 0, identity.NewAuthSession{
		SessionId: assistants, Subject: p.person, UserId: p.person, IdentityId: passkey,
		TokenHash: identity.HashSessionToken("access-" + assistants), RefreshTokenHash: identity.HashSessionToken("refresh-" + assistants),
		ClientId: "https://assistant.example/client.json", Assistant: "helper", Account: "an-account", Resource: "https://api.example.test/mcp", ExpiresAt: inAnHour()})
	require.NoError(t, err)

	for name, session := range map[string]string{
		"no session, as with a personal access token":     "",
		"a session that no row has":                       "no-such-session",
		"a sign-in that names no way in, as on a device":  p.signedIn(""),
		"a sign-in through a directory":                   p.signedIn(p.directory()),
		"a sign-in with something that no row has":        p.signedIn("no-such-identity"),
		"a passkey that has ended":                        p.session(map[string]any{"userId": p.person, "identityId": lost, "firstAuthenticatedAt": now.Format(time.RFC3339Nano)}),
		"a session that has ended":                        over,
		"an assistant that the passkey connected":         assistants,
		"a colleague's session":                           colleague.signedIn(theirs),
		"a colleague's session with the person's passkey": colleague.signedIn(passkey),
		"the person's session with a colleague's passkey": p.signedIn(theirs),
		"a session that does not say when it began":       p.session(map[string]any{"userId": p.person, "identityId": passkey}),
	} {
		for _, slack := range []time.Duration{0, 5 * time.Minute} {
			assert.ErrorIs(t, p.asks(session, now, slack), identity.ErrFreshSignInRequired, "%s, slack %s", name, slack)
		}
	}

	touched := p.signedIn(passkey)
	require.NoError(t, p.asks(touched, now, 0), "the sign-in that counts")
	for _, nobody := range []string{"", "  "} {
		assert.ErrorIs(t, p.other.MayAddAnotherPasskey(context.Background(), nobody, touched, now, 0), identity.ErrFreshSignInRequired, "nobody %q", nobody)
	}
}

// A RENEWAL IS NO SIGN-IN. It keeps a session going for weeks while nobody touches
// anything, so what counts is when the session began.
func TestARenewedSessionIsAsOldAsItsSignIn(t *testing.T) {
	p := newSigningIn(t)
	passkey := p.passkey()
	for ago, refused := range map[time.Duration]bool{10 * time.Minute: true, time.Minute: false} {
		began := time.Now().Add(-ago).UTC().Truncate(time.Microsecond)
		session := p.session(map[string]any{"userId": p.person, "identityId": passkey, "firstAuthenticatedAt": began.Format(time.RFC3339Nano)})
		require.NoError(t, p.node.RotateAuthSession(theServer(), session, identity.HashSessionToken("renewed-"+session), "", inAnHour()))
		row, err := p.other.LookupAuthSessionById(context.Background(), session)
		require.NoError(t, err)
		require.WithinDuration(t, time.Now(), row.LastRefreshedAt, 30*time.Second)
		require.Equal(t, []any{began, passkey}, []any{row.FirstAuthAt.UTC(), memqlengine.BareShortId(row.IdentityId)})

		err = p.asks(session, time.Now(), 0)
		if refused {
			assert.ErrorIs(t, err, identity.ErrFreshSignInRequired, "began %s ago", ago)
		} else {
			assert.NoError(t, err, "began %s ago", ago)
		}
	}
}

// EITHER FORM OF AN ID NAMES THE SAME ROW. A token, a row and a message carry a bare
// one or a full one, and which of them it is decides nothing.
//
// Whoever asks over a stream is named by its context as well. The rows are read by the
// server all the same: read as the caller's, one that they may not see would pass for a
// passkey that is not there.
func TestAFreshSignInIsFoundByEitherFormOfTheIds(t *testing.T) {
	p := newSigningIn(t)
	passkey, colleague := p.passkey(), p.somebody()
	colleague.passkey()
	asks := func(person, session string, now time.Time) error {
		ctx := auth.ContextWithAccess(auth.ContextWithClientOrigin(context.Background()), &auth.AccessContext{UserId: person, Role: auth.RoleReader})
		return p.other.MayAddAnotherPasskey(ctx, person, session, now, 0)
	}
	forms := func(kind, named string) []string {
		return []string{memqlengine.BareShortId(named), kind + ":" + memqlengine.BareShortId(named)}
	}
	for _, with := range forms("v1:identity:identity", passkey) {
		session, at := p.signIn(with)
		sessions := forms("v1:identity:authSession", session)
		for _, named := range forms("v1:identity:user", p.person) {
			sessions = append(sessions, p.session(map[string]any{"subject": named, "identityId": with, "firstAuthenticatedAt": at.Format(time.RFC3339Nano)}))
		}
		for _, session := range sessions {
			for _, person := range forms("v1:identity:user", p.person) {
				name := fmt.Sprintf("%s in %s with %s", person, session, with)
				assert.NoError(t, asks(person, session, at), name)
				assert.ErrorIs(t, asks(person, session, at.Add(time.Hour)), identity.ErrFreshSignInRequired, name)
			}
			for _, somebody := range forms("v1:identity:user", colleague.person) {
				assert.ErrorIs(t, asks(somebody, session, at), identity.ErrFreshSignInRequired, somebody)
			}
		}
	}
}

// EVERY WAY IN IS READ, and not the newest page of them.
func TestAPasskeyCountsBehindAPageOfNewerWaysIn(t *testing.T) {
	p := newSigningIn(t)
	passkey := p.passkey()
	for range 55 {
		p.letter()
	}
	session, at := p.signIn(passkey)
	assert.NoError(t, p.asks(session, at, 0), "the passkey is not found among the person's ways in")
	assert.ErrorIs(t, p.asks(session, at.Add(time.Hour), 0), identity.ErrFreshSignInRequired, "the person is taken for one without a passkey")
}

// unreadable is a graph on which the reads that name a construct fail.
type unreadable struct {
	identity.EngineExecutor
	construct string
}

var errUnreadable = errors.New("statement timeout")

func (e unreadable) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(query, " "+e.construct+"(") {
		return nil, errUnreadable
	}
	return e.EngineExecutor.Execute(ctx, query)
}

// WHAT CANNOT BE READ IS NO PERMISSION, AND NO REFUSAL. Whoever asked did nothing
// wrong that another sign-in would put right, so it comes back as the failure it is.
func TestAReadThatFailsNeitherAllowsNorRefusesAPasskey(t *testing.T) {
	p := newSigningIn(t)
	session, at := p.signIn(p.passkey())
	for _, construct := range []string{"signInIdentitiesForUser", "authSessionByIdSystem"} {
		err := (&identity.Store{Engine: unreadable{p.other.Engine, construct}}).MayAddAnotherPasskey(context.Background(), p.person, session, at, 0)
		assert.ErrorIs(t, err, errUnreadable, construct)
		assert.NotErrorIs(t, err, identity.ErrFreshSignInRequired, construct)
	}
	for name, store := range map[string]*identity.Store{"no engine": {}, "no store": nil} {
		err := store.MayAddAnotherPasskey(context.Background(), p.person, session, at, 0)
		assert.Error(t, err, name)
		assert.NotErrorIs(t, err, identity.ErrFreshSignInRequired, name)
	}
}
