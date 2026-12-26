package identity_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// opensBy is everything that one touch of a passkey can leave: what writes it, by its name.
func (p *signingIn) opensBy(t *testing.T, passkey string) map[string]func(store *identity.Store) error {
	t.Helper()
	later := time.Now().Add(time.Hour).UTC()
	hash := func() string { return identity.HashSessionToken(id.NewShortId()) }
	return map[string]func(store *identity.Store) error{
		"a code": func(store *identity.Store) error {
			return store.CreateAuthCode(theServer(), id.NewShortId(), hash(), "client", "https://client.example/callback", "", "challenge", "S256", p.person, passkey, "", inAnHour())
		},
		"a session": func(store *identity.Store) error {
			return store.CreateAuthSession(theServer(), id.NewShortId(), p.person, hash(), "bff_exchange", p.person, passkey, "A browser", inAnHour())
		},
		"an assistant's code": func(store *identity.Store) error {
			return store.CreateAssistantAuthCode(theServer(), identity.NewAssistantAuthCode{CodeId: id.NewShortId(), CodeHash: hash(), ClientId: "client",
				RedirectURI: "https://client.example/callback", CodeChallenge: "challenge", CodeChallengeMethod: "S256", UserId: p.person, IdentityId: passkey,
				Account: "an-account", Resource: "https://api.example.test/mcp", ExpiresAt: later})
		},
		"an assistant's session": func(store *identity.Store) error {
			_, err := store.CreateAssistantSession(theServer(), 0, identity.NewAuthSession{SessionId: id.NewShortId(), Subject: p.person, UserId: p.person, IdentityId: passkey,
				TokenHash: hash(), RefreshTokenHash: hash(), ClientId: "client", Assistant: "helper", Account: "an-account", Resource: "https://api.example.test/mcp", ExpiresAt: inAnHour()})
			return err
		},
		"a ticket": func(store *identity.Store) error {
			return store.CreateConnectTicket(theServer(), identity.ConnectTicketRow{ID: id.NewShortId(), TicketHash: hash(), Purpose: "connections", UserId: p.person, IdentityId: passkey, ExpiresAt: later})
		},
		"an approval": func(store *identity.Store) error {
			asked := identity.ApprovalRequestRow{ID: id.NewShortId(), RequestHash: hash(), Says: "Lend the Mac", Digest: hash(), Subject: "notices.noticeAnswer", ExpiresAt: later}
			if err := store.CreateApprovalRequest(theServer(), asked); err != nil {
				return err
			}
			waits, err := store.LookupApprovalRequestById(theServer(), asked.ID)
			if err != nil {
				return err
			}
			return store.ApproveApprovalRequest(theServer(), waits, time.Now(), p.person, passkey, "")
		},
	}
}

// atTheWrite is a node at which something happens after it has looked for a passkey, and
// before it writes what the passkey opens.
type atTheWrite struct {
	identity.EngineExecutor
	once    *sync.Once
	happens func()
}

func (e atTheWrite) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	res, err := e.EngineExecutor.Execute(ctx, query)
	if strings.HasPrefix(query, "query passkeyById(") {
		e.once.Do(e.happens)
	}
	return res, err
}

func (p *signingIn) at(happens func()) *identity.Store {
	return &identity.Store{Engine: atTheWrite{p.other.Engine, &sync.Once{}, happens}, DirectDB: p.node.DirectDB}
}

// A PASSKEY THAT WAS REMOVED OPENS NOTHING, at any node: not by a touch from before, and not
// when it is removed at the very moment at which something is written for one.
func TestWhatAPasskeyOpensIsWrittenOnlyWhileItStands(t *testing.T) {
	p := newSigningIn(t)
	touched, removed, node := p.passkey(), p.passkey(), p.at(func() {})
	p.loses(removed)

	for name, write := range p.opensBy(t, touched) {
		require.NoError(t, write(node), "%s with a passkey that stands", name)
	}
	for name, write := range p.opensBy(t, "v1:identity:identity:"+removed) {
		require.ErrorIs(t, write(node), identity.ErrAccessEnded, "%s with a passkey that was removed", name)
	}
	for _, name := range []string{"a code", "a session", "an assistant's code", "an assistant's session", "a ticket", "an approval"} {
		removing := p.passkey()
		err := p.opensBy(t, removing)[name](p.at(func() { p.loses(removing) }))
		require.ErrorIs(t, err, identity.ErrAccessEnded, "%s with a passkey that is removed at that moment", name)
	}
}

// A passkey is used in two browsers at once, and each touch writes to its row. That refuses
// neither of them.
func TestAnotherTouchAtThatMomentRefusesNothing(t *testing.T) {
	p := newSigningIn(t)
	for _, name := range []string{"a code", "a session", "an assistant's code", "an assistant's session", "a ticket", "an approval"} {
		passkey := p.passkey()
		passkeys := &webauthn.Store{Engine: p.node.Engine}
		err := p.opensBy(t, passkey)[name](p.at(func() {
			row, err := passkeys.LookupByCredentialId(theServer(), "credential-"+passkey)
			require.NoError(t, err)
			require.NoError(t, passkeys.RecordAssertion(theServer(), row, 8, false, time.Now()))
		}))
		require.NoError(t, err, name)
	}
}

// Whether it stands cannot always be read. Then nothing is written, and nobody is told that
// the passkey is gone.
func TestAPasskeyThatCannotBeReadOpensNothing(t *testing.T) {
	p := newSigningIn(t)
	for name, write := range p.opensBy(t, p.passkey()) {
		err := write(&identity.Store{Engine: unreadable{p.other.Engine, "passkeyById"}, DirectDB: p.node.DirectDB})
		require.ErrorIs(t, err, errUnreadable, name)
		require.False(t, errors.Is(err, identity.ErrAccessEnded), name)
	}
}

// THE BOOKKEEPING OF A TOUCH DOES NOT BRING A PASSKEY BACK. It is written after the touch, and
// the passkey may be removed in between.
func TestTheRecordOfATouchDoesNotBringAPasskeyBack(t *testing.T) {
	p := newSigningIn(t)
	passkey := p.passkey()
	passkeys := &webauthn.Store{Engine: p.other.Engine}
	touched, err := passkeys.LookupByCredentialId(theServer(), "credential-"+passkey)
	require.NoError(t, err)
	require.True(t, touched.Active)
	p.loses(passkey)
	_ = passkeys.RecordAssertion(theServer(), touched, 8, false, time.Now())
	now, err := (&webauthn.Store{Engine: p.node.Engine}).LookupByCredentialId(memqlengine.ContextWithFreshRead(theServer()), "credential-"+passkey)
	require.NoError(t, err)
	require.False(t, now.Active)
}
