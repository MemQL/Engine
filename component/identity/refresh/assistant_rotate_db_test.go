package refresh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// assistant_rotate_db_test.go -- what a refresh gives an assistant's session,
// and what it asks first. The rows are written by the real store.

func (n *twoNodes) says(token string) *identity.AccessTokenClaims {
	n.t.Helper()
	claims, err := n.nodes[0].Issuer.VerifyAccessToken(token, time.Now().UTC())
	require.NoError(n.t, err)
	return claims
}

// The kind of a session is on its row. Each refresh goes by it, also the one
// that is answered in the grace window.
func TestRotateNeverTurnsAnAssistantSessionIntoAPersons(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	session, token := n.session(true)
	for _, node := range n.nodes { // the second time in the grace window
		res, err := node.Rotate(served(), RotateInput{PresentedRefreshToken: token, ClientId: helperClient})
		require.NoError(t, err)
		require.True(t, res.Assistant)
		require.Equal(t, 600, res.ExpiresIn)
		claims := n.says(res.AccessToken)
		require.Equal(t, []string{"assistant", helperDoor, "helper", "a1", "Acme", session, "writer", "Ana"},
			[]string{claims.Class, claims.Door, claims.Assistant, claims.Account, claims.AccountName, claims.SessionId, claims.Role, claims.Name})
		require.Equal(t, n.person, claims.Subject)
	}

	_, own := n.session(false)
	res, err := n.nodes[0].Rotate(served(), RotateInput{PresentedRefreshToken: own})
	require.NoError(t, err)
	require.False(t, res.Assistant)
	require.Empty(t, n.says(res.AccessToken).Class)
}

func TestRotateRefusesAnAssistantSessionInOtherHands(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	session, token := n.session(true)
	before := n.read(session)
	for name, tc := range map[string]struct {
		in     RotateInput
		want   error
		reason string
		change func(*Rotator)
	}{
		"as a browser":          {RotateInput{Cookie: true}, ErrNotABrowserSession, "not_a_browser_session", nil},
		"as its client's page":  {RotateInput{Cookie: true, ClientId: helperClient}, ErrNotABrowserSession, "not_a_browser_session", nil},
		"for another client":    {RotateInput{ClientId: "board"}, ErrClientMismatch, "client_mismatch", nil},
		"out of the account":    {RotateInput{ClientId: helperClient}, ErrLeftAccount, "left_account", func(*Rotator) { n.accounts = []identity.AccountChoice{{ID: "a2"}} }},
		"as an ordinary client": {RotateInput{ClientId: helperClient}, ErrNotAnAssistant, "not_an_assistant", func(r *Rotator) { r.Cfg.RegisteredClients = nil }},
	} {
		t.Run(name, func(t *testing.T) {
			node, accounts := *n.nodes[0], n.accounts
			defer func() { n.accounts = accounts }()
			if tc.change != nil {
				tc.change(&node)
			}
			tc.in.PresentedRefreshToken = token
			res, err := node.Rotate(served(), tc.in)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, res)
			activity := n.audit.onStream(identity.StreamActivity)
			last := activity[len(activity)-1]
			require.Equal(t, []string{"session_refresh_blocked", tc.reason, "Helper", n.person}, []string{last.Action, last.FailureReason, last.ClientLabel, last.ActorUserId})
			require.Equal(t, session, memqlengine.BareShortId(last.TargetId))
			require.Equal(t, before, n.read(session))
		})
	}
}

// A request that does not say who asks is not complete, and that is all it says of
// the session. A client may send one to find out how this server wants to be told,
// and then another that tells it. So nothing is recorded, the session stays as it
// was, and the token works, also one that is in its grace window. The node's own
// log has one line, which holds the session and the address and nothing else.
func TestRotateRecordsNothingOfARequestThatNamesNoClient(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	session, replaced := n.session(true)
	res, err := n.nodes[0].Rotate(served(), RotateInput{PresentedRefreshToken: replaced, ClientId: helperClient})
	require.NoError(t, err)
	tokens := []string{replaced, res.RefreshToken}
	before, recorded := n.read(session), len(n.audit.events)
	for _, token := range tokens {
		for _, node := range n.nodes {
			var log bytes.Buffer
			node := *node
			node.Logger = slog.New(slog.NewJSONHandler(&log, nil))
			res, err := node.Rotate(served(), RotateInput{PresentedRefreshToken: token, SourceIP: "192.0.2.7"})
			require.ErrorIs(t, err, ErrNoClient)
			require.Nil(t, res)
			var line map[string]any
			require.NoError(t, json.Unmarshal(log.Bytes(), &line), "not one line")
			delete(line, "time")
			require.Equal(t, map[string]any{
				"level": "INFO", "msg": "refresh: an assistant's session, and no client named",
				"session_id": before.ID, "source_ip": "192.0.2.7",
			}, line)
		}
	}
	require.Len(t, n.audit.events, recorded)
	require.Equal(t, before, n.read(session))
	for _, token := range tokens {
		_, err := n.nodes[1].Rotate(served(), RotateInput{PresentedRefreshToken: token, ClientId: helperClient})
		require.NoError(t, err)
	}
}

// The other way round. A client that the settings call an assistant gets nothing
// for a session of the person's own, whether it is the client that the session
// was given to or the one that asks.
func TestRotateRefusesAnAssistantThePersonsOwnSession(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	for name, tc := range map[string]struct {
		givenTo string
		in      RotateInput
	}{
		"the assistant's, and it says so":     {helperClient, RotateInput{ClientId: helperClient}},
		"the assistant's, and nobody says so": {helperClient, RotateInput{}},
		"the assistant's, in a browser":       {helperClient, RotateInput{Cookie: true}},
		"the assistant's, for another client": {helperClient, RotateInput{ClientId: "board"}},
		"no client's, for the assistant":      {"", RotateInput{ClientId: helperClient}},
		"another client's, for the assistant": {"board", RotateInput{ClientId: helperClient}},
	} {
		t.Run(name, func(t *testing.T) {
			session, token := n.make(identity.NewAuthSession{Source: "bff_exchange", ClientId: tc.givenTo, ClientLabel: "A page"})
			before := n.read(session)
			tc.in.PresentedRefreshToken = token
			res, err := n.nodes[0].Rotate(served(), tc.in)
			require.ErrorIs(t, err, ErrPersonsOwnSession)
			require.Nil(t, res)
			activity := n.audit.onStream(identity.StreamActivity)
			last := activity[len(activity)-1]
			require.Equal(t, []string{"session_refresh_blocked", "persons_own_session", "A page", n.person}, []string{last.Action, last.FailureReason, last.ClientLabel, last.ActorUserId})
			require.Equal(t, session, memqlengine.BareShortId(last.TargetId))
			require.Equal(t, before, n.read(session))
		})
	}
}

// A connection's tokens are for one address, which belongs to somebody. Each
// refresh asks whose door it is now. The instance's own is there for every
// account, a front door for the account it is of, and any other address for
// nobody.
func TestRotateRefreshesAConnectionOnlyForADoorOfItsAccount(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	for name, tc := range map[string]struct {
		resource string
		own      string // the instance's own door
		doors    frontDoors
		open     bool
	}{
		"the instance's own":                       {helperDoor, helperDoor, nil, true}, // which needs no list
		"one the instance had before":              {helperDoor, "https://api.elsewhere.example.test/mcp", frontDoors{}, false},
		"one of an instance that has none now":     {helperDoor, "", frontDoors{}, false},
		"its account's front door":                 {accountDoor, helperDoor, frontDoors{"memql.acme.test": "a1"}, true},
		"another account's front door":             {accountDoor, helperDoor, frontDoors{"memql.acme.test": "a2"}, false},
		"a front door that is gone":                {accountDoor, helperDoor, frontDoors{"memql.other.test": "a1"}, false},
		"a front door where the instance has none": {accountDoor, "", frontDoors{"memql.acme.test": "a1"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			session, token := n.connection(tc.resource)
			before := n.read(session)
			node := *n.nodes[0]
			node.Cfg.AssistantDoorURL, node.Doors = tc.own, identity.NewDoorResolver(tc.doors)
			res, err := node.Rotate(served(), RotateInput{PresentedRefreshToken: token, ClientId: helperClient})
			if tc.open {
				require.NoError(t, err)
				require.Equal(t, tc.resource, n.says(res.AccessToken).Door)
				return
			}
			require.ErrorIs(t, err, ErrDoorGone)
			require.Nil(t, res)
			activity := n.audit.onStream(identity.StreamActivity)
			last := activity[len(activity)-1]
			require.Equal(t, []string{"session_refresh_blocked", "invalid_target", "Helper", n.person}, []string{last.Action, last.FailureReason, last.ClientLabel, last.ActorUserId})
			require.Equal(t, session, memqlengine.BareShortId(last.TargetId))
			require.Equal(t, before, n.read(session))
		})
	}
}

// Nothing is known about the person's accounts, or about the front doors, when
// they cannot be read. That refuses nobody.
func TestRotateDoesNotDecideWhenAListCannotBeRead(t *testing.T) {
	n := newTwoNodes(t)
	if n == nil {
		return
	}
	session, token := n.connection(accountDoor)
	before := n.read(session)
	for name, breaks := range map[string]func(*Rotator){
		"the accounts cannot be read": func(r *Rotator) {
			r.Accounts = func(context.Context, string) ([]identity.AccountChoice, error) {
				return nil, errors.New("statement timeout")
			}
		},
		"no list of accounts is wired":    func(r *Rotator) { r.Accounts = nil },
		"the front doors cannot be read":  func(r *Rotator) { r.Doors = identity.NewDoorResolver(frontDoors(nil)) },
		"no list of front doors is wired": func(r *Rotator) { r.Doors = nil },
	} {
		t.Run(name, func(t *testing.T) {
			node := *n.nodes[0]
			breaks(&node)
			res, err := node.Rotate(served(), RotateInput{PresentedRefreshToken: token, ClientId: helperClient})
			require.ErrorContains(t, err, "accounts")
			require.NotErrorIs(t, err, ErrLeftAccount)
			require.NotErrorIs(t, err, ErrDoorGone)
			require.Nil(t, res)
			require.Empty(t, n.audit.onStream(identity.StreamActivity))
			require.Equal(t, before, n.read(session))
		})
	}
}
