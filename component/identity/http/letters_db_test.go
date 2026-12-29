package http

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/magiclink"
)

// mailbox is what the nodes of a test send to one address, and whether it goes. Other tests have
// people in the same database, whose letters go nowhere.
type mailbox struct {
	address string
	broken  bool
	took    chan magiclink.RecoveryLetter
}

func (c *atRecovery) mailbox() *mailbox {
	c.t.Helper()
	person, err := c.nodes[0].Store.LookupUserById(identity.ContextWithSystemActor(context.Background()), c.person)
	require.NoError(c.t, err)
	box := &mailbox{address: person.PrimaryEmail, took: make(chan magiclink.RecoveryLetter, 8)}
	require.NotEmpty(c.t, box.address)
	for _, node := range c.nodes {
		node.RecoveryLetters = box.send
	}
	return box
}

func (m *mailbox) send(_ context.Context, letter magiclink.RecoveryLetter) error {
	if letter.To != m.address {
		return errors.New("mail not delivered")
	}
	m.took <- letter
	if m.broken {
		return errors.New("mail not delivered")
	}
	return nil
}

// next has a node send what is due, later and later, until a letter comes for the person.
func (c *atRecovery) next(box *mailbox, node int) magiclink.RecoveryLetter {
	c.t.Helper()
	for range 60 {
		select {
		case letter := <-box.took:
			return letter
		default:
			c.clock = c.clock.Add(time.Minute)
			c.nodes[node].SendLetters(context.Background())
		}
	}
	c.t.Fatal("no letter came")
	return magiclink.RecoveryLetter{}
}

// A LETTER THAT DID NOT GO IS SENT AGAIN, by whichever node. Where places decide, whoever
// brought the key reads that the day has not begun, and it begins with the letter. Where roles
// decide the answer is what it was: the day began with the request.
func TestALetterAboutARecoveryIsSentUntilItGoes(t *testing.T) {
	authtest.BothWays(t, func(t *testing.T) {
		c := newAtRecovery(t)
		if c == nil {
			return
		}
		c.t = t
		box := c.mailbox()
		box.broken = true
		began, inPlaces := c.clock, auth.PlacesDecide()
		first := waits(t, brings(t, c.nodes[0], c.key))
		require.Equal(t, inPlaces, first.LetterOwed)
		if inPlaces {
			require.Empty(t, first.OpensAt)
		} else {
			require.Equal(t, asOf(began.Add(24*time.Hour)), first.OpensAt)
		}
		select {
		case letter := <-box.took: // it is sent at once, and nobody waited for it
			require.True(t, letter.Own)
		case <-time.After(20 * time.Second):
			t.Fatal("no letter came")
		}
		c.next(box, 1)
		require.Equal(t, first, withoutRef(waits(t, brings(t, c.nodes[1], c.key)), first))

		box.broken = false
		letter := c.next(box, 0)
		again := waits(t, brings(t, c.nodes[1], c.key))
		require.False(t, again.LetterOwed)
		if inPlaces {
			require.Equal(t, asOf(c.clock.Add(24*time.Hour)), again.OpensAt)
			c.clock = c.clock.Add(24*time.Hour - time.Second)
			require.Equal(t, again.OpensAt, waits(t, brings(t, c.nodes[0], c.key)).OpensAt)
			c.clock = c.clock.Add(time.Second)
			require.Equal(t, http.StatusOK, brings(t, c.nodes[0], c.key).Code)
		} else {
			require.Equal(t, first.OpensAt, again.OpensAt)
		}
		require.Equal(t, asOf(letter.OpensAt), again.OpensAt, "the letter says when")
		require.NotContains(t, c.log.buf.String(), box.address, "the log names nobody")
		require.NotContains(t, c.log.buf.String(), c.key)
	})
}

// withoutRef is an answer with the reference of another, which each has of its own.
func withoutRef(answer, other recoveryWaitsResponse) recoveryWaitsResponse {
	answer.ErrorId = other.ErrorId
	return answer
}
