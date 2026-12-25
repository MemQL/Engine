package http

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/pat"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

type peopleOf struct{ store *identity.Store }

func (p peopleOf) UserById(ctx context.Context, id string) (*pat.UserSummary, error) {
	row, err := p.store.LookupUserById(ctx, id)
	if err != nil || row == nil {
		return nil, err
	}
	return &pat.UserSummary{ID: row.ID, PrimaryEmail: row.PrimaryEmail, Role: row.Role, Active: true}, nil
}

// A SCRIPT GOES ON USING A TOKEN WHILE THE ADDRESS IS SHOWN on another node. Each use of it is
// written on its row, as a node of the release before does it, and none of them makes the token
// good again.
func TestATokenInUseIsOverWhenTheAddressIsShown(t *testing.T) {
	for range 5 {
		c, nodes, db := newConnectingOnReplicas(t)
		if nodes == nil {
			return
		}
		tokens := &pat.Store{Engine: nodes[0].Store.Engine}
		plain, hash, err := pat.Mint()
		require.NoError(t, err)
		bare, err := pat.NewId()
		require.NoError(t, err)
		require.NoError(t, tokens.Create(auth.ContextWithInternalOrigin(identity.ContextWithSystemActor(context.Background())), bare, c.person, "a script", hash))
		cameInByALink(t, db, c.person)

		node := &pat.Verifier{Store: tokens, Users: peopleOf{nodes[0].Store}}
		ctx, stop := context.WithCancel(memqlengine.ContextWithFreshRead(identity.ContextWithSystemActor(context.Background())))
		var uses atomic.Int32
		var script sync.WaitGroup
		for range 3 {
			script.Add(1)
			go func() {
				defer script.Done()
				for ctx.Err() == nil {
					if _, err := node.VerifyToken(ctx, plain); err == nil {
						uses.Add(1)
						_, _ = nodes[0].Store.Engine.Execute(auth.ContextWithInternalOrigin(ctx), fmt.Sprintf(`mutation bumpPATLastUsedAt(identityId: %q, lastUsedAt: %q)`, bare, time.Now().UTC().Format(time.RFC3339Nano)))
					}
				}
			}()
		}
		require.Eventually(t, func() bool { return uses.Load() > 3 }, 10*time.Second, time.Millisecond, "the token was never good")
		_, err = nodes[1].Store.AddressShown(identity.ContextWithSystemActor(context.Background()), theirs(t, nodes[1], c.person), memqlengine.AddressShownBy{Address: theirs(t, nodes[1], c.person).PrimaryEmail, How: "letter"})
		require.NoError(t, err)
		time.Sleep(50 * time.Millisecond)
		stop()
		script.Wait()
		_, err = node.VerifyToken(memqlengine.ContextWithFreshRead(identity.ContextWithSystemActor(context.Background())), plain)
		require.ErrorIs(t, err, pat.ErrPATRevoked, "after %d uses", uses.Load())
	}
}

// A TOKEN IN USE IS WRITTEN AT MOST ONCE A MINUTE, however many use it on however many nodes, so
// whoever ends it does not wait for its uses. What it says of its last use is a minute old at
// the most.
func TestATokenInUseIsWrittenOnceAMinute(t *testing.T) {
	c, nodes, db := newConnectingOnReplicas(t)
	if nodes == nil {
		return
	}
	plain, hash, err := pat.Mint()
	require.NoError(t, err)
	bare, err := pat.NewId()
	require.NoError(t, err)
	ctx := memqlengine.ContextWithFreshRead(identity.ContextWithSystemActor(context.Background()))
	require.NoError(t, (&pat.Store{Engine: nodes[0].Store.Engine}).Create(auth.ContextWithInternalOrigin(ctx), bare, c.person, "a script", hash))
	versions := func() (are int) {
		require.NoError(t, db.QueryRowContext(context.Background(), `SELECT count(*) FROM "MemoryNodes" WHERE id = ?`, "v1:identity:identity:"+bare).Scan(&are))
		return are
	}
	used := func() {
		for _, node := range append(nodes, nodes...) {
			_, err := (&pat.Verifier{Store: &pat.Store{Engine: node.Store.Engine}, Users: peopleOf{node.Store}}).VerifyToken(ctx, plain)
			require.NoError(t, err)
		}
	}
	made := versions()
	used()
	require.Equal(t, made+1, versions(), "the first use says so, and no other in the same minute")
	_, err = db.ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = payload || jsonb_build_object('lastUsedAt', ?::text) WHERE id = ?`,
		time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano), "v1:identity:identity:"+bare)
	require.NoError(t, err)
	used()
	require.Equal(t, made+2, versions(), "a use after a minute says so")
}

// WHOEVER CAME IN BY THE LINK KEEPS ASKING FOR TOKENS in their own session while the person with
// the address follows their first letter. None is made, before it or after.
func TestNoTokenIsMadeAroundTheAddressBeingShown(t *testing.T) {
	c, nodes, db := newConnectingOnReplicas(t)
	if nodes == nil {
		return
	}
	cameInByALink(t, db, c.person)
	was := theirs(t, nodes[0], c.person)
	session := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: c.person, PrimaryEmail: was.PrimaryEmail, Role: auth.Role(was.Role)})
	session = auth.ContextWithClaims(session, map[string]any{"class": "user", "sub": c.person})
	session = auth.ContextWithCredentialStanding(session, c.person, func() error { // the counter that the session's token has
		if now := theirs(t, nodes[0], c.person); now.RevocationEpoch != was.RevocationEpoch {
			return identity.ErrAccessEnded
		}
		return nil
	})
	tokens := &pat.Store{Engine: nodes[0].Store.Engine}
	var shown atomic.Bool
	var askedBefore, askedAfter, made atomic.Int32
	var asking sync.WaitGroup
	for range 4 {
		asking.Add(1)
		go func() {
			defer asking.Done()
			for askedAfter.Load() < 40 {
				after := shown.Load()
				if tokens.Create(session, id.NewShortId(), c.person, "mine", id.NewShortId()) == nil {
					made.Add(1)
				}
				if after {
					askedAfter.Add(1)
				} else {
					askedBefore.Add(1)
				}
			}
		}()
	}
	require.Eventually(t, func() bool { return askedBefore.Load() > 10 }, 10*time.Second, time.Millisecond)
	_, err := nodes[1].Store.AddressShown(identity.ContextWithSystemActor(context.Background()), theirs(t, nodes[1], c.person), memqlengine.AddressShownBy{Address: was.PrimaryEmail, How: "letter"})
	shown.Store(true)
	asking.Wait()
	require.NoError(t, err)
	require.Zero(t, made.Load())
	_, good := newestIs(t, db, "v1:identity:identity", "userId", c.person, "active", "true")
	require.Zero(t, good, "a key of the person is still good")
}

// AN APP THAT RUNS FOR WHOEVER CAME IN BY THE LINK is let in for hours by a token that names no
// session. It is over when the address is shown. For everybody else a run goes on until its
// token runs out, and so does one that begins after that.
func TestTheRunOfAnAppEndsWhenTheAddressIsShown(t *testing.T) {
	c, nodes, db := newConnectingOnReplicas(t)
	if nodes == nil {
		return
	}
	run := func() *verifier.VerifiedClaims {
		body := httptest.NewRecorder()
		nodes[0].mintAppSessionCredential(body, httptest.NewRequest(http.MethodPost, "/auth/node/bootstrap", nil), NodeBootstrapRequest{OwnerUserId: c.person, SessionId: "a-run"})
		require.Equal(t, http.StatusOK, body.Code, body.Body.String())
		claims, err := nodes[0].Issuer.VerifyAccessToken(decodeBootstrapResponse(t, body).PlainToken, time.Now().UTC())
		require.NoError(t, err)
		return &verifier.VerifiedClaims{Source: verifier.SourceJWT, Class: claims.Class, UserId: claims.Subject, OverAtEpoch: claims.OverAtEpoch}
	}
	stands := func(run *verifier.VerifiedClaims) error {
		return verifier.SessionStanding{Source: nodes[1].Store}.CheckStanding(identity.ContextWithSystemActor(context.Background()), run)
	}
	shows := func() {
		_, err := nodes[1].Store.AddressShown(identity.ContextWithSystemActor(context.Background()), theirs(t, nodes[1], c.person), memqlengine.AddressShownBy{Address: theirs(t, nodes[1], c.person).PrimaryEmail, How: "letter"})
		require.NoError(t, err)
	}
	without := run()
	require.Zero(t, without.OverAtEpoch, "a run of somebody whom no link let in")

	cameInByALink(t, db, c.person)
	before := run()
	require.NoError(t, stands(before))
	shows()
	require.ErrorIs(t, stands(before), verifier.ErrTokenSuperseded)
	require.NoError(t, stands(run()))
	require.NoError(t, stands(without))
}
