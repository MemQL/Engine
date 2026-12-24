package identity

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// read_then_write_db_test.go -- the writes that hold only for the row that was
// read: the use of a code, and the refresh and the ending of a session.
//
// POSTGRES-GATED, because the fence compares versions in the write's own
// transaction. Two stores over one database are two identity processes.

// A CODE WORKS ONCE, whoever it was made for. It arrives several times together
// at two identity processes. All of them read it unused, and one uses it.
func TestACodeUsedManyTimesAtOnceWorksOnce(t *testing.T) {
	first, _, db := standingReplica(t)
	if first == nil {
		return
	}
	second, _, _ := standingReplica(t)
	stores := []*Store{first, second}
	client, person := limitPeople()
	ctx := ContextWithSystemActor(context.Background())
	for kind, create := range map[string]func(NewAssistantAuthCode) error{
		"an assistant's": func(in NewAssistantAuthCode) error { return first.CreateAssistantAuthCode(ctx, in) },
		"a sign-in's": func(in NewAssistantAuthCode) error {
			return first.CreateAuthCode(ctx, in.CodeId, in.CodeHash, client, "https://board.example.test/callback", "s1",
				in.CodeChallenge, in.CodeChallengeMethod, person, "", "", in.ExpiresAt.UTC().Format(time.RFC3339Nano))
		},
	} {
		t.Run(kind, func(t *testing.T) {
			for range 5 {
				in := helperCode(t, db, person)
				require.NoError(t, create(in))
				errs := make([]error, 8)
				atOnce(len(errs), func(i int) {
					store := stores[i%2]
					read, err := store.LookupAuthCodeByCodeHash(ctx, in.CodeHash)
					if err == nil {
						err = store.ConsumeAuthCode(ctx, read, fmt.Sprintf("192.0.2.%d", i))
					}
					errs[i] = err
				})
				won := 0
				for _, err := range errs {
					if err == nil {
						won++
						continue
					}
					require.ErrorIs(t, err, ErrAuthCodeAlreadyConsumed)
				}
				require.Equal(t, 1, won)
				used, err := second.LookupAuthCodeByCodeHash(ctx, in.CodeHash)
				require.NoError(t, err)
				require.False(t, used.ConsumedAt.IsZero())
			}
		})
	}
}

// A REFRESH WRITES THE SESSION THAT WAS READ AND NO OTHER. After another write,
// another refresh's or an ending, what was read before writes nothing.
func TestOnlyTheSessionThatWasReadIsRefreshed(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	ctx := ContextWithSystemActor(context.Background())
	in := limitSession(t, db, "", "v1:identity:user:"+id.NewShortId())
	require.NoError(t, store.CreateClientAuthSession(ctx, 0, in))
	read := func() *AuthSessionRow {
		row, err := store.LookupAuthSessionById(ctx, in.SessionId)
		require.NoError(t, err)
		require.NotNil(t, row)
		return row
	}
	first, second, third := HashSessionToken("first"), HashSessionToken("second"), HashSessionToken("third")

	made := read()
	require.NoError(t, store.RotateAuthSessionIfUnchanged(ctx, made, first, "", in.ExpiresAt))
	refreshed := read()
	require.Equal(t, first, refreshed.RefreshTokenHash)
	require.ErrorIs(t, store.RotateAuthSessionIfUnchanged(ctx, made, second, "", in.ExpiresAt), ErrAuthSessionChanged)
	require.Equal(t, refreshed, read())

	_, err := store.RevokeAuthSession(ctx, in.SessionId, "user_action")
	require.NoError(t, err)
	ended := read()
	require.False(t, ended.RevokedAt.IsZero())
	require.ErrorIs(t, store.RotateAuthSessionIfUnchanged(ctx, refreshed, third, first, in.ExpiresAt), ErrAuthSessionChanged)
	require.Equal(t, ended, read())
}

// AN ENDING TAKES ITS TURN WITH A REFRESH. A fence sees what is committed, and
// waits for another fenced write that is not. An ending without one would be
// passed by while it is on its way, and come out older than the refresh.
func TestAnEndingIsFencedOnItsSession(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	ctx := ContextWithSystemActor(context.Background())
	in := limitSession(t, db, "", "v1:identity:user:"+id.NewShortId())
	require.NoError(t, store.CreateClientAuthSession(ctx, 0, in))

	writes := &sessionWrites{EngineExecutor: store.Engine, session: in.SessionId}
	_, err := (&Store{Engine: writes}).RevokeAuthSession(ctx, in.SessionId, "user_action")
	require.NoError(t, err)
	require.Equal(t, []bool{true}, writes.fenced)
	row, err := store.LookupAuthSessionById(ctx, in.SessionId)
	require.NoError(t, err)
	require.Equal(t, "user_action", row.RevokedReason)
}

// AN ENDING GOES ON UNTIL IT HOLDS, however many refreshes come before it. It is told
// that it ended the session, so that it is recorded.
func TestAnEndingGoesOnUntilItHolds(t *testing.T) {
	store, _, db := standingReplica(t)
	if store == nil {
		return
	}
	ctx := ContextWithSystemActor(context.Background())
	in := limitSession(t, db, "", "v1:identity:user:"+id.NewShortId())
	require.NoError(t, store.CreateClientAuthSession(ctx, 0, in))
	refreshed := &overtaken{EngineExecutor: store.Engine, times: 40, by: func() {
		require.NoError(t, store.RotateAuthSession(ctx, in.SessionId, HashSessionToken("next"), "", in.ExpiresAt))
	}}
	ended, err := (&Store{Engine: refreshed}).RevokeAuthSession(ctx, in.SessionId, "user_action")
	require.NoError(t, err)
	require.True(t, ended)
	require.Zero(t, refreshed.times)
	row, err := store.LookupAuthSessionById(ctx, in.SessionId)
	require.NoError(t, err)
	require.Equal(t, []string{"user_action", HashSessionToken("next")}, []string{row.RevokedReason, row.RefreshTokenHash})
}

// NOT FOR EVER. An ending that a refresh comes before every time gives up when its
// time is over, and says that the session was not ended.
func TestAnEndingGivesUpWhenItsTimeIsOver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		_, err := (&Store{Engine: neverItsTurn{}}).RevokeAuthSession(context.Background(), "session", "user_action")
		require.True(t, memqlengine.IsRowVersionChanged(err), "got %v", err)
		require.InDelta(t, 15, time.Since(start).Seconds(), 1)
	})
}

// A SESSION ENDS ONCE. Of several endings together, at two identity processes, one
// is told that it ended the session. The others leave it as it is, with when it
// ended and why, and so does one that comes later.
func TestOneOfSeveralEndingsEndsTheSession(t *testing.T) {
	first, _, db := standingReplica(t)
	if first == nil {
		return
	}
	second, _, _ := standingReplica(t)
	stores := []*Store{first, second}
	ctx, person := ContextWithSystemActor(context.Background()), "v1:identity:user:"+id.NewShortId()
	reasons := []string{"user_action", "all_sessions", "admin", "replaced", "reuse_detected"}
	for range 5 {
		in := limitSession(t, db, "", person)
		require.NoError(t, first.CreateClientAuthSession(ctx, 0, in))
		read := func() *AuthSessionRow {
			row, err := second.LookupAuthSessionById(ctx, in.SessionId)
			require.NoError(t, err)
			return row
		}
		ended, errs := make([]bool, len(reasons)), make([]error, len(reasons))
		atOnce(len(reasons), func(i int) {
			ended[i], errs[i] = stores[i%2].RevokeOwnAuthSession(ctx, in.SessionId, person, reasons[i])
		})
		var by []string
		for i, reason := range reasons {
			require.NoError(t, errs[i])
			if ended[i] {
				by = append(by, reason)
			}
		}
		require.Len(t, by, 1, "who says that they ended it")
		row := read()
		require.Equal(t, by[0], row.RevokedReason)

		again, err := first.RevokeOwnAuthSession(ctx, in.SessionId, person, "admin")
		require.NoError(t, err)
		require.False(t, again)
		again, err = first.RevokeAuthSession(ctx, in.SessionId, "admin")
		require.NoError(t, err)
		require.False(t, again)
		require.Equal(t, row, read())
	}
}

// neverItsTurn is a session that is refreshed before every write that would end
// it.
type neverItsTurn struct{}

func (neverItsTurn) Execute(_ context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if !strings.HasPrefix(query, "mutation ") {
		return &memqlengine.ExecuteResult{}, nil
	}
	time.Sleep(100 * time.Millisecond)
	return nil, memqlengine.ErrRowVersionChanged
}

// overtaken is a session that somebody else writes, a number of times, at the last
// moment before it would be ended.
type overtaken struct {
	EngineExecutor
	times int
	by    func()
}

func (e *overtaken) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if e.times > 0 && strings.HasPrefix(query, "mutation revokeAuthSession(") {
		e.times--
		e.by()
	}
	return e.EngineExecutor.Execute(ctx, query)
}

// sessionWrites notes of every write of one session whether it was fenced.
type sessionWrites struct {
	EngineExecutor
	session string
	fenced  []bool
}

func (w *sessionWrites) Execute(ctx context.Context, query string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(query, "mutation ") {
		w.fenced = append(w.fenced, memqlengine.HasRowVersionFence(ctx, "v1:identity:authSession", w.session))
	}
	return w.EngineExecutor.Execute(ctx, query)
}
