package accounts

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

type noLicense struct{}

func (noLicense) Names(string) bool { return false }
func (noLicense) Settled() bool     { return true }

// The rows of an app that the instance has not are listed to nobody by the tools of an account.
func TestAccountRowsOfAnAppThatIsNotThere(t *testing.T) {
	eng, db := moveEngine(t)
	f := newMvFixture(t, db)
	f.voyage(t, db, "one", f.a, "Shown to nobody")
	inv := New(func() *bun.DB { return db }, memorynodes.List, nil)
	inv.accountAccess = func(context.Context, string) bool { return true }
	moves := NewMoves(inv, eng, eng, nil)
	authtest.EverybodyIs(t, auth.PlaceOwner)
	list := func() error {
		_, err := moves.handleRows(mvPerson(f.owner), map[string]any{"accountId": f.a, "concept": harborVoyage}, 0)
		return err
	}
	require.NoError(t, list())
	t.Cleanup(auth.SetInstanceLicense(noLicense{}, false))
	require.ErrorIs(t, list(), memql.ErrNotLicensed)
	authtest.EverybodyIs(t, auth.PlaceNone)
	require.ErrorIs(t, list(), memql.ErrNoPlace, "whoever left is told nothing of the apps")
}
