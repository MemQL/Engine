package memql

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	lang "github.com/MemQL/Engine/component/language/parser"
)

func TestWhoReadsAKindIsSaidOnceAndOfAnAppsKind(t *testing.T) {
	const entry = "v1:ledger:entry"
	t.Cleanup(func() { UnregisterShown(entry) })
	for _, name := range []string{"", "entry", "v1:identity:user", "v1:rbac:tick", "v1:ledger:entry:one", "v1:ledger:bad!name"} {
		require.Panics(t, func() { RegisterShownBy(name, "ledger/see") }, name)
		require.Panics(t, func() { RegisterPersonal(name) }, name)
	}
	require.Panics(t, func() { RegisterShownBy(entry) }, "no permission")
	for _, permission := range []string{"", "see", "ledger/", "/see", "app:ledger", "ledger/see/all", "ledger /see"} {
		require.Panics(t, func() { RegisterShownBy(entry, "ledger/see", permission) }, permission)
	}
	RegisterShownBy(entry, "ledger/see", "books/see")
	require.Panics(t, func() { RegisterShownBy(entry, "ledger/see") }, "twice")
	require.Panics(t, func() { RegisterPersonal(entry) }, "one or the other")
	UnregisterShown(entry)
	RegisterPersonal(entry)
	require.Panics(t, func() { RegisterShownBy(entry, "ledger/see") }, "one or the other")
}

func TestWhoReadsAKindIsCheckedAsANodeStarts(t *testing.T) {
	const entry = "v1:ledger:entry"
	auth.RegisterPermissions("ledger", auth.Own, auth.Permission{ID: "see", Says: "See", For: auth.ForTeam, Money: auth.NotMoney,
		Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: "app:ledger"}}})
	t.Cleanup(func() { auth.UnregisterPermissions("ledger") })
	t.Cleanup(func() { UnregisterShown(entry) })
	owned := &lang.RowAuthzDecl{Tier: lang.RowAuthzOwned, Owner: "ownerUserId"}
	loadedWith := func(rule *lang.RowAuthzDecl) guardTestRegistry {
		c := stubConcept(entry)
		c.RowAuthz = rule
		return guardTestRegistry{entry: c}
	}
	require.NoError(t, CheckShownBy(nil), "nothing is said")

	RegisterShownBy(entry, "ledger/see")
	require.NoError(t, CheckShownBy(loadedWith(owned)))
	require.NoError(t, CheckShownBy(loadedWith(&lang.RowAuthzDecl{Tier: lang.RowAuthzClusterOwner})))
	require.ErrorContains(t, CheckShownBy(nil), entry+" is not loaded")
	require.ErrorContains(t, CheckShownBy(loadedWith(nil)), entry)
	require.ErrorContains(t, CheckShownBy(loadedWith(&lang.RowAuthzDecl{Tier: lang.RowAuthzPublic})), entry)
	require.ErrorContains(t, CheckShownBy(loadedWith(&lang.RowAuthzDecl{Tier: lang.RowAuthzGranted})), entry)
	UnregisterShown(entry)
	RegisterShownBy(entry, "ledger/see", "ledger/count")
	require.ErrorContains(t, CheckShownBy(loadedWith(owned)), "ledger/count")

	UnregisterShown(entry)
	RegisterPersonal(entry)
	require.NoError(t, CheckShownBy(loadedWith(owned)))
	require.ErrorContains(t, CheckShownBy(loadedWith(&lang.RowAuthzDecl{Tier: lang.RowAuthzClusterOwner})), "personal")
	require.ErrorContains(t, CheckShownBy(loadedWith(&lang.RowAuthzDecl{Tier: lang.RowAuthzOwned, Owner: lang.RowAuthzSelfOwnedField})), "personal")
}
