package masterkey

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/secret"
)

// WHOEVER ASKS IS JUDGED FIRST, and nothing is read for anybody who is no owner:
// the names are read as the deployment itself. The cluster borrows an owner's
// rights for work of its own, and is none. An owner whose session is in a client
// account is there as one of its people. Each is refused, by the code for a right
// that somebody does not have: nothing has gone wrong in the node.
func TestNothingIsReadForAnybodyButAnOwner(t *testing.T) {
	t.Setenv(secret.EnvMasterKey, madeUpKey(t))
	t.Setenv(secret.EnvSecondMasterKey, "")
	asked := false
	service, err := New(Options{
		DB:          func() *bun.DB { asked = true; return nil },
		OpenSession: func(context.Context) (*sql.Conn, func(), error) { asked = true; return nil, nil, errServer },
	})
	if err != nil {
		t.Fatal(err)
	}
	as := func(role auth.Role) context.Context {
		return auth.ContextWithAccess(t.Context(), &auth.AccessContext{UserId: "somebody", Role: role})
	}
	in := func(account string) context.Context {
		return auth.ContextWithSessionAccount(as(auth.RoleOwner), "somebody", auth.SessionAccount{Account: account, SetBy: auth.SessionAccountChosen})
	}
	itself := auth.MaintenanceActor(auth.AutomationOriginEngine, "retireDeclaredConceptVersions")
	if !itself.IsClusterOwner() {
		t.Fatal("the cluster's own work has no owner's rights any more, so this test does not test what it says")
	}
	for who, c := range map[string]struct {
		ctx  context.Context
		told bool
	}{
		"an owner":                                   {as(auth.RoleOwner), true},
		"an owner in the instance's own account":     {in("self"), true},
		"an owner whose session has no account":      {in(""), true},
		"an owner in a client account":               {in("client"), false},
		"the cluster itself, with an owner's rights": {auth.ContextWithAccess(t.Context(), itself), false},
		"a developer":                                {as(auth.RoleDeveloper), false},
		"an admin":                                   {as(auth.RoleAdmin), false},
		"a writer":                                   {as(auth.RoleWriter), false},
		"a reader":                                   {as(auth.RoleReader), false},
		"nobody":                                     {t.Context(), false},
	} {
		asked = false
		rows, err := (&Integration{service}).status(c.ctx, nil, 0)
		var refusal *memql.BuiltinRefusal
		refused := errors.As(err, &refusal) && refusal.Status == 7 && refusal.Code == "owner_only" // 7: PermissionDenied
		if asked != c.told || refused == c.told || len(rows) != 0 {
			t.Errorf("%s is told: %v (%d rows, %v); want %v", who, asked, len(rows), err, c.told)
		}
	}
}
