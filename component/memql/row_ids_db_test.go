package memql

// WHAT A ROW IS STORED UNDER. Whoever compares an id leaves out the blanks around it. So
// the blanks around an id that a client gives are not stored with it, and an id with a
// blank after its kind is refused.

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	coreid "github.com/MemQL/Engine/core/id"
)

// TestAClientStoresARowUnderTheIdThatIsCompared asks with the mutations of three kinds and
// with a bare insert of two, for the id of a row that is there and for one that is new.
func TestAClientStoresARowUnderTheIdThatIsCompared(t *testing.T) {
	installSeededCatalog(t)
	e := catalogCast(t)
	owner, admin := ownSession(t, e, "primary-owner", auth.RoleOwner), ownSession(t, e, "adm", auth.RoleAdmin)
	account := map[string]any{"name": "Another", "status": "active", "domainStatus": "unverified", "ownerUserId": userRef("primary-owner")}
	seedRowIn(t, e, catalogSheet, "a-sheet", "ownerUserId", "adm", "self", map[string]any{"body": "as it is"})
	for i, way := range []struct {
		name, kind, stored string
		writes             func(id string) error
	}{
		{"createClientAccount", conceptAccount, "third", func(id string) error {
			return tryMutation(t, admin, e, "createClientAccount", map[string]any{"accountId": id, "name": "Another"})
		}},
		{"createUser", conceptIdentityUser, "primary-owner", func(id string) error {
			return tryMutation(t, admin, e, "createUser", map[string]any{"userId": id, "displayName": "Another", "primaryEmail": "another@example.test", "role": "viewer"})
		}},
		{"createSheet", catalogSheet, "a-sheet", func(id string) error {
			return tryMutation(t, admin, e, "createSheet", map[string]any{"sheetId": id, "body": "another"})
		}},
		{"a bare insert of an account", conceptAccount, "third", func(id string) error {
			return writeOn(e, owner, rawInsertOf(t, conceptAccount, id, account))
		}},
		{"a bare insert of a sheet", catalogSheet, "a-sheet", func(id string) error {
			return writeOn(e, admin, rawInsertOf(t, catalogSheet, id, map[string]any{"body": "another"}))
		}},
	} {
		t.Run(way.name, func(t *testing.T) {
			versions := allRowVersions(t, e)
			for _, blank := range []string{" ", "\t", "\u00a0"} {
				for _, id := range []string{way.stored, "nobody-has-it"} {
					var refused *coreid.InvalidShortIdError
					require.ErrorAs(t, way.writes(way.kind+":"+blank+id), &refused, "%q before %s", blank, id)
				}
			}
			require.Equal(t, versions, allRowVersions(t, e), "something was stored")

			fresh := fmt.Sprintf("new-%d", i)
			require.NoError(t, way.writes(" "+fresh+"\t"))
			require.NotNil(t, storedVersionOf(t, e, way.kind, fresh), "stored without the blanks around its id")
		})
	}
}
