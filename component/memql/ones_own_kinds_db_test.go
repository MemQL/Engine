package memql

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// What a person notes of their customers, and what they uploaded, is theirs alone where places
// decide: nobody makes, changes or puts away a row in somebody else's name, the Owner included.
func TestWhatIsAPersonsOwnIsWrittenByThemAlone(t *testing.T) {
	const file = "v1:common:attachment"
	whose := map[string]string{conceptIdentityAccount: "ownerUserId", file: "uploadedBy"}
	whole := map[string]string{
		conceptIdentityAccount: `"name":"N","status":"active"`,
		file:                   `"fileName":"n.txt","blobUrl":"blob://n","mimeType":"text/plain","status":"ready"`,
	}
	e, _, _ := boundaryFixture(t)
	for _, person := range []string{"stranger", "developer-a", "developer-b"} {
		changePerson(t, e, person, `{place: "member"}`)
	}
	changePerson(t, e, "developer-b", `{place: "manager"}`)
	placesDecide(t, e)
	for kind, field := range whose {
		seedRowIn(t, e, kind, "kept", field, userRef("stranger"), "self", map[string]any{"name": "N", "status": "active"})
	}
	as := func(who string) context.Context { return request(e, signedInOn(t, e, who)) }
	insert := func(kind, id, owner string) string {
		return fmt.Sprintf(`insert(%q, id=%q, payload={%q:%q,%s})`, kind, id, whose[kind], owner, whole[kind])
	}
	for _, who := range []string{"primary-owner", "developer-b", "developer-a"} {
		for kind, field := range whose {
			for _, statement := range []string{
				insert(kind, "kept", who),
				insert(kind, "kept", userRef("stranger")),
				fmt.Sprintf(`update(%q, id="kept", payload={"status":"error"})`, kind),
				fmt.Sprintf(`update(%q, id="kept", payload={%q:%q})`, kind, field, who),
			} {
				_, err := e.Execute(as(who), statement)
				assert.Error(t, err, "%s: %s", who, statement)
			}
			assert.Equal(t, userRef("stranger"), storedVersionOf(t, e, kind, "kept")[field], who)
			// A new row in somebody else's name is not made. Whoever is no Owner makes it theirs.
			_, err := e.Execute(as(who), insert(kind, "new-by-"+who, "stranger"))
			if who == "primary-owner" {
				assert.Error(t, err, kind)
			} else {
				require.NoError(t, err)
				assert.Equal(t, who, BareShortId(stringFromAny(storedVersionOf(t, e, kind, "new-by-"+who)[field])))
			}
			_, err = e.Execute(as(who), insert(kind, "own-of-"+who, who))
			require.NoError(t, err, "%s: %s", who, kind)
			_, err = e.Execute(as(who), insert(kind, "own-of-"+who, userRef(who)))
			require.NoError(t, err, "%s: %s", who, kind)
		}
		for _, statement := range []string{`mutation updateAccount(accountId: "kept", name: "Mine")`, `mutation archiveAccount(accountId: "kept")`} {
			_, err := e.Execute(as(who), statement)
			assert.Error(t, err, "%s: %s", who, statement)
		}
		_, err := e.Execute(as(who), fmt.Sprintf(`mutation updateAccount(accountId: "own-of-%s", name: "Mine")`, who))
		require.NoError(t, err, who)
	}

	// A new row that names nobody is whoever makes it's.
	for kind, field := range whose {
		for _, none := range []string{"", fmt.Sprintf("%q:\"\",", field)} {
			_, err := e.Execute(as("primary-owner"), fmt.Sprintf(`insert(%q, id="unsaid", payload={%s%s})`, kind, none, whole[kind]))
			require.NoError(t, err, kind)
			assert.Equal(t, "primary-owner", BareShortId(stringFromAny(storedVersionOf(t, e, kind, "unsaid")[field])), kind)
		}
	}

	// Where roles decide the Owner writes them, as before.
	t.Cleanup(auth.SetPlacesDecide(false))
	for kind := range whose {
		_, err := e.Execute(as("primary-owner"), insert(kind, "kept", "stranger"))
		assert.NoError(t, err, kind)
	}
}
