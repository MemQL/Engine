package memql

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// EVERY FIELD OF A PERSON either goes out with their row, or is the server's alone. Whoever adds
// one says which.
func TestEveryFieldOfAPersonGoesOutOrIsKept(t *testing.T) {
	_, err := LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	person, err := memorynodes.DefaultRegistry().Get(conceptIdentityUser)
	require.NoError(t, err)
	raw, err := person.DefinitionSchema()
	require.NoError(t, err)
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	require.NoError(t, json.Unmarshal(raw, &schema))
	goesOut := []string{
		"active", "displayName", "firstName", "lastName", "primaryEmail", "avatar", "phone", "primaryRole", "gender", "birthdate",
		"role", "place", "preferences", "suspendedAt", "suspendedReason", "lastSeenAt", "sharedMailbox", "signInPolicy", "internal",
		"legalAcceptance", "deletionScheduledAt", "dataExportLastAt", "revocationEpoch", "letInBy", "addressShownAt",
	}
	var declared []string
	for name := range schema.Properties {
		declared = append(declared, name)
	}
	slices.Sort(declared)
	said := append(goesOut, keptOnServer[conceptIdentityUser]...)
	slices.Sort(said)
	require.Equal(t, said, declared)
	require.ElementsMatch(t, []string{"removedAt", "removedBy"}, keptOnServer[conceptIdentityGroupMembership], "who took somebody out of a group, and when")

	fields, err := conceptSearchFields(person)
	require.NoError(t, err)
	for _, field := range keptOnServer[conceptIdentityUser] {
		require.NotContains(t, fields, field, "a search goes by it")
	}
}
