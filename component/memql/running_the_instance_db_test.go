package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// newRunningApp is newLettersApp with an app whose mutations ask for a right to how the instance
// is built or deployed, or for a rank.
func newRunningApp(t *testing.T) *lettersApp {
	t.Helper()
	sharedReadMergeEngine(t) // starts without the app, which other tests do not know
	const variable = `
mutation globalVariable keepVariable {
  args {
    id string!
  }
  insert {
    id: args.id
    name: "KEPT"
    value: "x"
  }
}
`
	const secret = `
mutation globalSecret %s {
  args {
    id string!
  }
  insert {
    id: args.id
    name: "KEPT"
    encryptedValue: "x"
    fingerprint: "...x"
  }
}
`
	registerPack(t, "running", map[string]string{"mutations.memql": `use platform.concepts.{ globalVariable, globalSecret }
use letters.concepts.{ letter }

/// Keeps a variable.
@requiresCapability("update", "deployment")` + variable + `
/// Keeps a secret.
@requiresCapability("update", "deployment")` + fmt.Sprintf(secret, "keepSecret") + `
/// Keeps a secret, by a rank.
@requiresRank("admin")` + fmt.Sprintf(secret, "keepSecretByRank") + `
/// Keeps a secret, by a right to read.
@requiresCapability("read", "deployment")` + fmt.Sprintf(secret, "keepSecretByReading") + `
/// Makes a letter.
@requiresCapability("update", "deployment")
@actor
mutation letter deployLetter {
  args {
    id string!
  }
  insert {
    id: args.id
    ownerUserId: actor.userId
    accountId: "self"
    text: "x"
  }
}
`})
	return newLettersApp(t)
}

const (
	kindGlobalVariable    = "v1:platform:globalVariable"
	kindPartitionVariable = "v1:platform:partitionVariable"
	kindGlobalSecret      = "v1:platform:globalSecret"
	kindClusterSettings   = "v1:identity:clusterSettings"
	kindAuthActivity      = "v1:identity:authActivity"
)

// instanceSettings stores the row of the instance's settings.
func (a *lettersApp) instanceSettings(t *testing.T) {
	t.Helper()
	require.NoError(t, a.runs(groupSeedCtx(), `mutation createClusterSettings(id: "cluster", registrationMode: "invite_only", internalDefaultRole: "reader")`))
}

// THE OWNER AND A MANAGER LOOK AFTER HOW THE INSTANCE RUNS: its variables, and whether the
// automations that somebody wrote here run. Nobody else does, and nobody with a badge.
func TestAManagerSetsVariablesAndStopsAutomations(t *testing.T) {
	a := newRunningApp(t)
	a.instanceSettings(t)
	variable := func(mutation, id, value string) string {
		return fmt.Sprintf(`mutation %s(id: %q, name: "SHOWN", value: %q)`, mutation, id, value)
	}
	for _, person := range []string{"primary-owner", "manager"} {
		for mutation, kind := range map[string]string{"setGlobalVariable": kindGlobalVariable, "setPartitionVariable": kindPartitionVariable} {
			for _, value := range []string{"one", "another"} {
				require.NoError(t, a.runs(a.as(t, person), "%s", variable(mutation, "by-"+person, value)), "%s: %s", person, mutation)
				assert.Equal(t, value, a.stored(t, kind, "by-"+person)["value"], "%s: %s", person, mutation)
			}
		}
		for _, on := range []bool{false, true} {
			require.NoError(t, a.runs(a.as(t, person), `mutation setAuthoredAutomationsEnabled(enabled: %t)`, on), person)
			assert.Equal(t, on, a.stored(t, kindClusterSettings, "cluster")["authoredAutomationsEnabled"], person)
		}
	}
	assert.Equal(t, "invite_only", a.stored(t, kindClusterSettings, "cluster")["registrationMode"], "the rest of the settings stays")

	badge := func(person string) context.Context {
		return request(a.MemQLEngine, badgeSignIn(t, a.MemQLEngine, person))
	}
	for who, ctx := range map[string]context.Context{"ticked": a.as(t, "ticked"), "bare": a.as(t, "bare"), "manager with a badge": badge("manager"), "owner with a badge": badge("primary-owner")} {
		for _, call := range []string{variable("setGlobalVariable", "refused", "x"), variable("setPartitionVariable", "refused", "x"), `mutation setAuthoredAutomationsEnabled(enabled: false)`, `query recentAuthActivity()`} {
			require.ErrorContains(t, a.runs(ctx, "%s", call), "requires the", "%s: %s", who, call)
		}
	}
	assert.Nil(t, a.stored(t, kindGlobalVariable, "refused"))
	assert.Equal(t, true, a.stored(t, kindClusterSettings, "cluster")["authoredAutomationsEnabled"])
	for _, name := range []string{"setGlobalVariable", "setPartitionVariable", "setAuthoredAutomationsEnabled", "recentAuthActivity", "keepVariable"} {
		for person, want := range map[string]bool{"primary-owner": true, "manager": true, "ticked": false} {
			role := map[string]auth.Role{"primary-owner": auth.RoleOwner, "manager": auth.RoleManager, "ticked": auth.RoleMember}[person]
			_, offered := a.DiscoverableFunction(request(a.MemQLEngine, discoveryPerson(person, role, "self")), name)
			assert.Equal(t, want, offered, "%s is offered %s", person, name)
		}
	}
}

// THE RIGHT LENDS THE TWO KINDS OF VARIABLES AND NOTHING ELSE: no secret, no node, nobody's letter
// and no person. A rank lends nothing, nor does a right to read, and neither does a write without any.
func TestARightToRunTheInstanceLendsItsOwnKindsAlone(t *testing.T) {
	a := newRunningApp(t)
	a.instanceSettings(t)
	manager := func() context.Context { return a.as(t, "manager") }
	for _, person := range []string{"primary-owner", "manager"} {
		require.NoError(t, a.runs(a.as(t, person), `mutation keepVariable(id: "by-%s")`, person))
		assert.NotNil(t, a.stored(t, kindGlobalVariable, "by-"+person))
	}
	require.NoError(t, a.runs(manager(), `mutation keepVariable(id: "by-primary-owner")`), "one that is stored")
	require.NoError(t, a.runs(a.as(t, "primary-owner"), `mutation keepSecret(id: "the-owners")`))
	for _, id := range []string{"refused", "the-owners"} {
		require.Error(t, a.runs(manager(), `mutation keepSecret(id: %q)`, id), id)
	}
	_, offered := a.DiscoverableFunction(request(a.MemQLEngine, discoveryPerson("manager", auth.RoleManager, "self")), "keepSecret")
	assert.False(t, offered)

	require.ErrorContains(t, a.runs(manager(), `mutation deployLetter(id: "deployed")`), notYours)
	assert.Nil(t, a.stored(t, actionLetter, "deployed"))
	for _, call := range []string{
		`mutation keepSecretByRank(id: "refused")`, `mutation keepSecretByReading(id: "refused")`,
		`mutation setGlobalSecret(id: "refused", name: "A", encryptedValue: "x", fingerprint: "x")`,
		`insert("v1:platform:globalVariable", id="refused", payload={"name":"A","value":"x"})`,
		`insert("v1:identity:clusterSettings", id="cluster", payload={"registrationMode":"open"})`,
	} {
		require.Error(t, a.runs(manager(), "%s", call), call)
	}
	assert.Nil(t, a.stored(t, kindGlobalSecret, "refused"))
	assert.Nil(t, a.stored(t, kindGlobalVariable, "refused"))
	assert.Equal(t, "invite_only", a.stored(t, kindClusterSettings, "cluster")["registrationMode"])

	// Inside, for as long as it runs, and for that person.
	marked, end := insideAction(manager(), CapabilityRequirement{Verb: auth.VerbUpdate, Resource: auth.ResourceConstruct})
	raw := func(ctx context.Context, id string) error {
		return a.runs(ctx, `insert("v1:platform:globalVariable", id=%q, payload={"name":"A","value":"x"})`, id)
	}
	require.NoError(t, raw(marked, "inside"))
	for concept, row := range map[string]string{
		conceptIdentityUser:  `{"displayName":"Somebody","primaryEmail":"somebody@example.test","role":"viewer","active":true}`,
		kindClusterSettings:  `{"registrationMode":"open"}`,
		"v1:cluster:cluster": `{}`, // the server alone writes it
		// Whoever writes these says whom the others talk to, who signs in or what is sealed.
		kindGlobalSecret:              `{"name":"A","encryptedValue":"x","fingerprint":"x"}`,
		"v1:platform:partitionSecret": `{"name":"A","encryptedValue":"x","fingerprint":"x"}`,
		"v1:cluster:identityProvider": `{"name":"A","providerType":"oidc","issuerUrl":"https://idp.example.test"}`,
		"v1:cluster:node":             `{"nodeType":"bff","address":"a:1"}`,
		"v1:cluster:nodeType":         `{"name":"bff","image":"an-image"}`,
		"v1:cluster:database":         `{"host":"a","dbName":"b","engine":"postgresql"}`,
		"v1:platform:outboundRequest": `{"kind":"webhook","target":"https://a.example.test","body":"{}"}`,
		actionLetter:                  `{"accountId":"self","text":"x"}`,
		kindAuthActivity:              `{"action":"session_refreshed","actorUserId":"member","outcome":"success"}`,
		"v1:rbac:role":                `{"slug":"more","name":"More","rank":400}`,
		"v1:accounts:account":         `{"name":"More"}`,
	} {
		require.Error(t, a.runs(marked, `insert(%q, id="lent", payload=%s)`, concept, row), concept)
		assert.Nil(t, a.stored(t, concept, "lent"), concept)
	}
	_, inAnApp := auth.AdmittedAction(marked, "manager")
	assert.False(t, inAnApp)
	require.Error(t, raw(auth.ContextWithUserActor(marked, conceptIdentityUser+":member"), "another-person"))
	end()
	require.Error(t, raw(marked, "ended"))
}

// WHERE ROLES DECIDE THE FOUR ARE THE OWNER'S, as an administrator's roles have the rights that
// they ask for.
func TestWhereRolesDecideTheOwnerAloneRunsTheInstance(t *testing.T) {
	a := newRunningApp(t)
	a.instanceSettings(t)
	seedPrincipal(t, a.MemQLEngine, "older-admin", auth.RoleAdmin)
	seedPrincipal(t, a.MemQLEngine, "older-developer", auth.RoleDeveloper)
	t.Cleanup(auth.SetPlacesDecide(false))
	calls := []string{`mutation setGlobalVariable(id: "older", name: "A", value: "x")`, `mutation setPartitionVariable(id: "older", name: "A", value: "x")`,
		`mutation setAuthoredAutomationsEnabled(enabled: true)`, `query recentAuthActivity()`}
	for _, person := range []string{"older-admin", "older-developer", "manager"} {
		for _, call := range calls {
			require.ErrorContains(t, a.runs(a.as(t, person), "%s", call), `requires the "owner" role or above`, "%s: %s", person, call)
		}
	}
	for _, call := range calls {
		require.NoError(t, a.runs(a.as(t, "primary-owner"), "%s", call), call)
	}
}

// THE LOG OF SIGN-INS FOR A MANAGER is without the Owner's and does not say from which address
// somebody came. The Owner reads all of it, and everybody their own.
func TestAManagerReadsTheSignInsWithoutTheOwners(t *testing.T) {
	a := newRunningApp(t)
	seedPrincipal(t, a.MemQLEngine, "older-owner", auth.RoleOwner)
	signedIn := func(person, id string, at int) {
		t.Helper()
		ctx := auth.ContextWithInternalOrigin(auth.ContextWithUserActor(groupSeedCtx(), conceptIdentityUser+":"+person))
		require.NoError(t, a.runs(ctx, `mutation createAuthActivity(activityId: %q, occurredAt: "2026-01-01T00:%02d:00Z", action: "session_refreshed", sessionId: %q, sourceIP: "192.0.2.7", userAgent: "a browser", outcome: "success")`, id, at, "session-of-"+person))
	}
	for i := range 55 {
		signedIn("primary-owner", fmt.Sprintf("owners-%d", i), 5+i%50)
	}
	for i, person := range []string{"older-owner", "member", "manager"} {
		signedIn(person, "of-"+person, i)
	}
	// Somebody who has handed the instance on: what they did as the Owner is the Owner's still.
	require.NoError(t, a.runs(auth.ContextWithInternalOrigin(auth.ContextWithUserActor(groupSeedCtx(), conceptIdentityUser+":member")),
		`mutation createAuthActivity(activityId: "as-the-owner", occurredAt: "2026-01-01T00:04:00Z", action: "session_refreshed", sessionId: "s", actorRole: "owner", sourceIP: "192.0.2.7", outcome: "success")`))
	reads := func(ctx context.Context, call string) (ids []string, text string) {
		t.Helper()
		res, err := a.Execute(ctx, call)
		require.NoError(t, err, call)
		raw, err := json.Marshal(res.OutputPayload())
		require.NoError(t, err)
		var rows []map[string]any
		require.NoError(t, json.Unmarshal(raw, &rows), string(raw))
		for _, row := range rows {
			ids = append(ids, BareShortId(stringFromAny(row["id"])))
		}
		slices.Sort(ids)
		return ids, string(raw)
	}
	const all = `query recentAuthActivity()`
	for range 2 { // the second time after the Owner has read
		ids, text := reads(a.as(t, "manager"), all)
		assert.Equal(t, []string{"of-manager", "of-member"}, ids, "a page is not cut short by what is left out")
		assert.NotContains(t, text, "192.0.2.7")
		assert.Contains(t, text, "a browser")
		ids, text = reads(a.as(t, "primary-owner"), all)
		assert.Len(t, ids, 50)
		assert.Contains(t, text, "192.0.2.7")
	}
	ids, _ := reads(a.as(t, "primary-owner"), `query recentAuthActivity(actorUserId: "older-owner")`)
	assert.Equal(t, []string{"of-older-owner"}, ids)
	for _, narrowed := range []string{`actorUserId: "primary-owner"`, `sessionId: "session-of-primary-owner"`, `actorUserId: "older-owner"`} {
		ids, _ := reads(a.as(t, "manager"), `query recentAuthActivity(`+narrowed+`)`)
		assert.Empty(t, ids, narrowed)
	}
	// However a client wraps the read, it is the same log, and a condition of the client's own
	// is tried on the rows of whoever reads alone.
	for _, wrapped := range []string{`paginate(%s, 40)`, `asOf(%s, latest)`, `withDepth(%s, 3)`} {
		res, err := a.Execute(a.as(t, "manager"), fmt.Sprintf(wrapped, all))
		require.NoError(t, err, wrapped)
		raw, err := json.Marshal(res.OutputPayload())
		require.NoError(t, err)
		assert.Contains(t, string(raw), "of-member", wrapped)
		for _, leftOut := range []string{"192.0.2.7", "owners-", "older-owner", "as-the-owner"} {
			assert.NotContains(t, string(raw), leftOut, wrapped)
		}
	}
	ids, _ = reads(a.as(t, "manager"), `refine(paginate(`+all+`, 50), row => row.sourceIP == "192.0.2.7")`)
	assert.Equal(t, []string{"of-manager"}, ids)
	ids, text := reads(a.as(t, "manager"), `query authActivityForSelf()`)
	assert.Equal(t, []string{"of-manager"}, ids)
	assert.Contains(t, text, "192.0.2.7", "their own")

	// Whoever holds the key of the instance reads all of it, on the node it came to and on
	// another that the call was handed to.
	key := map[string]any{"sub": auth.OperatorSubject, "role": string(auth.RoleOwner), auth.OperatorClaimKey: map[string]any{"source": "operator_key"}}
	for node, claims := range map[string]map[string]any{"here": key, "handed on": {"sub": auth.OperatorSubject, "role": string(auth.RoleOwner)}} {
		ctx := request(a.MemQLEngine, auth.ContextWithAccess(auth.ContextWithClaims(context.Background(), claims), auth.FallbackFromClaims(claims)))
		ids, text = reads(ctx, all)
		assert.Len(t, ids, 50, node)
		assert.Contains(t, text, "owners-", node)
		assert.Contains(t, text, "192.0.2.7", node)
	}

	// A raw read has the rows of whoever reads, as before.
	res, err := a.Execute(a.as(t, "manager"), `concept==v1:identity:authActivity`)
	require.NoError(t, err)
	require.Len(t, res.Bundle.Nodes, 1)
	assert.Equal(t, "of-manager", BareShortId(res.Bundle.Nodes[0].GetId()))
}

// A VARIABLE THAT SAYS WHO GETS IN OR HOW LONG SOMEBODY STAYS IS THE OWNER'S, and a manager is told
// so. That is every one whose name begins like those that the identity service reads, whichever
// kind of variable it is, new or stored, and a stored one gets no other name from them either.
func TestTheVariablesAboutPeopleAreTheOwners(t *testing.T) {
	a := newRunningApp(t)
	read := regexp.MustCompile(`globalVariable\(name: "([A-Z_]+)"\)`)
	names := []string{"MEMQL_IDENTITY_WHATEVER_ELSE", "IDENTITY_WHATEVER_ELSE", " memql_identity_deletion_cooldown_days"}
	for _, file := range []string{"logic.memql", "automations.memql"} {
		text, err := fs.ReadFile(memqldsl.Tree(), "identity/"+file)
		require.NoError(t, err)
		for _, found := range read.FindAllStringSubmatch(string(text), -1) {
			names = append(names, found[1])
		}
	}
	require.Contains(t, names, "MEMQL_IDENTITY_DELETION_COOLDOWN_DAYS")
	require.Contains(t, names, "IDENTITY_ACCESS_REQUEST_EXPIRY_DAYS")
	set := func(person, mutation, id, name string) error {
		return a.runs(a.as(t, person), `mutation %s(id: %q, name: %q, value: "1")`, mutation, id, name)
	}
	isTheOwners := func(err error, about string) {
		t.Helper()
		var refusal *BuiltinRefusal
		require.ErrorAs(t, err, &refusal, about)
		assert.Equal(t, CodeVariableOfTheOwner, refusal.Code, about)
	}
	for mutation, kind := range map[string]string{"setGlobalVariable": kindGlobalVariable, "setPartitionVariable": kindPartitionVariable} {
		for i, name := range names {
			id := fmt.Sprintf("people-%d", i)
			isTheOwners(set("manager", mutation, id, name), name)
			assert.Nil(t, a.stored(t, kind, id), name)
			require.NoError(t, set("primary-owner", mutation, id, name), name)
			isTheOwners(set("manager", mutation, id, "SHOWN"), name+", under another name")
			assert.Equal(t, name, a.stored(t, kind, id)["name"])
		}
		require.NoError(t, set("manager", mutation, "nodes", "MEMQL_NODE_STALE_PRUNE_MINUTES"))
	}
}
