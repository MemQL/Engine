package http

// places_db_test.go -- where places decide: somebody's own passkeys at /passkeys, and what a
// personal token and an assistant's connection hold.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/pat"
	"github.com/MemQL/Engine/component/identity/verifier"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// teamIsRead is whether one of the test's nodes says who is on the team (placesDecideOn).
// Everybody is, otherwise.
var teamIsRead bool

// placesDecideOn turns the setting on for the test, with one of its nodes to read who
// somebody is.
func placesDecideOn(t *testing.T, node *Server) *memqlengine.MemQLEngine {
	t.Helper()
	engine := node.Store.Engine.(*memqlengine.MemQLEngine)
	grants, members, standings := auth.InstalledGrantSource(), auth.InstalledMembershipSource(), auth.InstalledStandingSource()
	engine.InstallGrantResolution()
	teamIsRead = true
	t.Cleanup(func() {
		teamIsRead = false
		auth.SetGrantSource(grants)
		auth.SetMembershipSource(members)
		auth.SetStandingSource(standings)
	})
	t.Cleanup(auth.SetPlacesDecide(true))
	return engine
}

// Everybody adds a passkey of their own and removes it, a member with nothing ticked too.
// Somebody else's are for the Owner alone, whatever title is left on a row.
func TestEverybodyHasTheirOwnPasskeysWherePlacesDecide(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	placesDecideOn(t, e.nodes[0])
	c := &atConnections{connecting: e.connecting, nodes: e.nodes, db: e.db}
	theirs, _, _ := newConnectingOnReplicas(t)
	only := passkeysOf(t, c.db, theirs.person)
	row, err := c.nodes[0].Store.LookupUserById(identity.ContextWithSystemActor(context.Background()), theirs.person)
	require.NoError(t, err)
	mine := passkeysOf(t, c.db, c.person)[0]
	board := url.Values{"client_id": {boardClient.ClientId}, "redirect_uri": boardClient.RedirectURIs}

	for _, who := range []struct {
		name, row string
		anybodys  bool
	}{
		{"a member", `{"role": "viewer"}`, false},
		{"a member who was an administrator", `{"role": "admin"}`, false},
		{"a member who was a developer", `{"role": "developer", "place": "member"}`, false},
		{"a Manager", `{"role": "viewer", "place": "manager"}`, false},
		{"the Owner", `{"role": "owner"}`, true},
	} {
		c.is(who.row)
		e.ask = signInToTheBoard
		added := e.adds(tokens(t, e.exchange(e.code(), board)).AccessToken)
		require.Equal(t, http.StatusOK, added.Code, "%s: %s", who.name, added.Body)

		e.ask = WebAuthnLoginBeginRequest{Purpose: "passkeys"}
		answer, shown := c.passkeysShown(c.connect())
		require.Len(t, shown, 2, who.name)
		require.Equal(t, who.anybodys, answer.AnybodysPasskeys, who.name)
		_, left := c.passkeysShown(c.removes(answer.Ticket, "", shown[0]))
		require.Equal(t, []string{mine}, left, who.name)

		if !who.anybodys {
			c.notShownPasskeys(c.finds(answer.Ticket, row.PrimaryEmail), http.StatusForbidden, "instance_owner_required", "instance_owner_required")
			c.notShownPasskeys(c.removes(answer.Ticket, row.PrimaryEmail, only[0]), http.StatusForbidden, "instance_owner_required", "instance_owner_required")
			c.notShownPasskeys(c.removes(answer.Ticket, "", only[0]), http.StatusNotFound, "unknown_passkey", "unknown_passkey")
			require.Equal(t, only, passkeysOf(t, c.db, theirs.person), who.name)
			continue
		}
		_, found := c.passkeysShown(c.finds(answer.Ticket, row.PrimaryEmail))
		require.Equal(t, only, found)
		_, found = c.passkeysShown(c.removes(answer.Ticket, row.PrimaryEmail, only[0]))
		require.Empty(t, found)
	}
}

// A personal token and an assistant's connection hold what their person holds at that moment,
// and no more. Neither is the person's own session.
func TestATokenHoldsWhatItsPersonHoldsNow(t *testing.T) {
	e := newExchanging(t)
	if e == nil {
		return
	}
	engine := placesDecideOn(t, e.nodes[0])
	t.Cleanup(func() { auth.UnregisterPermissions("letters") })
	auth.RegisterPermissions("letters", auth.Own,
		auth.Permission{ID: "see", Says: "see", For: auth.ForTeam, Money: auth.NotMoney, Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: "app:letters"}}})
	c := &atConnections{connecting: e.connecting, nodes: e.nodes, db: e.db}
	c.is(`{"role": "admin"}`)

	keys, err := identity.NewKeyManager(e.node.Cfg.KeyDir, "")
	require.NoError(t, err)
	require.NoError(t, keys.Load())
	served := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(identity.BuildJWKS(keys, time.Now().UTC()))
	}))
	t.Cleanup(served.Close)
	cfg := verifier.Config{BaseURL: served.URL, JWKSURL: served.URL, ExpectedIssuer: passkeyTestBaseURL, ExpectedAudience: "memql", JWKSRefreshInterval: time.Hour, JWKSFetchTimeout: 5 * time.Second}
	cache, err := verifier.NewJWKSCache(cfg, e.nodes[0].Store.Logger)
	require.NoError(t, err)
	store := &pat.Store{Engine: engine}
	verifies, err := verifier.New(cfg, cache, &pat.Verifier{Store: store, Users: peopleOf{e.nodes[0].Store}}, e.nodes[0].Store.Logger)
	require.NoError(t, err)

	plain, hash, err := pat.Mint()
	require.NoError(t, err)
	bare, err := pat.NewId()
	require.NoError(t, err)
	require.NoError(t, store.Create(asNode(), bare, c.person, "a script", hash))
	connected := tokens(t, e.exchange(e.code())).AccessToken

	resolver := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(ctx context.Context, query string) (any, error) {
		res, err := engine.Execute(memqlengine.ContextWithFreshRead(ctx), query)
		if err != nil {
			return nil, err
		}
		return res.OutputPayload(), nil
	}), nil)
	calls := map[string]func() (*verifier.VerifiedClaims, error){
		"a personal token": func() (*verifier.VerifiedClaims, error) {
			return verifies.VerifyBearer(memqlengine.ContextWithFreshRead(asNode()), plain)
		},
		"an assistant": func() (*verifier.VerifiedClaims, error) { return verifies.VerifyAssistant(asNode(), connected) },
	}
	_, err = verifies.VerifyBearer(asNode(), connected)
	require.ErrorIs(t, err, identity.ErrNotAPersonsSession, "a connection is taken for its person")

	tick := func(active bool) {
		_, err := engine.Execute(asNode(), fmt.Sprintf(`mutation writeTick(tickId: %q, userId: %q, permission: "letters/see", givenBy: "somebody", active: %t)`,
			auth.TickRowID(c.person, "letters/see"), memqlengine.BareShortId(c.person), active))
		require.NoError(t, err)
	}
	type rights struct{ letters, people, admits, grants bool }
	for _, now := range []struct {
		name string
		do   func()
		role auth.Role
		has  rights
	}{
		{"a member who was an administrator", func() {}, auth.RoleMember, rights{}},
		{"a member with one tick", func() { tick(true) }, auth.RoleMember, rights{letters: true}},
		{"the tick is taken", func() { tick(false) }, auth.RoleMember, rights{}},
		{"a Manager", func() { c.is(`{"place": "manager"}`) }, auth.RoleManager, rights{letters: true, people: true, admits: true}},
		{"the Owner", func() { c.is(`{"role": "owner"}`) }, auth.RoleOwner, rights{true, true, true, true}},
		{"a member again", func() { c.is(`{"role": "viewer", "place": "member"}`) }, auth.RoleMember, rights{}},
	} {
		now.do()
		for kind, verify := range calls {
			claims, err := verify()
			require.NoError(t, err, "%s of %s", kind, now.name)
			ac, err := resolver.LoadFromClaims(context.Background(), claims.ClaimsMap)
			require.NoError(t, err)
			require.Equal(t, now.role, ac.Role, "%s of %s", kind, now.name)
			ctx := auth.ContextWithGrantMemo(memqlengine.ContextWithFreshRead(auth.ContextWithAccess(auth.ContextWithClaims(context.Background(), claims.ClaimsMap), ac)))
			subject, _ := auth.SubjectFromContext(ctx)
			may := func(verb, resource string) bool { return auth.CapableFor(ctx, subject, verb, resource) }
			require.Equal(t, now.has, rights{
				may(auth.VerbRead, "app:letters"), may(auth.VerbUpdate, auth.ResourcePrincipal), may(auth.VerbCreate, auth.ResourceAdmission), may(auth.VerbCreate, "grant"),
			}, "%s of %s", kind, now.name)
			_, err = auth.RequirePersonSession(ctx)
			require.Error(t, err, "%s of %s passes for the person's own session", kind, now.name)
		}
	}

	c.is(`{"active": false, "suspendedAt": "2026-01-01T00:00:00Z"}`)
	for kind, verify := range calls {
		claims, err := verify()
		if err != nil {
			continue
		}
		_, err = resolver.LoadFromClaims(context.Background(), claims.ClaimsMap)
		require.Error(t, err, "%s of somebody who is suspended", kind)
	}
}

// WHOEVER HAS NO PLACE APPROVES NOTHING, for a machine or for an assistant, and connects none.
func TestWhoeverHasNoPlaceApprovesNothing(t *testing.T) {
	c := newAtApprovals(t)
	if c == nil {
		return
	}
	placesDecideOn(t, c.nodes[0])
	c.atConnections.is(`{"role": "viewer", "place": "member"}`)
	c.accounts = []identity.AccountChoice{acme, bolt}
	connects := WebAuthnLoginBeginRequest{ClientId: helperClient.ClientId, RedirectURI: helperClient.RedirectURIs[0], State: "s1",
		CodeChallenge: passkeyLoginChallenge, CodeChallengeMethod: "S256", Resource: instanceDoor}
	c.ask = connects
	ticket := c.ticket(c.connect())
	assistants, _ := c.asked(nil)
	devices, _ := c.asked(ofADevice)
	begun := c.beginsFor(devices)

	c.atConnections.is(`{"place": "elsewhere"}`) // no place at all
	c.notApproved(c.touch(begun), http.StatusForbidden, "no_place", "no_place")
	for _, plain := range []string{assistants, devices} {
		c.notApproved(c.approves(plain), http.StatusForbidden, "no_place", "no_place")
		require.Equal(t, identity.ApprovalWaiting, c.is(plain).State)
	}
	c.refused(c.approve(ticket, acme.ID), http.StatusForbidden, "no_place", "no_place")
	c.ask = connects
	c.refused(c.connect(), http.StatusForbidden, "no_place", "no_place")
	require.Empty(t, codesOf(t, c.db, c.person))

	c.atConnections.is(`{"place": "member"}`)
	c.approved(c.approves(devices))
}
