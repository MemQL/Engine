package memql

// WHAT SOMEBODY CAME IN WITH. The people page answers a person's own session and their
// tokens, and no badge at a shared terminal: what is changed there lasts, and a badge does
// not. While the two owner roles are one the primary account changes the same things, so
// both are asked in the same way here: through the stream's own handling of a message,
// with the token of each kind, by whoever may change anything there. The account itself
// is handed on at the ownership page, so here nobody does it, whatever they came in with.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/automations"
	"github.com/MemQL/Engine/component/automations/steps"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// cameIn is one way for a person to be who they are to the instance. Each asks and is
// told why not, "" when it was done.
type cameIn struct {
	account func(t *testing.T, statement string, args map[string]any) (refused string)
	page    func(t *testing.T, user, role string) (refused string)
	// token is what the ownership page is shown, "" for work, which shows none.
	token string
	// lasts is false for a badge, and for work that nobody's grant is recorded of.
	lasts bool
}

const (
	ownSessionWay   = "their own session"
	ownTokenWay     = "a personal access token"
	atTheTerminalOf = "their badge at the terminal of somebody whose role is "
	workForThem     = "work that is carried on for them"
)

// doors is the instance's doors: the stream, and the identity service's routes.
type doors struct {
	*placedPeople
	issuer *identity.JWTIssuer
	store  *identity.Store
	stream *service
	routes *http.ServeMux
}

const ownershipOrigin = "https://identity.example.test"

func newDoors(t *testing.T) *doors {
	t.Helper()
	p := newPlacedPeople(t)
	// The stream takes a statement from a role that may read.
	theProgram := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
	for _, own := range []string{"partner", "head", "lead", "guide"} {
		require.NoError(t, p.ask(t, theProgram, "mutation createCapability", map[string]any{
			"capabilityId": own + "-data", "roleSlug": own, "verb": "read", "resourceType": "data",
		}))
	}
	require.NoError(t, p.engine.ReloadCapabilityCatalog(context.Background()))
	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	keys, err := identity.NewKeyManagerFromSeed(base64.StdEncoding.EncodeToString(seed))
	require.NoError(t, err)
	cfg := identity.Config{Enabled: true, BaseURL: ownershipOrigin, JWTAudience: "memql"}
	issuer, err := identity.NewJWTIssuer(keys, cfg)
	require.NoError(t, err)
	d := &doors{placedPeople: p, issuer: issuer, routes: http.NewServeMux(),
		store:  &identity.Store{Engine: p.engine, Logger: testLogger(), DirectDB: func() *sql.DB { return p.db.DB }},
		stream: &service{engine: p.engine, logger: testLogger(), identityAdminHandler: p.page, identityResolver: auth.NewIdentityResolver(&engineQueryRunner{engine: p.engine}, testLogger())},
	}
	// The identity service answers nobody before the instance has its owner.
	claim, err := json.Marshal(identity.BootstrapEnrollment{Complete: true, FirstOwnerOrigin: ownershipOrigin})
	require.NoError(t, err)
	_, err = p.db.ExecContext(context.Background(),
		"INSERT INTO identity_bootstrap_enrollment(token_hash, payload, reserved, expires_at) VALUES ('claimed', ?::jsonb, true, now())", string(claim))
	require.NoError(t, err)
	p.write(t, "v1:identity:clusterSettings", "cluster", map[string]any{"bootstrappedAt": time.Now().UTC().Format(time.RFC3339Nano)})
	page, err := identityhttp.NewOwnership(p.engine, "", func(context.Context, string, string, string) error { return nil })
	require.NoError(t, err)
	(&identityhttp.Server{Cfg: cfg, Issuer: issuer, Store: d.store, Logger: testLogger(),
		FirstOwner: &identityhttp.FirstOwner{Ownership: page, Origin: ownershipOrigin}}).Mount(d.routes)
	return d
}

// waysIn is every way in for a person, by its name.
func (d *doors) waysIn(t *testing.T, id string) map[string]cameIn {
	t.Helper()
	user := "v1:identity:user:" + id
	now := time.Now().UTC()
	session, err := identity.NewRandomId("")
	require.NoError(t, err)
	own, expires, err := d.issuer.IssueAccessToken(identity.IssueInput{UserId: user, SessionId: session, Email: id + "@example.test", Role: "viewer"}, now)
	require.NoError(t, err)
	require.NoError(t, d.store.CreateAuthSession(identity.ContextWithSystemActor(context.Background()),
		session, user, identity.HashSessionToken(own), "bff_exchange", user, "", "test", expires.Format(time.RFC3339Nano)))
	ways := map[string]cameIn{
		ownSessionWay: d.overTheStream(own, said(t, own), true),
		ownTokenWay: d.overTheStream("mql_pat_example", map[string]any{
			"sub": user, "pat_id": "v1:identity:identity:a-token", "exp": float64(now.Add(time.Hour).Unix())}, true),
	}
	for _, terminal := range d.roles {
		if terminal == "owner" {
			continue // an owner's terminal takes no badge
		}
		badge, _, err := d.issuer.IssueBadgeGrantToken(identity.BadgeGrantIssueInput{
			UserId: user, RoleCeiling: terminal, BadgeIdentityId: "v1:identity:identity:a-badge"}, now)
		require.NoError(t, err)
		ways[atTheTerminalOf+terminal] = d.overTheStream(badge, said(t, badge), false)
	}
	work, err := auth.ContextWithPersistedOwner(context.Background(), user, nil, d.stream.identityResolver)
	require.NoError(t, err)
	ways[workForThem] = cameIn{
		account: func(t *testing.T, statement string, args map[string]any) string {
			if err := d.ask(t, work, statement, args); err != nil {
				return err.Error()
			}
			return ""
		},
		page: func(_ *testing.T, user, role string) string {
			if did := d.placedPeople.page.SetUserRole(work, user, role); !did.OK {
				return "refused: " + did.ErrorMessage
			}
			return ""
		},
	}
	return ways
}

// said is what a token says.
func said(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	claims := map[string]any{}
	require.NoError(t, json.Unmarshal(raw, &claims))
	return claims
}

// overTheStream sends each message on a stream of its own, opened with the token.
func (d *doors) overTheStream(token string, claims map[string]any, lasts bool) cameIn {
	send := func(t *testing.T, msg *memqlv1.MemqlClientMessage) *memqlv1.MemqlServerMessage {
		t.Helper()
		subject, _ := claims["sub"].(string)
		ctx := auth.ContextWithToken(auth.ContextWithClaims(auth.ContextWithClientOrigin(context.Background()), claims),
			&auth.TokenInfo{Subject: subject, Claims: claims})
		client := newRecordingClientStream(ctx)
		msg.MessageId = "a-message"
		require.NoError(t, newTestStreamSession(d.stream, client).handleMessage(msg))
		require.Eventually(t, func() bool { return len(client.snapshot()) > 0 }, 30*time.Second, time.Millisecond)
		return client.snapshot()[0]
	}
	return cameIn{token: token, lasts: lasts,
		account: func(t *testing.T, statement string, args map[string]any) string {
			t.Helper()
			reply := send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_ExecuteQuery{
				ExecuteQuery: &memqlv1.ExecuteQueryMsg{RequestId: "a-request", Query: called(t, statement, args)}}})
			if refused := reply.GetQueryError(); refused != nil {
				return refused.GetError().GetCode() + " " + refused.GetError().GetMetadata()["code"]
			}
			require.NotNil(t, reply.GetQueryResult(), "%v", reply)
			return ""
		},
		page: func(t *testing.T, user, role string) string {
			t.Helper()
			reply := send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{
				IdentityAdmin: &memqlv1.IdentityAdminMsg{RequestId: "a-request", Request: &memqlv1.IdentityAdminMsg_SetUserRole{
					SetUserRole: &memqlv1.SetUserRoleRequest{UserId: user, Role: role}}}}})
			if refused := reply.GetQueryError(); refused != nil {
				return refused.GetError().GetCode() + " " + refused.GetError().GetMetadata()["code"]
			}
			did := reply.GetIdentityAdminResult()
			require.NotNil(t, did, "%v", reply)
			if !did.GetOk() {
				return fmt.Sprintf("refused: %d", did.GetErrorCode())
			}
			return ""
		},
	}
}

func TestWhateverSomebodyCameInWithAnAccountAsksAsThePeoplePageDoes(t *testing.T) {
	authtest.RolesDecide(t)
	d := newDoors(t)
	acts := []struct {
		statement string
		args      map[string]any
	}{
		{inTheAccount, map[string]any{"operation": "members", "role": "admin"}},
		{inTheAccount, map[string]any{"operation": "members", "role": "viewer"}},
		{inTheAccount, map[string]any{"operation": "members", "remove": true}},
		{inTheAccount, map[string]any{"operation": "groupMembers", "groupId": "team"}},
		{putIn, map[string]any{"groupId": "acct-self"}},
		{putIn, map[string]any{"groupId": "team"}},
		{takenOut, map[string]any{"groupId": "acct-self"}},
	}
	const person, of = "another-user", "user"
	for _, role := range []string{"owner", "developer", "admin"} {
		carriedOut := map[string]int{}
		for way, in := range d.waysIn(t, "a-"+role) {
			for _, act := range acts {
				does := fmt.Sprintf("somebody whose role is %s, with %s: %s %v", role, way, act.statement, act.args)
				args := maps.Clone(act.args)
				if act.statement == inTheAccount {
					args["accountId"], args["revision"] = "self", d.stored(t, "v1:accounts:account:self", "accessRevision")
					args["userIds"] = []string{person}
				} else {
					args["userId"] = person
				}
				d.place(t, person, of, true)
				refused := in.account(t, act.statement, args)
				now, recorded := d.stored(t, "v1:identity:user:"+person, "role"), d.changedRoles(t)
				if refused != "" {
					assert.Equal(t, of, now, "%s; it is refused, and their role is another", does)
					assert.Empty(t, recorded, "%s; it is refused and recorded", does)
				} else {
					carriedOut[way]++
				}
				if !in.lasts {
					assert.Contains(t, refused, auth.PersonSessionRequired, does)
				}
				d.place(t, person, of, true)
				if now == of {
					now = "reader" // as in compare: the least there is to give
				}
				if onThePage := in.page(t, person, now); refused == "" {
					assert.Empty(t, onThePage, "%s; the people page does not give them the role %s", does, now)
				}
				d.changedRoles(t)
			}
		}
		require.NotZero(t, carriedOut[ownSessionWay], "somebody whose role is %s changes nothing", role)
		require.Equal(t, carriedOut[ownSessionWay], carriedOut[ownTokenWay], "a token of somebody whose role is %s does something else than they do", role)
	}
}

// A logic runs for whoever calls it, so what it calls is asked for by them: with a badge
// it takes nobody out of an account and makes no person. What it reads of the account it
// answers as it answers somebody who has the terminal's role.
func TestALogicChangesNothingAboutWhoMayDoWhatForABadge(t *testing.T) {
	authtest.RolesDecide(t)
	const domain = "frontdesk"
	memqldsl.RegisterTree(domain, fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: parser.LanguageVersion, Edition: parser.Edition}.Render())},
		"logic.memql": {Data: []byte(`use identity.builtins.{ groupMemberRemove }
use identity.mutations.{ createUser }
use accounts.builtins.{ accountAccess }

logic deskTakesOut {
  args {
    userId string!
  }
  done := builtin groupMemberRemove(groupId: "acct-self", userId: args.userId)
  return "taken out"
}

logic deskMakesAPerson {
  args {
    userId string!
  }
  made := mutation createUser(userId: args.userId, displayName: "New", primaryEmail: args.userId + "@example.test", role: "viewer")
  return "made"
}

logic deskLooksUp {
  account := builtin accountAccess(accountId: "self")
  return "looked up"
}
`)},
	})
	t.Cleanup(func() { memqldsl.UnregisterTree(domain) })
	d := newDoors(t)
	d.engine.SetLogicRunner(automations.NewLogicRunner(d.engine, steps.NewRegistry(), testLogger()))
	made := func() int64 {
		t.Helper()
		n, err := d.db.NewSelect().Table("MemoryNodes").Where("concept = ?", "v1:identity:user").Where("payload->>'displayName' = ?", "New").Count(context.Background())
		require.NoError(t, err)
		return n
	}
	looksUp := func(in cameIn) string { return in.account(t, "logic deskLooksUp", nil) }
	aUsers := looksUp(d.waysIn(t, "a-user")[ownSessionWay])
	require.NotEmpty(t, aUsers, "somebody whose role is user is told who is in the account")
	ways := d.waysIn(t, "a-owner")
	for _, tc := range []struct {
		way  string
		may  bool
		told string // why it does not look the account up, or nothing
	}{
		{atTheTerminalOf + "developer", false, ""}, {atTheTerminalOf + "admin", false, ""}, {atTheTerminalOf + "user", false, aUsers}, {workForThem, false, ""},
		{ownSessionWay, true, ""}, {ownTokenWay, true, ""},
	} {
		in, before := ways[tc.way], made()
		d.place(t, "another-user", "user", true)
		out := in.account(t, "logic deskTakesOut", map[string]any{"userId": "another-user"})
		person := in.account(t, "logic deskMakesAPerson", map[string]any{"userId": fmt.Sprintf("new-%d", time.Now().UnixNano())})
		assert.Equal(t, tc.told, looksUp(in), tc.way)
		role := d.stored(t, "v1:identity:user:another-user", "role")
		if tc.may {
			assert.Empty(t, out+person, tc.way)
			assert.Equal(t, "viewer", role, tc.way)
			assert.Equal(t, before+1, made(), tc.way)
			continue
		}
		assert.Contains(t, out, auth.PersonSessionRequired, tc.way)
		assert.NotEmpty(t, person, tc.way)
		assert.Equal(t, "user", role, tc.way)
		assert.Equal(t, before, made(), tc.way)
	}
}

// THE PRIMARY ACCOUNT IS HANDED ON AT THE OWNERSHIP PAGE, with the passkey of whoever
// gives it and of whoever gets it. The account does it for nobody: for no role and no way
// to come in, the owner's own session included, whether one person has both owner roles or
// two people do. Whoever the account answers is told where it is done, and nothing is
// written.
func TestNobodyHandsThePrimaryAccountOnThroughTheAccount(t *testing.T) {
	authtest.RolesDecide(t)
	d := newDoors(t)
	// One owner, or there is nobody the instance could be handed on by.
	d.place(t, "another-owner", "viewer", true)
	rows := func() int64 {
		n, err := d.db.NewSelect().Table("MemoryNodes").Count(context.Background())
		require.NoError(t, err)
		return n
	}
	ways := map[string]map[string]cameIn{}
	for _, role := range d.roles {
		ways[role] = d.waysIn(t, "a-"+role)
	}
	for _, owners := range []struct {
		roles        string
		organization string // whose the account is; the instance is the owner's
		separate     bool
	}{{"separate", "a-user", true}, {"one", "a-owner", false}} {
		d.write(t, "v1:accounts:account", "self", map[string]any{"name": "Primary", "status": "active", "domainStatus": "unverified",
			"ownerUserId": "v1:identity:user:" + owners.organization, "separateOwnership": owners.separate})
		before := rows()
		for role, ins := range ways {
			for way, in := range ins {
				is := "FailedPrecondition " + memqlengine.CodeOwnershipPageRequired
				if !in.lasts {
					is = auth.PersonSessionRequired
				}
				assert.Contains(t, in.account(t, inTheAccount, map[string]any{
					"accountId": "self", "operation": "transfer", "userId": "another-admin", "revision": d.stored(t, "v1:accounts:account:self", "accessRevision"),
				}), is, "the owner roles are %s; somebody whose role is %s, with %s", owners.roles, role, way)
			}
		}
		assert.Equal(t, before, rows(), "the owner roles are %s: something was written", owners.roles)
	}
	require.Empty(t, d.handsOnByThePage(t, ways["owner"][ownSessionWay].token, "a-owner", "another-admin"), "the ownership page")
}

// handsOnByThePage hands the instance on as the ownership page does, but for the
// passkeys, and says why it could not.
func (d *doors) handsOnByThePage(t *testing.T, token, from, to string) (refused string) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, d.engine.StartOwnership(ctx, "a-owner", ""))
	ask := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, ownershipOrigin+"/auth/ownership", strings.NewReader(body))
		r.Header.Set("Origin", ownershipOrigin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		d.routes.ServeHTTP(w, r)
		return w
	}
	// The organization is the owner's too, or the instance is not theirs to hand on.
	if did := ask(`{"action":"claim"}`); did.Code != http.StatusOK {
		return fmt.Sprintf("the page answers %d: %s", did.Code, did.Body)
	}
	digest := "a-digest-of-the-invitation"
	if _, err := d.engine.Ownership(ctx, memqlengine.OwnershipRequest{
		Action: "invite", Scope: "instance", Actor: from, Email: to + "@example.test", Subject: to, Digest: digest}); err != nil {
		return "the invitation: " + err.Error()
	}
	if _, err := d.engine.Ownership(ctx, memqlengine.OwnershipRequest{Action: "accept", Actor: to, Digest: digest}); err != nil {
		return "the acceptance: " + err.Error()
	}
	require.Equal(t, "owner", d.stored(t, "v1:identity:user:"+to, "role"))
	return ""
}
