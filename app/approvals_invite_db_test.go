package app

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/identity/invitation"
	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/component/secret"
	"github.com/MemQL/Engine/sdk/go/client"
)

// approvals_invite_db_test.go -- a person invites somebody through their assistant, over
// both nodes of an instance: the app asks, they approve on the sign-in node's page, the
// Engine makes the invitation, and the page shows them its link.

const invitingDesk = "invitingdesk"

// inviterIsAsked is what the app takes: to ask for an invitation, to make the one of an
// approval, or to run something without one. inviterSays is what it answers.
type inviterIsAsked struct {
	Says, Approval string
	Details        []string
	Digest         string // of what is to be done; one digest stands for all where a test names none
	Run            string
	Args           map[string]any
}

type inviterSays struct {
	Asked   PendingApproval
	State   ApprovalState
	Rows    []map[string]any
	Refused string
	Error   string
}

func serveInvitingDesk(t *testing.T) {
	t.Helper()
	RegisterWiring(invitingDesk, func(w *Wiring) error {
		approvals, err := w.Approvals()
		if err != nil {
			return err
		}
		path, atTheDoor := w.DoorPath()
		if !atTheDoor {
			return nil
		}
		calls, err := w.CallerQuery("personInvite", "personInviteCheck", "personInvitationCallOff", "accountAccess", "roleCheck", "roleSave", "personRolesCheck", "personRolesSet")
		if err != nil {
			return err
		}
		return w.Handle(Route{Pattern: "POST " + path, Surface: AssistantDoor, Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			var asked inviterIsAsked
			err := json.NewDecoder(r.Body).Decode(&asked)
			var says inviterSays
			if err == nil && asked.Says != "" {
				says.Asked, err = approvals.Ask(r, ApprovalAsk{Says: asked.Says, Details: asked.Details, Digest: cmp.Or(asked.Digest, aDigest), Subject: "people.invite"})
			}
			if err == nil && asked.Approval != "" {
				says.State, err = approvals.Take(r, asked.Approval, cmp.Or(asked.Digest, aDigest))
				r = approvals.With(r, asked.Approval)
			}
			if err == nil && asked.Run != "" {
				var answer QueryResult
				answer, err = calls.Run(r, asked.Run, asked.Args, "")
				says.Rows = answer.Rows
			}
			var refused *QueryRefusal
			if errors.As(err, &refused) {
				says.Refused = refused.Code
			} else if err != nil {
				says.Error = err.Error()
			}
			_ = json.NewEncoder(rw).Encode(says)
		})})
	})
	t.Cleanup(func() { unregisterWiring(invitingDesk) })
}

// asksInviter is what the app answers the assistant.
func (h *helper) asksInviter(t *testing.T, ask inviterIsAsked) inviterSays {
	t.Helper()
	says := read[inviterSays](t, h.post(t, h.door, "Bearer "+h.AccessToken, ask))
	require.Empty(t, says.Error)
	return says
}

// A PERSON INVITES SOMEBODY FROM A PAGE IN THEIR ASSISTANT AND GETS THE LINK THEMSELVES.
//
// The assistant is told that the invitation is made and where the link is. The link is on
// the page where the person touched their passkey, in that browser, once, and nowhere else:
// in no answer of the door, no row, no line of the trail and no line of a node's log. The
// invitation is one like any other, and is called off through the assistant too. Where places
// decide, what the person approves names each role with all that it gives.
func TestAPersonInvitesThroughTheirAssistant(t *testing.T) {
	bothWays(t, aPersonInvitesThroughTheirAssistant)
}

func aPersonInvitesThroughTheirAssistant(t *testing.T) {
	t.Setenv(secret.EnvMasterKey, strings.Repeat("ab", 32))
	serveInvitingDesk(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	unread := &unreadable{}
	instance := startFreshInstance(t, ctx, "a person's invitation over both nodes", func(a *App) {
		if a.nodeType == node.NodeTypeBFF {
			a.BunDB().AddQueryHook(unread)
		}
	})
	ownersKey, ownersHandle := claimFreshOwner(t, ctx, instance.signInHTTP)
	owner, err := client.Connect(ctx, client.ConnectConfig{
		Endpoint: instance.apiStream,
		Token:    passkeySignIn(t, ctx, instance.signInHTTP, ownersKey, string(ownersHandle), "owner").AccessToken,
		Logger:   instance.api.Logger,
	})
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	theirs, grants := "admin", "'v1:rbac:grant'"
	if auth.PlacesDecide() {
		theirs = "viewer" // and a manager below
	}
	passkey, handle := bringIn(t, ctx, owner, instance.signInHTTP, client.CreateUserArgs{
		UserId: "grace", DisplayName: "Grace", PrimaryEmail: "grace@example.test", Role: theirs,
	})
	if auth.PlacesDecide() {
		isAManager(t, instance.api, personKind+":grace")
	}
	// A sign-in node of the same instance that sends email, as a hosted one does.
	t.Setenv("MEMQL_DEPLOY_PROVIDER", "kubernetes")
	t.Setenv("MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS", nodesShellOrigin)
	withoutClaimMailbox(t)
	signInSender(t, "invitationMailer")
	nodeEnv(t, "identity", loopbackAddress(t))
	t.Setenv("MEMQL_NODE_ID", "mails")
	// What a person may do is read through the node of this process that started last.
	_, mailsLog := startNodeLogging(t, ctx, "mailing sign-in", func(logger *slog.Logger, version string, overrides Overrides) *App {
		a := buildSignInNode(logger, version, overrides)
		a.BunDB().AddQueryHook(unread)
		return a
	})
	instance.logs = append(instance.logs, mailsLog)
	world := outside{"identity.test": instance.signInHTTP, "api.test": instance.apiHTTP}
	grace := &person{handle: handle, passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: passkey}, outside: world}
	assistant := grace.connects(t, helperDoor)

	kit := map[string]any{"email": "kit@example.test", "role": "member", "accountId": "self"}
	invites := func(approval string, args map[string]any) inviterSays {
		t.Helper()
		return assistant.asksInviter(t, inviterIsAsked{Approval: approval, Run: "personInvite", Args: args})
	}
	// approves is their touch for a request, and what their browser reads a link with.
	approves := func(asked PendingApproval) string {
		t.Helper()
		page := grace.get(t, asked.URL)
		require.Equal(t, http.StatusOK, page.status, "%s", page.body)
		touched := read[identityhttp.WebAuthnLoginFinishResponse](t, grace.touches(t, page.at, map[string]string{"purpose": "approve", "request": asked.ID}))
		require.True(t, touched.Approved)
		require.NotEmpty(t, touched.LinkKey)
		return touched.LinkKey
	}
	reads := func(asked PendingApproval, key string) *identity.ApprovalLink {
		t.Helper()
		return read[identityhttp.LinkResponse](t, grace.post(t, nodesIdentityOrigin+"/approve/link", "", identityhttp.LinkRequest{Request: asked.ID, Key: key})).Link
	}
	pending := func() (ids []string) {
		t.Helper()
		require.NoError(t, instance.api.BunDB().NewRaw(`SELECT DISTINCT ON (id) id FROM "MemoryNodes" WHERE concept = 'v1:identity:invitation' ORDER BY id`).Scan(ctx, &ids))
		return ids
	}

	// Before anybody is asked to touch anything, the app asks whether it can be done at all.
	trail := func() (entries int) {
		t.Helper()
		require.NoError(t, instance.api.BunDB().NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' = 'user_invitation_issued'`).Scan(ctx, &entries))
		return entries
	}
	checks := func(args map[string]any) inviterSays {
		t.Helper()
		return assistant.asksInviter(t, inviterIsAsked{Run: "personInviteCheck", Args: args})
	}
	graces := map[string]any{"email": "Grace@example.test", "role": "member", "accountId": "self"}
	if auth.PlacesDecide() {
		t.Cleanup(func() { auth.UnregisterPermissions("counter") })
		auth.RegisterPermissions("counter", auth.Own, auth.Permission{ID: "sell", Says: "Sell", For: auth.ForTeam, Money: auth.NotMoney,
			Opens: []auth.VerbResource{{Verb: auth.VerbExecute, Resource: "app:counter/sell"}}})
		asks := client.NewQueryClient(owner.Dispatcher())
		saves := func(role, name string, permissions ...string) string {
			t.Helper()
			revision := ""
			if role != "" {
				checked, err := asks.RoleCheck(ctx, client.RoleCheckArgs{Change: "save", RoleId: role, Name: name, Permissions: permissions})
				require.NoError(t, err)
				revision, _ = checked.Rows()[0]["revision"].(string)
			}
			saved, err := asks.RoleSave(ctx, client.RoleSaveArgs{RoleId: role, Name: name, Permissions: permissions, Revision: revision})
			require.NoError(t, err)
			made, _ := saved.Rows()[0]["role"].(map[string]any)
			id, _ := made["roleId"].(string)
			require.NotEmpty(t, id, "%v", saved.Rows())
			return id
		}
		// approved is a request with these lines that they touched their passkey for.
		approved := func(says string, lines []string) PendingApproval {
			t.Helper()
			asked := assistant.asksInviter(t, inviterIsAsked{Says: says, Details: lines}).Asked
			approves(asked)
			return asked
		}
		linesOf := func(says inviterSays) (lines []string) {
			t.Helper()
			require.Empty(t, says.Refused)
			require.Len(t, says.Rows, 1)
			for _, line := range says.Rows[0]["approval"].([]any) {
				lines = append(lines, line.(string))
			}
			return lines
		}
		// A change of the team goes the same way: with a touch for just that, once.
		makes := func(approval, name string) inviterSays {
			t.Helper()
			return assistant.asksInviter(t, inviterIsAsked{Approval: approval, Run: "roleSave", Args: map[string]any{"name": name, "permissions": []any{"settings/automations"}}})
		}
		till := linesOf(assistant.asksInviter(t, inviterIsAsked{Run: "roleCheck", Args: map[string]any{"change": "save", "name": "Till", "permissions": []any{"settings/automations"}}}))
		require.Equal(t, auth.PersonSessionRequired, makes("", "Till").Refused)
		require.Equal(t, auth.PersonSessionRequired, makes(approved("Make another role.", []string{"Make the role “Bar”."}).ID, "Till").Refused)
		touched := approved("Make a role.", till)
		madeRole := makes(touched.ID, "Till")
		require.Empty(t, madeRole.Refused)
		require.Equal(t, true, madeRole.Rows[0]["ok"], "%v", madeRole.Rows)
		require.Equal(t, auth.PersonSessionRequired, makes(touched.ID, "Till").Refused, "one approval made two")

		desk, press := saves("", "Desk", "settings/automations"), saves("", "Press", "settings/automations")
		with := func(roles ...any) map[string]any {
			return map[string]any{"email": "kit@example.test", "accountId": "self", "roleIds": roles}
		}

		// Of somebody's roles the Engine's line says whose they are, and the digest which: what
		// else is asked for with the same approval is not done, and the approval does not serve it.
		_, _ = bringIn(t, ctx, owner, instance.signInHTTP, client.CreateUserArgs{UserId: "lee", DisplayName: "Lee", PrimaryEmail: "lee@example.test", Role: "viewer"})
		roles := func(ids ...string) (args map[string]any, digest string) {
			text, err := json.Marshal(ids)
			require.NoError(t, err)
			sum := sha256.Sum256(text)
			return map[string]any{"userId": "lee", "roleIds": ids}, hex.EncodeToString(sum[:])
		}
		deskAlone, digest := roles(desk)
		pressToo, another := roles(desk, press)
		checked := assistant.asksInviter(t, inviterIsAsked{Run: "personRolesCheck", Args: deskAlone})
		leesRoles := linesOf(checked)
		require.Equal(t, []string{"Change the roles of “Lee” (lee)."}, leesRoles)
		ask := assistant.asksInviter(t, inviterIsAsked{Says: "Give Lee the role Desk.", Details: leesRoles, Digest: digest}).Asked
		approves(ask)
		sets := func(args map[string]any, digest string) inviterSays {
			t.Helper()
			args["revision"] = checked.Rows[0]["rolesRevision"]
			return assistant.asksInviter(t, inviterIsAsked{Approval: ask.ID, Digest: digest, Run: "personRolesSet", Args: args})
		}
		other := sets(pressToo, another)
		require.Equal(t, []any{ApprovalEnded, auth.PersonSessionRequired}, []any{other.State, other.Refused}, "other roles than those approved")
		given := sets(deskAlone, digest)
		require.Empty(t, given.Refused)
		require.Equal(t, []any{ApprovalApproved, true}, []any{given.State, given.Rows[0]["ok"]}, "%v", given.Rows)
		require.Equal(t, auth.PersonSessionRequired, sets(deskAlone, digest).Refused, "one approval gave roles twice")

		const says = "Invite kit@example.test."
		both := linesOf(checks(with(desk, press)))
		require.Len(t, both, 2, "%v", both)
		require.Contains(t, both[0], "“Desk”")
		require.Contains(t, both[1], "“Press”")
		require.Equal(t, "role_missing", checks(with()).Refused)
		require.Equal(t, "address_in_use", checks(map[string]any{"email": "grace@example.test", "accountId": "self", "roleIds": []any{desk}}).Refused)
		require.Zero(t, trail(), "a question is on the audit trail")

		// No approval, one that says nothing of a role, one of one role alone, and one of somebody else.
		require.Equal(t, "approval_required", invites("", with(desk)).Refused)
		require.Equal(t, "approval_for_another", invites(approved(says+` As “Desk”.`, nil).ID, with(desk)).Refused)
		require.Equal(t, "approval_for_another", invites(approved(says, both[:1]).ID, with(desk, press)).Refused)
		require.Equal(t, "approval_for_another", invites(approved("Invite lee@example.test.", both).ID, with(desk, press)).Refused)

		// What a role gives has changed since it was read.
		was := approved(says, both)
		saves(desk, "Desk", "settings/automations", "counter/sell")
		require.Equal(t, "approval_for_another", invites(was.ID, with(desk, press)).Refused)
		require.Empty(t, pending())
		require.Empty(t, mailedInvitations)

		asked := assistant.asksInviter(t, inviterIsAsked{Says: says, Details: linesOf(checks(with(desk, press)))}).Asked
		require.Equal(t, "approval_required", invites(asked.ID, with(desk, press)).Refused, "before the touch")
		key := approves(asked)
		made := invites(asked.ID, with(desk, press))
		require.Empty(t, made.Refused)
		require.Len(t, made.Rows, 1)
		require.Equal(t, "page", made.Rows[0]["given"])
		require.Equal(t, []any{map[string]any{"roleId": desk, "name": "Desk"}, map[string]any{"roleId": press, "name": "Press"}}, made.Rows[0]["roles"])
		require.Equal(t, "approval_ended", invites(asked.ID, with(desk, press)).Refused, "one approval let two in")
		require.Len(t, pending(), 1)
		link := reads(asked, key)
		require.NotNil(t, link)
		require.Equal(t, "kit@example.test", link.For)
		require.Nil(t, reads(asked, key), "it is read once")
		select {
		case mailed := <-mailedInvitations:
			require.Equal(t, "a member with the roles “Desk” and “Press”", mailed.Role)
			require.Equal(t, link.URL, mailed.Link)
		case <-time.After(20 * time.Second):
			t.Fatal("the invitation was not emailed")
		}
		return
	}
	require.Equal(t, []map[string]any{{"ok": true}}, checks(kit).Rows)
	require.Equal(t, "address_in_use", checks(graces).Refused)
	require.Equal(t, "role_not_by_link", checks(map[string]any{"email": "kit@example.test", "role": "admin", "accountId": "self"}).Refused)
	require.Zero(t, trail(), "a question is on the audit trail")
	require.Empty(t, pending())

	require.Equal(t, "approval_required", invites("", kit).Refused)
	asked := assistant.asksInviter(t, inviterIsAsked{Says: `Invite kit@example.test to "Example Organization" as a member.`}).Asked
	early := invites(asked.ID, kit)
	require.Equal(t, ApprovalWaiting, early.State)
	require.Equal(t, "approval_required", early.Refused)

	key := approves(asked)
	require.Nil(t, reads(asked, key), "the link of what did not run yet")

	// WHILE NOBODY CAN READ WHAT THEY MAY DO the assistant is told to try again: the question,
	// the invitation and the calling off. Their touch is not used up, nothing is made and the
	// trail has no refusal of theirs. The same request invites once it can be read.
	before := trail()
	const tryAgain = "session_check_unavailable"
	unread.Store(&grants)
	require.Equal(t, tryAgain, checks(kit).Refused)
	for range 2 {
		unmade := read[inviterSays](t, assistant.post(t, assistant.door, "Bearer "+assistant.AccessToken, inviterIsAsked{Approval: asked.ID, Run: "personInvite", Args: kit}))
		require.Contains(t, unmade.Error, tryAgain)
		require.Empty(t, unmade.Rows)
		require.Empty(t, unmade.State)
	}
	require.Equal(t, tryAgain, invites("", kit).Refused, "whatever an approval would say")
	unread.Store(nil)
	require.Empty(t, pending())
	require.Equal(t, before, trail())
	require.Nil(t, reads(asked, key), "the link of what was not made")

	made := invites(asked.ID, kit)
	require.Equal(t, ApprovalApproved, made.State)
	require.Empty(t, made.Refused)
	require.Len(t, made.Rows, 1)
	require.Equal(t, "page", made.Rows[0]["given"])
	require.Len(t, made.Rows[0], 3, "%v", made.Rows)
	require.Len(t, pending(), 1)

	require.Equal(t, "approval_ended", invites(asked.ID, kit).Refused, "one approval let two in")
	require.Len(t, pending(), 1)

	require.Equal(t, http.StatusConflict, grace.post(t, nodesIdentityOrigin+"/approve/link", "", identityhttp.LinkRequest{Request: asked.ID, Key: "another"}).status)
	link := reads(asked, key)
	require.NotNil(t, link)
	require.Equal(t, "kit@example.test", link.For)
	require.Equal(t, made.Rows[0]["expires"], link.Until.UTC().Format(time.RFC3339))
	require.Nil(t, reads(asked, key), "it is read once")

	// Whom it is for gets the same link by email, whether or not the page is still open, and
	// the invitation says so.
	select {
	case mailed := <-mailedInvitations:
		require.Equal(t, "kit@example.test", mailed.To)
		require.Equal(t, "a member", mailed.Role)
		require.Equal(t, link.URL, mailed.Link)
	case <-time.After(20 * time.Second):
		t.Fatal("the invitation was not emailed")
	}
	require.Eventually(t, func() bool {
		var state string
		err := instance.api.BunDB().NewRaw(`SELECT payload->>'deliveryState' FROM "MemoryNodes" WHERE concept = 'v1:identity:invitation' ORDER BY "createdAt" DESC LIMIT 1`).Scan(ctx, &state)
		return err == nil && state == "sent"
	}, 20*time.Second, 100*time.Millisecond, "the invitation does not say that it was emailed")

	// Its code is the one of the invitation, as the sign-in node finds it.
	at, err := url.Parse(link.URL)
	require.NoError(t, err)
	require.Equal(t, nodesIdentityOrigin+"/invitation", at.Scheme+"://"+at.Host+at.Path)
	code := at.Query().Get("code")
	require.NotEmpty(t, code)
	invited := func() *identity.InvitationRow {
		t.Helper()
		row, err := (&identity.Store{Engine: instance.signIn.engine}).LookupInvitationByTokenHash(ctx, invitation.Hash(code))
		require.NoError(t, err)
		require.NotNil(t, row)
		return row
	}
	row := invited()
	require.Equal(t, "kit@example.test", row.Email)
	require.Equal(t, "user", row.Role)
	require.True(t, row.Active)

	// An approval of something else lets nobody in, whatever runs with it.
	other := assistant.asksInviter(t, inviterIsAsked{Says: `Archive the group "Kitchen".`}).Asked
	otherKey := approves(other)
	require.Equal(t, "approval_for_another", invites(other.ID, kit).Refused)
	require.Nil(t, reads(other, otherKey))
	// Nor does one to look after the instance, which no link gives.
	third := assistant.asksInviter(t, inviterIsAsked{Says: "Invite kit@example.test as an admin."}).Asked
	approves(third)
	require.Equal(t, "role_not_by_link", invites(third.ID, map[string]any{"email": "kit@example.test", "role": "admin", "accountId": "self"}).Refused)
	// Nor does one of somebody who is here already.
	fourth := assistant.asksInviter(t, inviterIsAsked{Says: "Invite grace@example.test as a member."}).Asked
	approves(fourth)
	require.Equal(t, "address_in_use", invites(fourth.ID, graces).Refused)
	require.Len(t, pending(), 1)

	// Nothing has the code, nor what the browser read the link with.
	var rows string
	require.NoError(t, instance.api.BunDB().NewRaw(`SELECT string_agg(payload::text || coalesce(metadata::text, ''), ' ') FROM "MemoryNodes"`).Scan(ctx, &rows))
	told, err := json.Marshal([]inviterSays{early, made})
	require.NoError(t, err)
	for _, hidden := range []string{code, key} {
		require.NotContains(t, rows, hidden)
		require.NotContains(t, string(told), hidden)
		for _, log := range instance.logs {
			require.Empty(t, log.linesWith(hidden))
		}
	}
	var links int
	require.NoError(t, instance.api.BunDB().NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept = 'v1:identity:approvalLink'`).Scan(ctx, &links))
	require.Zero(t, links)

	// It is called off without a touch, and then the link lets nobody in.
	id, _ := made.Rows[0]["invitationId"].(string)
	require.NotEmpty(t, id)
	unread.Store(&grants)
	require.Equal(t, tryAgain, assistant.asksInviter(t, inviterIsAsked{Run: "personInvitationCallOff", Args: map[string]any{"invitationId": id}}).Refused)
	unread.Store(nil)
	require.True(t, invited().Active, "an invitation that could not be called off just now")
	off := assistant.asksInviter(t, inviterIsAsked{Run: "personInvitationCallOff", Args: map[string]any{"invitationId": id}})
	require.Empty(t, off.Refused)
	require.Equal(t, []map[string]any{{"ok": true, "invitationId": id}}, off.Rows)
	require.Equal(t, "invitation_not_found", assistant.asksInviter(t, inviterIsAsked{Run: "personInvitationCallOff", Args: map[string]any{"invitationId": id}}).Refused)
	require.False(t, invited().Active)
}

// A PERSON INVITES SOMEBODY IN THEIR OWN SESSION, over both nodes: the node they ask sends no
// email, the sign-in node does, and the answer comes when it has. Where no sign-in node sends
// any, they are told so, and no invitation stays that nobody can accept.
func TestAPersonInvitesInTheirOwnSession(t *testing.T) {
	t.Setenv(secret.EnvMasterKey, strings.Repeat("ab", 32))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	instance := startFreshInstance(t, ctx, "an invitation in somebody's own session")
	key, handle := claimFreshOwner(t, ctx, instance.signInHTTP)
	session := passkeySignIn(t, ctx, instance.signInHTTP, key, string(handle), "owner").AccessToken
	world := outside{"identity.test": instance.signInHTTP, "api.test": instance.apiHTTP}
	role := aRoleOf(t, instance, "Reader")
	// asks runs a builtin as the page of an app does for whoever is signed in there.
	asks := func(run, email string) (row map[string]any, refused string) {
		t.Helper()
		reply := read[struct {
			Result struct {
				Data []map[string]struct{ Payload map[string]any }
			}
			Errors []json.RawMessage
		}](t, world.post(t, "https://api.test"+memqlgrpc.GatewayPath, "Bearer "+session,
			map[string]string{"query": rendered("builtin", run, map[string]any{"email": email, "accountId": "self", "roleIds": []any{role}})}))
		if len(reply.Errors) > 0 {
			return nil, string(reply.Errors[0])
		}
		require.Len(t, reply.Result.Data, 1)
		return reply.Result.Data[0][run].Payload, ""
	}
	// whyNot is the reason on the trail of the last invitation that was refused.
	whyNot := func() (reason string) {
		t.Helper()
		require.NoError(t, instance.api.BunDB().NewRaw(`SELECT payload->>'failureReason' FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent'
			AND payload->>'action' = 'user_invitation_issued' ORDER BY "createdAt" DESC LIMIT 1`).Scan(ctx, &reason))
		return reason
	}
	standing := func(email string) (state, status string) {
		t.Helper()
		require.NoError(t, instance.api.BunDB().NewRaw(`SELECT coalesce(payload->>'deliveryState', ''), payload->>'status' FROM "MemoryNodes"
			WHERE concept = 'v1:identity:invitation' AND payload->>'inviteeEmail' = ? ORDER BY "createdAt" DESC LIMIT 1`, email).Scan(ctx, &state, &status))
		return state, status
	}
	letters := func() (n int) {
		t.Helper()
		require.NoError(t, instance.api.BunDB().NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept = 'v1:identity:approvalLink'`).Scan(ctx, &n))
		return n
	}

	_, refused := asks("personInvite", "early@example.test")
	require.NotEmpty(t, refused)
	require.Equal(t, "invitation_not_delivered", whyNot())
	_, status := standing("early@example.test")
	require.NotEqual(t, "pending", status, "an invitation that nobody got is open")
	require.Zero(t, letters(), "its letter still waits")

	t.Setenv("MEMQL_DEPLOY_PROVIDER", "kubernetes")
	t.Setenv("MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS", nodesShellOrigin)
	withoutClaimMailbox(t)
	signInSender(t, "invitationMailer")
	nodeEnv(t, "identity", loopbackAddress(t))
	t.Setenv("MEMQL_NODE_ID", "mails")
	_, mailsLog := startNodeLogging(t, ctx, "mailing sign-in", buildSignInNode)

	checked, refused := asks("personInviteCheck", "kit@example.test")
	require.Empty(t, refused)
	require.Equal(t, true, checked["ok"], "%v", checked)
	require.Equal(t, []any{map[string]any{"roleId": role, "name": "Reader", "permissions": []any{map[string]any{"permission": "settings/automations", "says": "See the automations"}}}}, checked["roles"])
	made, refused := asks("personInvite", "kit@example.test")
	require.Empty(t, refused)
	require.Equal(t, "email", made["given"])
	require.Equal(t, []any{map[string]any{"roleId": role, "name": "Reader"}}, made["roles"])
	var mailed string
	select {
	case letter := <-mailedInvitations:
		require.Equal(t, "kit@example.test", letter.To)
		require.Equal(t, "a member with the role “Reader”", letter.Role)
		mailed = letter.Link
	default:
		t.Fatal("the answer came before the email went")
	}
	state, status := standing("kit@example.test")
	require.Equal(t, []string{"sent", "pending"}, []string{state, status})
	require.Zero(t, letters())

	at, err := url.Parse(mailed)
	require.NoError(t, err)
	code := at.Query().Get("code")
	require.NotEmpty(t, code)
	row, err := (&identity.Store{Engine: instance.signIn.engine}).LookupInvitationByTokenHash(ctx, invitation.Hash(code))
	require.NoError(t, err)
	require.NotNil(t, row)
	require.True(t, row.Active)
	told, err := json.Marshal(made)
	require.NoError(t, err)
	require.NotContains(t, string(told), code)
	for _, log := range append(instance.logs, mailsLog) {
		require.Empty(t, log.linesWith(code))
	}

	// The mail service refuses it: the person is told, and nothing is left open.
	refusesInvitations.Store(true)
	t.Cleanup(func() { refusesInvitations.Store(false) })
	_, refused = asks("personInvite", "late@example.test")
	require.NotEmpty(t, refused)
	require.Equal(t, "invitation_not_delivered", whyNot())
	_, status = standing("late@example.test")
	require.NotEqual(t, "pending", status)
}
