package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun/driver/pgdriver"

	identityhttp "github.com/MemQL/Engine/component/identity/http"
)

// ownershipAnswer is what the ownership page is told.
type ownershipAnswer struct {
	Instance, Organization, Choose, Managed, Reminder bool
	Pending, Recipient                                string
}

// handOverPage is the ownership page of one sign-in node, for whoever is on it.
type handOverPage struct {
	t       *testing.T
	ctx     context.Context
	address string
}

type nodesPerson struct {
	handle  string
	passkey *nodesPasskey
}

func (p handOverPage) token(who nodesPerson) string {
	p.t.Helper()
	return passkeySignIn(p.t, p.ctx, p.address, who.passkey, who.handle, "state").AccessToken
}

func (p handOverPage) reads(who nodesPerson) (status int, answer ownershipAnswer) {
	p.t.Helper()
	status, body := ownershipOnNode(p.t, p.address, p.token(who), map[string]string{"action": "home"})
	if status == http.StatusOK {
		require.NoError(p.t, json.Unmarshal(body, &answer))
	}
	return status, answer
}

// handsOn has the Owner hand the instance to somebody new at an address, each with their
// passkey, and says who that is.
func (p handOverPage) handsOn(from nodesPerson, address string) nodesPerson {
	p.t.Helper()
	confirmOwnership(p.t, p.address, p.token(from), from.passkey, from.handle, map[string]any{"action": "invite", "scope": "instance", "email": address})
	var proof string
	select {
	case letter := <-mailedInvitations:
		require.Equal(p.t, []string{address, "the Owner"}, []string{letter.To, letter.Role})
		_, proof, _ = strings.Cut(letter.Link, "#handoff=")
	case <-time.After(5 * time.Second):
		p.t.Fatal("the invitation did not reach the sign-in sender")
	}
	next := nodesPerson{passkey: newNodesPasskey(p.t)}
	next.handle = confirmOwnership(p.t, p.address, "", next.passkey, "", map[string]any{"action": "accept", "proof": proof, "name": "Next Owner"})
	return next
}

// invitationNodes starts a sign-in node that invites owners, and an API node beside it.
func invitationNodes(t *testing.T, ctx context.Context) handOverPage {
	t.Helper()
	address := loopbackAddress(t)
	nodeEnv(t, "identity", address)
	signIn := startNode(t, ctx, "sign-in", buildSignInNode)
	t.Setenv("MEMQL_IDENTITY_SETUP_SOCKET", "")
	nodeEnv(t, "bff", loopbackAddress(t))
	t.Setenv("MEMQL_IDENTITY_VERIFIER_BASE_URL", "http://"+address)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER", nodesIdentityOrigin)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_AUDIENCE", "memql")
	api := startNode(t, ctx, "API", buildAPINode)
	for _, n := range []*App{signIn, api} {
		require.NoError(t, n.engine.ReloadCapabilityCatalog(ctx))
	}
	waitForStartupRow(t, ctx, signIn.BunDB(), "v1:accounts:account", "self")
	return handOverPage{t, ctx, address}
}

// firstOwnerByInvitation sets an instance up as its installer does: they take the invitation
// from the private socket, prove their address and register a passkey.
func firstOwnerByInvitation(t *testing.T, page handOverPage, socket string, letters <-chan string) nodesPerson {
	t.Helper()
	private := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}, Timeout: 30 * time.Second}
	defer private.CloseIdleConnections()
	answer, err := private.Post("http://installer/issue", "", nil)
	require.NoError(t, err)
	defer answer.Body.Close()
	require.Equal(t, http.StatusOK, answer.StatusCode)
	var issued struct{ Invitation string }
	require.NoError(t, json.NewDecoder(answer.Body).Decode(&issued))
	_, invite, _ := strings.Cut(issued.Invitation, "#invite=")

	cookies := map[string]string{}
	post := func(path string, request any) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(request)
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPost, "http://"+page.address+path, bytes.NewReader(raw))
		require.NoError(t, err)
		asBehindTheProxy(req)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", nodesShellOrigin)
		req.Header.Set("Authorization", "FirstOwner session")
		for name, value := range cookies {
			req.AddCookie(&http.Cookie{Name: name, Value: value})
		}
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		for _, cookie := range resp.Cookies() {
			cookies[cookie.Name] = cookie.Value
		}
		var body bytes.Buffer
		_, err = body.ReadFrom(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, body.Bytes()
	}
	does := func(path string, request any) []byte {
		t.Helper()
		status, body := post(path, request)
		require.Equal(t, http.StatusOK, status, "%s: %s", path, body)
		return body
	}
	does("/setup/first/exchange", map[string]string{"invite": invite})
	does("/setup/first/send", map[string]string{"first": "Instance", "last": "Owner", "email": "owner@example.test"})
	var proof string
	select {
	case letter := <-letters:
		_, proof, _ = strings.Cut(letter, "#verify=")
		proof = strings.Fields(proof)[0]
	case <-time.After(5 * time.Second):
		t.Fatal("no letter reached the claim mailbox")
	}
	does("/setup/first/verify", map[string]string{"proof": proof})

	var begin identityhttp.WebAuthnRegisterBeginResponse
	require.NoError(t, json.Unmarshal(does("/auth/webauthn/register/begin", map[string]string{}), &begin))
	encoded, ok := begin.CreationOptions.Response.User.ID.(string)
	require.True(t, ok)
	handle, err := base64.RawURLEncoding.DecodeString(encoded)
	require.NoError(t, err)
	owner := nodesPerson{handle: string(handle), passkey: newNodesPasskey(t)}
	owner.passkey.origin = nodesShellOrigin
	defer func() { owner.passkey.origin = nodesIdentityOrigin }()
	credential := owner.passkey.create(t, begin.CreationOptions.Response.Challenge.String())
	status, body := post("/auth/webauthn/register/finish", identityhttp.WebAuthnRegisterFinishRequest{ChallengeId: begin.ChallengeId, Credential: credential})
	for attempt := 1; status == http.StatusConflict && attempt < 4; attempt++ { // as in completeOwnerPasskey
		status, body = post("/setup/first/resume", map[string]string{})
	}
	require.Equal(t, http.StatusOK, status, string(body))
	return owner
}

// AN INSTANCE THAT IS SET UP FOR SOMEBODY ELSE'S ADDRESS BELONGS TO ITS INSTALLER UNTIL THEY HAND
// IT ON, all of it at once. The setting only names whom the page proposes: they can give another
// address, and whoever has the instance then can hand it on as well.
func TestAnInstanceGoesFromItsFirstStartToItsNewOwner(t *testing.T) {
	for name, takes := range map[string]string{"to the address of the setting": "client@example.test", "to another address": "another@example.test"} {
		t.Run(name, func(t *testing.T) {
			keepProcessState(t)
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			letters := hostedInstance(t, "an instance set up by invitation")
			t.Setenv("MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS", nodesShellOrigin)
			t.Setenv("MEMQL_IDENTITY_ORGANIZATION_OWNER_EMAIL", "client@example.test")
			ownerInvitations(t, true)
			signInSender(t, "invitationMailer")
			dir, err := os.MkdirTemp("", "memql") // a socket's path has to be short
			require.NoError(t, err)
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			socket := filepath.Join(dir, "setup")
			t.Setenv("MEMQL_IDENTITY_SETUP_SOCKET", socket)

			page := invitationNodes(t, ctx)
			installer := firstOwnerByInvitation(t, page, socket, letters)
			status, home := page.reads(installer)
			require.Equal(t, http.StatusOK, status)
			require.Equal(t, ownershipAnswer{Instance: true, Organization: true, Managed: true, Recipient: "client@example.test"}, home)
			token := page.token(installer)
			for _, refused := range []map[string]any{
				{"action": "claim"}, {"action": "invite", "scope": "organization", "email": "client@example.test"},
			} {
				status, body := ownershipOnNode(t, page.address, token, refused)
				require.Equal(t, http.StatusForbidden, status, string(body))
			}

			next := page.handsOn(installer, takes)
			status, home = page.reads(next)
			require.Equal(t, http.StatusOK, status)
			require.Equal(t, ownershipAnswer{Instance: true, Organization: true}, home)
			status, _ = page.reads(installer)
			require.Equal(t, http.StatusForbidden, status)
			page.handsOn(next, "third@example.test")
			status, _ = page.reads(next)
			require.Equal(t, http.StatusForbidden, status)
		})
	}
}

// AN INSTANCE THAT WAS CLAIMED WITHOUT INVITATIONS IS HANDED ON TOO, with nothing set for that. It
// has none of the setup of a first owner, and no answer about two roles.
func TestAnInstanceIsHandedOnWithoutTheFirstOwnerSetting(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	signInSender(t, "invitationMailer")
	address, passkey, handle := olderInstance(t, ctx)
	page, owner := handOverPage{t, ctx, address}, nodesPerson{handle, passkey}
	reads := func(who nodesPerson) (int, ownershipAnswer) {
		t.Helper()
		var is ownershipAnswer
		status, body := ownershipOnNode(t, address, page.token(who), map[string]string{"action": "read"})
		if status == http.StatusOK {
			require.NoError(t, json.Unmarshal(body, &is))
		}
		return status, is
	}
	whole := ownershipAnswer{Instance: true, Organization: true}
	status, is := reads(owner)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, whole, is)
	token := page.token(owner)
	for _, action := range []string{"home", "settings", "claim", "defer", "enable"} {
		status, body := ownershipOnNode(t, address, token, map[string]string{"action": action})
		require.Equal(t, http.StatusForbidden, status, "%s: %s", action, body)
	}
	for _, op := range []string{"status", "exchange", "send", "verify", "resume"} {
		status, _ := shellAsksNode(t, address, "/setup/first/"+op, "", map[string]string{})
		require.Equal(t, http.StatusNotFound, status, op)
	}

	// One that is called off gives nothing, and the next one a new Owner.
	confirmOwnership(t, address, token, passkey, handle, map[string]any{"action": "invite", "scope": "instance", "email": "first@example.test"})
	_, proof, _ := strings.Cut((<-mailedInvitations).Link, "#handoff=")
	status, body := ownershipOnNode(t, address, token, map[string]string{"action": "cancel"})
	require.Equal(t, http.StatusOK, status, string(body))
	status, _ = ownershipOnNode(t, address, "", map[string]string{"action": "review", "proof": proof})
	require.Equal(t, http.StatusForbidden, status)
	db := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(os.Getenv("MEMQL_DATABASE_DSN"))))
	t.Cleanup(func() { _ = db.Close() })
	_, err := db.ExecContext(ctx, `UPDATE identity_ownership SET state = state - 'LastSent'`)
	require.NoError(t, err)
	next := page.handsOn(owner, "next@example.test")
	status, is = reads(next)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, whole, is)
	status, _ = reads(owner)
	require.Equal(t, http.StatusForbidden, status)

	// With two of them nobody hands it on. Each of the two and whoever holds the letter is told
	// whom to ask, whatever they ask for, and nobody else.
	_, err = db.ExecContext(ctx, `UPDATE identity_ownership SET state = state - 'LastSent'`)
	require.NoError(t, err)
	confirmOwnership(t, address, page.token(next), next.passkey, next.handle, map[string]any{"action": "invite", "scope": "instance", "email": "third@example.test"})
	_, proof, _ = strings.Cut((<-mailedInvitations).Link, "#handoff=")
	_, err = db.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = payload || '{"role": "owner", "place": ""}' WHERE id = 'v1:identity:user:' || $1::text`, handle)
	require.NoError(t, err)
	for _, ask := range []struct {
		token string
		what  map[string]any
	}{
		{page.token(next), map[string]any{"action": "read"}},
		{page.token(owner), map[string]any{"action": "read"}},
		{page.token(next), map[string]any{"action": "invite", "scope": "instance", "email": "fourth@example.test"}},
		{page.token(next), map[string]any{"action": "cancel"}},
		{"", map[string]any{"action": "review", "proof": proof}},
		{"", map[string]any{"action": "accept", "proof": proof, "name": "Third"}},
	} {
		status, body := ownershipOnNode(t, address, ask.token, ask.what)
		require.Equal(t, http.StatusForbidden, status, "%v", ask.what)
		require.Contains(t, string(body), `"owners_several"`, "%v", ask.what)
	}
	status, body = ownershipOnNode(t, address, "", map[string]any{"action": "review", "proof": strings.Repeat("a", 43)})
	require.Equal(t, http.StatusForbidden, status)
	require.NotContains(t, string(body), "owners_several")
}

// AN INSTANCE WHOSE TWO OWNER ROLES WERE SEPARATED WHERE ROLES DECIDE IS HANDED ON WHOLE WHERE PLACES
// DO, and where roles decide again the new Owner has both.
func TestAnInstanceThatWasSeparatedIsHandedOnWhole(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	_, passkey, handle := olderInstance(t, ctx)
	t.Run("separated where roles decide", func(t *testing.T) {
		rolesDecide(t)
		run := runNodeProgram(ctx, "owner-roles", "separate")
		require.Equal(t, 0, run.code, run.output)
	})
	ownerInvitations(t, true)
	withoutClaimMailbox(t)
	signInSender(t, "invitationMailer")
	first := nodesPerson{handle, passkey}
	var next nodesPerson
	t.Run("handed on where places decide", func(t *testing.T) {
		page := invitationNodes(t, ctx)
		next = page.handsOn(first, "next@example.test")
	})
	t.Run("where roles decide again", func(t *testing.T) {
		rolesDecide(t)
		page := invitationNodes(t, ctx)
		status, home := page.reads(next)
		require.Equal(t, http.StatusOK, status)
		require.True(t, home.Instance && home.Organization)
		status, _ = page.reads(first)
		require.Equal(t, http.StatusForbidden, status)
	})
}
