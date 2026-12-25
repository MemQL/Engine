package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"html"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/secret"
	"github.com/MemQL/Engine/sdk/go/client"
)

// approvals_flow_db_test.go -- the whole way of an approval over both nodes of an
// instance: an app on the API node asks, a person answers on the sign-in node's own
// page with their passkey, and the app takes the answer.

// lendingDesk is an app outside the engine that lends things once a person has
// approved it. It answers an assistant at the door. A device has no credential to come
// with, and is answered on a public route of the app's own node, at lendingCounter.
const (
	lendingDesk    = "lendingdesk"
	lendingCounter = "/lendingdesk/counter"
)

func init() { RegisterNodeType(lendingDesk, "answers the devices that ask to be lent") }

// deskIsAsked is what the app takes: to ask for something, or to say what became of the
// request Take. AsAssistant is for a request that says it is an assistant's. deskSays is
// what the app answers.
type deskIsAsked struct {
	Take, Digest string
	AsAssistant  bool
}

type deskSays struct {
	Who    Assistant
	Asked  PendingApproval
	State  ApprovalState
	Person string
	Error  string
}

// serveLendingDesk adds the app to the nodes that start after it.
func serveLendingDesk(t *testing.T) {
	t.Helper()
	RegisterWiring(lendingDesk, func(w *Wiring) error {
		approvals, err := w.Approvals()
		if err != nil {
			return err
		}
		answers := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			var asked deskIsAsked
			err := json.NewDecoder(r.Body).Decode(&asked)
			says := deskSays{}
			says.Who, _ = AssistantFrom(r.Context())
			ofADevice := lending()
			ofADevice.Number = "042917"
			switch atTheDoor := asked.AsAssistant || w.NodeType() == "bff"; {
			case err != nil:
			case atTheDoor && asked.Take != "":
				says.State, err = approvals.Take(r, asked.Take, asked.Digest)
			case atTheDoor:
				says.Asked, err = approvals.Ask(r, lending())
			case asked.Take != "":
				says.State, says.Person, err = approvals.TakeAnyone(r.Context(), asked.Take, asked.Digest)
			default:
				says.Asked, err = approvals.AskAnyone(r.Context(), ofADevice)
			}
			if err != nil {
				says.Error = err.Error()
			}
			_ = json.NewEncoder(rw).Encode(says)
		})
		if w.NodeType() == lendingDesk {
			return w.Handle(Route{Pattern: "POST " + lendingCounter, Surface: Public, Handler: answers})
		}
		path, _ := w.DoorPath()
		return w.Handle(Route{Pattern: "POST " + path, Surface: AssistantDoor, Handler: answers})
	})
	t.Cleanup(func() { unregisterWiring(lendingDesk) })
}

// asksDesk is what the app answers the assistant.
func (h *helper) asksDesk(t *testing.T, ask deskIsAsked) deskSays {
	t.Helper()
	says := read[deskSays](t, h.post(t, h.door, "Bearer "+h.AccessToken, ask))
	require.Empty(t, says.Error)
	return says
}

// opens has the person open the page of a request, which has to say who asks and for
// what, and returns what the page's script asks the node for.
func (p *person) opens(t *testing.T, address, who string) (page answered, ask map[string]string) {
	t.Helper()
	page = p.get(t, address)
	require.Equal(t, http.StatusOK, page.status, "%s", page.body)
	text := html.UnescapeString(string(page.body))
	for _, says := range []string{who + " asks you to approve this in <bdi>Example Organization</bdi>:", lending().Says, lending().Details[0], "Approve with your passkey"} {
		require.Contains(t, text, says)
	}
	for _, found := range connectPageData.FindAllStringSubmatch(string(page.body), -1) {
		if found[1] == "request" {
			return page, map[string]string{"purpose": "approve", "request": html.UnescapeString(found[2])}
		}
	}
	t.Fatalf("the page gives its script no request:\n%s", page.body)
	return page, nil
}

// A PERSON APPROVES WHAT THEIR ASSISTANT ASKS, ON THE HOST WHERE THEIR PASSKEY WORKS.
//
// The nodes are started as their programs start them, on a brand-new database. The
// person has connected the assistant at the instance's own door and at the front door
// of their account, and has a passkey for each sign-in host. The page is on the host of
// the door that the assistant asked at. Nobody is signed in by a touch there
// (outside.send holds every answer to leaving no cookie).
func TestAPersonApprovesWhatIsAsked(t *testing.T) {
	const (
		theirDoor = "https://api.memql.acme.test/mcp"
		theirPage = "https://id.memql.acme.test"
	)
	openFrontDoor := declareFrontDoors(t)
	serveLendingDesk(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	instance := startFreshInstance(t, ctx, "a person's approvals over both nodes")
	openFrontDoor(ctx, instance.signIn, "memql.acme.test", "v1:accounts:account:self")

	ownersKey, ownersHandle := claimFreshOwner(t, ctx, instance.signInHTTP)
	owner, err := client.Connect(ctx, client.ConnectConfig{
		Endpoint: instance.apiStream,
		Token:    passkeySignIn(t, ctx, instance.signInHTTP, ownersKey, string(ownersHandle), "owner").AccessToken,
		Logger:   instance.api.Logger,
	})
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	passkey, handle := bringIn(t, ctx, owner, instance.signInHTTP, client.CreateUserArgs{
		UserId: "grace", DisplayName: "Grace", PrimaryEmail: "grace@example.test", Role: "developer",
	})
	counterHTTP := loopbackAddress(t)
	nodeEnv(t, lendingDesk, counterHTTP)
	startNode(t, ctx, "app's own", func(logger *slog.Logger, version string, overrides Overrides) *App {
		return buildAppNode(logger, version, overrides, lendingDesk)
	})
	world := outside{
		"identity.test": instance.signInHTTP, "id.memql.acme.test": instance.signInHTTP,
		"api.test": instance.apiHTTP, "api.memql.acme.test": instance.apiHTTP,
		"os.test": counterHTTP, "identity.elsewhere.test": counterHTTP,
	}
	grace := &person{handle: handle, passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: passkey}, outside: world}
	somebody := &person{handle: string(ownersHandle), passkeys: map[string]*nodesPasskey{nodesIdentityOrigin: ownersKey}, outside: world}
	grace.addPasskey(t, theirPage, passkeySignIn(t, ctx, instance.signInHTTP, passkey, handle, "own").AccessToken)

	var ids []string
	for door, signInHost := range map[string]string{helperDoor: nodesIdentityOrigin, theirDoor: theirPage} {
		assistant := grace.connects(t, door)
		asked := assistant.asksDesk(t, deskIsAsked{}).Asked
		ids = append(ids, asked.ID)
		require.Equal(t, signInHost+"/approve?request="+asked.ID, asked.URL)
		takes := func(digest string) ApprovalState {
			t.Helper()
			return assistant.asksDesk(t, deskIsAsked{Take: asked.ID, Digest: digest}).State
		}
		require.Equal(t, ApprovalWaiting, takes(aDigest))
		page, ask := grace.opens(t, asked.URL, "<bdi>Helper</bdi>")
		require.Equal(t, ApprovalWaiting, takes(aDigest), "opening the page approved something")
		require.True(t, read[identityhttp.WebAuthnLoginFinishResponse](t, grace.touches(t, page.at, ask)).Approved)
		require.Contains(t, string(grace.get(t, asked.URL).body), "Approved. Go back to the page you came from, which finishes it.")
		require.Equal(t, ApprovalEnded, takes(anotherDigest))
		require.Equal(t, ApprovalApproved, takes(aDigest))
		require.Equal(t, ApprovalEnded, takes(aDigest))
		require.Contains(t, string(grace.get(t, asked.URL).body), "This request was approved and used.")
	}

	// Somebody else may open it, and cannot approve it. They are not told whose it is.
	assistant := grace.connects(t, helperDoor)
	asked := assistant.asksDesk(t, deskIsAsked{}).Asked
	ids = append(ids, asked.ID)
	page, ask := somebody.opens(t, asked.URL, "<bdi>Helper</bdi>")
	refused := somebody.touches(t, page.at, ask)
	require.Equal(t, http.StatusForbidden, refused.status, "%s", refused.body)
	require.Contains(t, string(refused.body), `"request_of_another"`)
	require.NotContains(t, strings.ToLower(string(refused.body)), "grace")
	require.Equal(t, ApprovalWaiting, assistant.asksDesk(t, deskIsAsked{Take: asked.ID, Digest: aDigest}).State)
	read[identityhttp.WebAuthnLoginFinishResponse](t, grace.post(t, nodesIdentityOrigin+"/approve/decline", "", identityhttp.DeclineRequest{Request: asked.ID}))
	require.Equal(t, ApprovalDeclined, assistant.asksDesk(t, deskIsAsked{Take: asked.ID, Digest: aDigest}).State)

	// A device does not know who will touch, and is told. It asks on the app's own node,
	// which has no door. Where people sign in is what the settings say, whatever host the
	// device asked.
	counter := func(host string, ask deskIsAsked) deskSays {
		t.Helper()
		return read[deskSays](t, world.post(t, "https://"+host+lendingCounter, "", ask))
	}
	for _, host := range []string{"os.test", "identity.elsewhere.test"} {
		device := counter(host, deskIsAsked{})
		require.Empty(t, device.Error)
		ids = append(ids, device.Asked.ID)
		require.Equal(t, nodesIdentityOrigin+"/approve?request="+device.Asked.ID, device.Asked.URL)
		require.Equal(t, ApprovalWaiting, counter(host, deskIsAsked{Take: device.Asked.ID, Digest: aDigest}).State)
		page, ask = somebody.opens(t, device.Asked.URL, "A device")
		require.NotContains(t, string(page.body), "042917")
		ask["number"] = "042918"
		wrong := somebody.post(t, nodesIdentityOrigin+"/auth/webauthn/login/begin", "", ask)
		require.Equal(t, http.StatusForbidden, wrong.status, "%s", wrong.body)
		require.Contains(t, string(wrong.body), `"number_wrong"`)
		ask["number"] = "042917"
		read[identityhttp.WebAuthnLoginFinishResponse](t, somebody.touches(t, page.at, ask))
		require.Contains(t, string(somebody.get(t, device.Asked.URL).body), "Approved. Go back to your device, which finishes it.")

		// Nobody there is an assistant, so nothing is asked of a person or taken for one.
		for _, ask := range []deskIsAsked{{AsAssistant: true}, {AsAssistant: true, Take: device.Asked.ID, Digest: aDigest}} {
			require.Equal(t, deskSays{Error: errNotOfAnAssistant.Error()}, counter(host, ask))
		}
		require.Equal(t, deskSays{State: ApprovalApproved, Person: "v1:identity:user:" + string(ownersHandle)}, counter(host, deskIsAsked{Take: device.Asked.ID, Digest: aDigest}))
		require.Equal(t, deskSays{State: ApprovalEnded}, counter(host, deskIsAsked{Take: device.Asked.ID, Digest: aDigest}))
	}

	// The trail has each answer, and no id that opens a page. Nothing else in the
	// database has one either.
	db := instance.signIn.BunDB()
	var actions []string
	require.NoError(t, db.NewRaw(`SELECT payload->>'action' FROM "MemoryNodes" WHERE concept = 'v1:identity:auditEvent' AND payload->>'action' LIKE 'approval%'`).Scan(ctx, &actions))
	require.ElementsMatch(t, []string{"approval_given", "approval_given", "approval_refused", "approval_declined", "approval_refused", "approval_given", "approval_refused", "approval_given"}, actions)
	for _, id := range ids {
		var rows int
		require.NoError(t, db.NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE payload::text LIKE ?`, "%"+id+"%").Scan(ctx, &rows))
		require.Zero(t, rows, "a row holds the id of a request")
	}
}

// A SIGN-IN NODE DELETES WHAT ENDED THE DAY BEFORE AS IT STARTS, and none of its log
// says what opens a request.
func TestASignInNodeForgetsRequestsAndLogsNone(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME":              "memql",
		"MEMQL_DATABASE_DSN":              dbtest.EmptyDatabase(t, "the requests of a started sign-in node"),
		"MEMQL_DEPLOY_PROVIDER":           "docker-local",
		"MEMQL_IDENTITY_ENABLED":          "true",
		"MEMQL_IDENTITY_BASE_URL":         nodesIdentityOrigin,
		"MEMQL_IDENTITY_SIGNING_KEY_B64":  base64.StdEncoding.EncodeToString(seed),
		"MEMQL_IDENTITY_BRAND_NAME":       "Example Organization",
		"MEMQL_IDENTITY_BOOTSTRAP_DOMAIN": "test",
		"MEMQL_ASSISTANT_DOOR_URL":        helperDoor,
		"MEMQL_ASSISTANT_CLIENTS":         "[" + helperClient + "]",
	} {
		t.Setenv(name, value)
	}
	address := loopbackAddress(t)
	nodeEnv(t, "identity", address)
	first, log := startNodeLogging(t, ctx, "first sign-in", buildSignInNode)
	store := &identity.Store{Engine: first.engine, Logger: first.Logger}
	for _, name := range []string{"yesterdays", "todays"} {
		require.NoError(t, store.CreateApprovalRequest(standingWriter(), identity.ApprovalRequestRow{
			ID: "row-of-" + name, RequestHash: identity.HashSessionToken("opens-" + name), Says: lending().Says, Details: lending().Details,
			Digest: aDigest, Subject: "notices.noticeLend", ExpiresAt: time.Now().Add(identity.ApprovalRequestTTL),
		}))
	}

	world := outside{"identity.test": address}
	(&person{outside: world}).opens(t, nodesIdentityOrigin+"/approve?request=opens-todays", "A device")
	require.Equal(t, http.StatusNotFound, world.get(t, nodesIdentityOrigin+"/approve?request=opens-nothing").status)
	declining := identityhttp.DeclineRequest{Request: "opens-todays"}
	require.Equal(t, http.StatusOK, world.post(t, nodesIdentityOrigin+"/approve/decline", "", declining).status)
	require.Equal(t, http.StatusConflict, world.post(t, nodesIdentityOrigin+"/approve/decline", "", declining).status)
	require.NotEmpty(t, log.linesWith("approval_declined"))
	require.Empty(t, log.linesWith("opens-"), "the id of a request is on the log")
	require.Empty(t, log.linesWith("Ana's Mac"), "what a person was asked is on the log")

	// A row is as old as its createdAt, which nobody can change. So it is written again.
	db := first.BunDB()
	for _, statement := range []string{
		`INSERT INTO "MemoryNodes" (id, "createdAt", "createdBy", schema, payload, metadata, "type", concept, provenance)
			SELECT id, "createdAt" - interval '25 hours', "createdBy", schema, payload, metadata, "type", concept, provenance FROM "MemoryNodes" WHERE id LIKE '%row-of-yesterdays'`,
		`DELETE FROM "MemoryNodes" WHERE id LIKE '%row-of-yesterdays' AND "createdAt" > now() - interval '1 hour'`,
	} {
		_, err := db.ExecContext(ctx, statement)
		require.NoError(t, err)
	}
	kept := func() (ids []string) {
		t.Helper()
		require.NoError(t, db.NewRaw(`SELECT DISTINCT id FROM "MemoryNodes" WHERE concept = 'v1:identity:approvalRequest' ORDER BY id`).Scan(ctx, &ids))
		return ids
	}
	require.Len(t, kept(), 2)

	// A link that nobody read goes when the time of its request is over.
	t.Setenv(secret.EnvMasterKey, strings.Repeat("ab", 32))
	for request, ended := range map[string]time.Time{"unread": time.Now().Add(-identity.ApprovalServesAfter), "waiting": time.Now()} {
		require.NoError(t, store.LeaveApprovalLink(standingWriter(), &identity.ApprovalRequestRow{ID: request, ExpiresAt: ended}, identity.ApprovalLink{URL: "https://a.link"}))
	}
	links := func() (ids []string) {
		t.Helper()
		require.NoError(t, db.NewRaw(`SELECT id FROM "MemoryNodes" WHERE concept = 'v1:identity:approvalLink' ORDER BY id`).Scan(ctx, &ids))
		return ids
	}
	require.Len(t, links(), 2)

	nodeEnv(t, "identity", loopbackAddress(t))
	t.Setenv("MEMQL_NODE_ID", "fresh-identity-2")
	startNode(t, ctx, "second sign-in", buildSignInNode)
	require.Eventually(t, func() bool { return len(kept()) == 1 }, 30*time.Second, 100*time.Millisecond, "the request of the day before is still there")
	require.Contains(t, kept()[0], "row-of-todays")
	require.Eventually(t, func() bool { return len(links()) == 1 }, 30*time.Second, 100*time.Millisecond, "a link of a request that is over is still there")
	require.Contains(t, links()[0], "waiting")
}
