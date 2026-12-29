package identity_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database/dbtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/badge"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/pat"
	"github.com/MemQL/Engine/component/identity/recoverykey"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

// before_a_sign_in_db_test.go -- what is looked up to find out who is calling.
//
// A link, a code, a key, a passkey and a token are each presented by somebody
// who is not signed in yet, so there is no person whose rows the lookup could
// be held to. A kind that hid the row would answer "no such link" to whoever
// holds a good one, and nothing would say why. So each is written by the server
// and looked up by a call that carries nobody, over a real engine and real rows.

func TestWhatASignInPresentsIsFoundWhileNobodyIsSignedIn(t *testing.T) {
	engine, db := signInEngine(t)
	store := &identity.Store{Engine: engine, Logger: engine.Logger, DirectDB: func() *sql.DB { return db.DB }}
	mark := id.NewShortId()
	t.Cleanup(func() {
		_, err := db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id LIKE ?`, "%"+mark+"%")
		require.NoError(t, err)
	})

	server := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
	nobody := auth.ContextWithClientOrigin(context.Background())
	var (
		person = "v1:identity:user:person-" + mark
		email  = "person-" + mark + "@example.test"
		client = "client-" + mark
		later  = time.Now().Add(time.Hour).UTC()
		until  = later.Format(time.RFC3339Nano)
		origin = "https://" + mark + ".example"
		badges = &badge.Store{Engine: engine}
		codes  = &devicecode.Store{Engine: engine}
		links  = &enrolment.Store{Engine: engine}
		tokens = &pat.Store{Engine: engine}
		keys   = &recoverykey.Store{Engine: engine}
		passes = &webauthn.Store{Engine: engine}
	)
	// of is a name that no other row has, and hash what is stored of a secret.
	of := func(what string) string { return what + "-" + mark }
	hash := func(what string) string { return identity.HashSessionToken(of(what)) }
	require.NoError(t, authtest.FromBefore(func() error {
		return store.CreateUserOnFirstLogin(server, person, "Person", email, "reader", false, identity.UserProfileSeed{})
	}))

	for _, tc := range []struct {
		what  string
		write func() error
		find  map[string]func() (bool, error)
	}{
		{"a person", func() error { return nil }, map[string]func() (bool, error){
			"by email": func() (bool, error) { return found(store.LookupUserByEmail(nobody, email)) },
			"by id":    func() (bool, error) { return found(store.LookupUserById(nobody, person)) },
		}},
		{"a sign-in link", func() error {
			return store.CreateMagicLinkRequest(server, of("link"), email, hash("link"), until, "", "", "", "", "")
		}, map[string]func() (bool, error){
			"by its hash": func() (bool, error) { return found(store.LookupMagicLinkByTokenHash(nobody, hash("link"))) },
			"by id":       func() (bool, error) { return found(store.LookupMagicLinkById(nobody, of("link"))) },
		}},
		{"a client", func() error {
			if err := store.CreateOAuthClient(server, client, "Client", []string{origin + "/callback"}, "authorization_code", "code", "none", until); err != nil {
				return err
			}
			return store.SetOAuthClientCORSOrigins(server, client, []string{origin})
		}, map[string]func() (bool, error){
			"by its id": func() (bool, error) { return found(store.LookupOAuthClientByClientId(nobody, client)) },
			"by the origin granted to it": func() (bool, error) {
				granted, err := store.GrantedCORSOrigins(nobody)
				return slices.Contains(granted, origin), err
			},
		}},
		{"an authorization code", func() error {
			return store.CreateAuthCode(server, of("code"), hash("code"), client, origin+"/callback", "", "challenge", "S256", person, of("link-identity"), "", until)
		}, map[string]func() (bool, error){
			"by its hash": func() (bool, error) { return found(store.LookupAuthCodeByCodeHash(nobody, hash("code"))) },
		}},
		{"an invitation", func() error {
			return write(server, engine, "createUserInvitation", map[string]any{
				"invitationId": of("invitation"), "email": of("invited") + "@example.test", "tokenHash": hash("invitation"), "expiresAt": until,
				"inviterId": person, "inviterName": "Person", "role": "reader", "groupIds": []string{}, "accountId": "self",
			})
		}, map[string]func() (bool, error){
			"by its hash": func() (bool, error) {
				return found(store.LookupInvitationByTokenHash(nobody, hash("invitation")))
			},
			"by id": func() (bool, error) {
				return found(store.LookupInvitationById(nobody, "v1:identity:invitation:"+of("invitation")))
			},
		}},
		{"a personal access token", func() error {
			return tokens.Create(server, of("pat"), person, "token", hash("pat"))
		}, map[string]func() (bool, error){
			"by its hash": func() (bool, error) { return found(tokens.LookupByKeyHash(nobody, hash("pat"))) },
			"by id":       func() (bool, error) { return found(tokens.LookupById(nobody, of("pat"))) },
		}},
		{"a badge", func() error {
			return badges.Create(server, of("badge"), person, "badge", hash("badge"), person)
		}, map[string]func() (bool, error){
			"by its hash": func() (bool, error) { return found(badges.LookupByKeyHash(nobody, hash("badge"))) },
		}},
		{"a passkey", func() error {
			return passes.Create(server, of("passkey"), person, "passkey", &webauthn.RegisteredCredential{CredentialId: of("credential"), PublicKey: "a2V5"}, person)
		}, map[string]func() (bool, error){
			"by its credential": func() (bool, error) { return found(passes.LookupByCredentialId(nobody, of("credential"))) },
		}},
		// This one goes into the table as it is: `credentials` describes no "oidc"
		// form, so the store's own write is refused by the kind's schema.
		{"a provider's word for a person", func() error {
			payload, err := json.Marshal(map[string]any{
				"userId": person, "identityType": "oidc", "label": "provider", "active": true,
				"credentials": map[string]any{"issuer": "https://provider.example", "subject": of("subject"), "email": email},
			})
			if err != nil {
				return err
			}
			_, err = db.NewInsert().Model(&concept.MemoryNode{
				ID: "v1:identity:identity:" + of("oidc"), Concept: "v1:identity:identity", Type: concept.NodeTypeObject,
				CreatedAt: time.Now().UTC(), CreatedBy: "test", Schema: []byte(`{}`), Payload: payload,
			}).Exec(context.Background())
			return err
		}, map[string]func() (bool, error){
			"by its subject": func() (bool, error) {
				return found(store.LookupOidcLink(nobody, "https://provider.example", of("subject")))
			},
		}},
		{"a recovery key", func() error {
			return keys.Create(server, of("recovery"), person, hash("recovery"), "system", "", "")
		}, map[string]func() (bool, error){
			"by its hash": func() (bool, error) { return found(keys.LookupByHash(nobody, hash("recovery"))) },
			"by whose it is": func() (bool, error) {
				active, err := keys.ActiveForUser(nobody, person)
				return len(active) == 1, err
			},
		}},
		{"an enrolment link", func() error {
			return links.Create(server, of("enrolment"), person, hash("enrolment"), person, later, "")
		}, map[string]func() (bool, error){
			"by its hash": func() (bool, error) { return found(links.LookupByHash(nobody, hash("enrolment"))) },
		}},
		{"a device's code", func() error {
			return codes.Create(server, devicecode.CreateInput{Id: of("device"), ClientId: client, DeviceCodeHash: hash("device"), UserCodeHash: hash("typed"), ExpiresAt: later})
		}, map[string]func() (bool, error){
			"by the device's hash": func() (bool, error) { return found(codes.LookupByDeviceCodeHash(nobody, hash("device"))) },
			"by what is typed":     func() (bool, error) { return found(codes.LookupByUserCodeHash(nobody, hash("typed"))) },
		}},
		{"a node", func() error {
			return store.CreateNodeTokenIdentity(server, of("node-token"), person, of("node"), "node", hash("node"), "system", until, "", "")
		}, map[string]func() (bool, error){
			"by its binding": func() (bool, error) {
				return found(store.LookupNodeTokenIdentityByBinding(nobody, identity.NodeTokenBinding{NodeType: "node", NodeId: of("node")}))
			},
		}},
		{"a session", func() error {
			if err := store.CreateAuthSession(server, of("session"), person, hash("access"), "bff_exchange", person, "", "", until); err != nil {
				return err
			}
			if err := store.RotateAuthSession(server, of("session"), hash("first refresh"), "", until); err != nil {
				return err
			}
			return store.RotateAuthSession(server, of("session"), hash("second refresh"), hash("first refresh"), until)
		}, map[string]func() (bool, error){
			"by its first token": func() (bool, error) { return found(store.LookupAuthSessionByTokenHash(nobody, hash("access"))) },
			"by its refresh token": func() (bool, error) {
				return found(store.LookupAuthSessionByRefreshTokenHash(nobody, hash("second refresh")))
			},
			"by the refresh token before": func() (bool, error) {
				return found(store.LookupAuthSessionByPreviousRefreshTokenHash(nobody, hash("first refresh")))
			},
			"by id": func() (bool, error) { return found(store.LookupAuthSessionById(nobody, of("session"))) },
		}},
		// The pages on which a person approves an assistant and ends its
		// connections start no session, so whoever they are for is not signed in
		// there either.
		{"a ticket of an assistant's page", func() error {
			return store.CreateConnectTicket(server, identity.ConnectTicketRow{ID: of("ticket"), TicketHash: hash("ticket"), Purpose: "connect",
				ClientId: client, RedirectURI: origin + "/callback", CodeChallenge: "challenge", CodeChallengeMethod: "S256", Resource: origin + "/mcp",
				UserId: person, IdentityId: of("passkey"), ExpiresAt: later})
		}, map[string]func() (bool, error){
			"by its hash": func() (bool, error) { return found(store.LookupConnectTicket(nobody, hash("ticket"))) },
			// A write names somebody, and for a page that is the service itself.
			"by id, when it is used": func() (bool, error) {
				err := store.ConsumeConnectTicket(identity.ContextWithSystemCredentialActor(nobody), of("ticket"))
				return err == nil, err
			},
		}},
		// So does the page on which a person approves something. A request is found by
		// whoever has its id, and by the touch that answers it.
		{"a request that waits for an approval", func() error {
			return store.CreateApprovalRequest(server, identity.ApprovalRequestRow{ID: of("request"), RequestHash: hash("request"), Says: "Lend the Mac",
				Digest: hash("what is to be done"), Subject: "notices.noticeAnswer", ExpiresAt: later})
		}, map[string]func() (bool, error){
			"by the hash of its id": func() (bool, error) { return found(store.LookupApprovalRequest(nobody, hash("request"))) },
			"by its row":            func() (bool, error) { return found(store.LookupApprovalRequestById(nobody, of("request"))) },
		}},
		{"a connection of an assistant", func() error {
			_, err := store.CreateAssistantSession(server, 1, identity.NewAuthSession{SessionId: of("connection"), Subject: person, UserId: person,
				TokenHash: hash("its access"), RefreshTokenHash: hash("its refresh"), ClientId: client, Assistant: "helper", Account: of("account"),
				Resource: origin + "/mcp", ExpiresAt: until})
			return err
		}, map[string]func() (bool, error){
			"among its person's": func() (bool, error) {
				rows, err := store.ListAssistantSessions(nobody, person)
				return len(rows) == 1, err
			},
		}},
		// A refresh token that was given out before and is presented again. The
		// row that knows it is about the person it was given to, and whoever
		// presents it is not signed in as them.
		{"a refresh token that was used before", func() error {
			return (&identity.ActivitySink{Engine: engine}).WriteAuditEvent(server, identity.AuditEvent{
				OccurredAt: time.Now(), Stream: identity.StreamActivity, Action: "session_refreshed", Outcome: identity.AuditOutcomeSuccess,
				ActorUserId: person, TargetType: "session", TargetId: of("session"), RetiredHash: hash("used"),
			})
		}, map[string]func() (bool, error){
			"by its hash": func() (bool, error) { return found(store.AuthActivityByRetiredHash(nobody, hash("used"))) },
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			require.NoError(t, tc.write())
			for how, find := range tc.find {
				ok, err := find()
				require.NoError(t, err, how)
				require.True(t, ok, "%s is not found %s", tc.what, how)
			}
		})
	}
	// The activity row's id is the sink's own, so it does not carry the mark.
	_, err := db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept = 'v1:identity:authActivity' AND payload->>'retiredTokenHash' = ?`, hash("used"))
	require.NoError(t, err)
}

func found[T any](row *T, err error) (bool, error) { return row != nil, err }

// write sends one mutation the way a store does.
func write(ctx context.Context, engine *memqlengine.MemQLEngine, mutation string, args map[string]any) error {
	call := "mutation " + mutation + "("
	for name, value := range args {
		encoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if call[len(call)-1] != '(' {
			call += ", "
		}
		call += fmt.Sprintf("%s: %s", name, encoded)
	}
	_, err := engine.Execute(ctx, call+")")
	return err
}

// signInEngine is an engine over the shipped declarations and the lane's database.
func signInEngine(t *testing.T) (*memqlengine.MemQLEngine, *bun.DB) {
	t.Helper()
	dsn := dbtest.DSN()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn))), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	ping, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ping); err != nil {
		dbtest.Unreachable(t, "what is looked up before a sign-in", dsn, err)
	}
	_, err := memqlengine.LoadUnifiedConcepts(nil)
	require.NoError(t, err)
	engine, err := memqlengine.New(db)
	require.NoError(t, err)
	engine.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	require.NoError(t, engine.Init(concept.DefaultRegistry()))
	return engine, db
}
