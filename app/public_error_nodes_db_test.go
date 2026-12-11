package app

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/core/id"
	"github.com/MemQL/Engine/core/publicerror"
	"github.com/MemQL/Engine/sdk/go/client"
)

// A REFUSED WRITE THROUGH STARTED NODES IS ANSWERED WITH A CODE, THE FIXED
// MESSAGE AND A REFERENCE, AND THE API NODE'S LOG HOLDS WHAT WENT WRONG ON ONE
// LINE UNDER THAT REFERENCE.
//
// The sign-in node and the API node start from the engine alone on a brand-new
// database, as in TestTheSignInAndAPINodesStartFromTheEngineAloneOnAFreshDatabase.
// A person whose role is reader, signed in with a session of the sign-in node's
// and a token its key signed, asks the API node through the SDK to create an
// account. The data plane refuses the write: the caller learns it was
// PermissionDenied, and the reference a person quotes to whoever runs the node,
// and nothing about roles or capabilities. The account is not there afterwards.
// On the API node's log, the reference names exactly one line, and that line
// says why.
func TestARefusedWriteThroughStartedNodesIsAnsweredWithAReference(t *testing.T) {
	keepProcessState(t)
	dsn := dbtest.EmptyDatabase(t, "a refused write through started nodes")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	for name, value := range map[string]string{
		"MEMQL_SERVICE_NAME":              "memql",
		"MEMQL_DATABASE_DSN":              dsn,
		"MEMQL_DEPLOY_PROVIDER":           "docker-local",
		"MEMQL_IDENTITY_ENABLED":          "true",
		"MEMQL_IDENTITY_BASE_URL":         nodesIdentityOrigin,
		"MEMQL_IDENTITY_SIGNING_KEY_B64":  base64.StdEncoding.EncodeToString(seed),
		"MEMQL_IDENTITY_BRAND_NAME":       "Example Organization",
		"MEMQL_IDENTITY_BOOTSTRAP_DOMAIN": "test",
	} {
		t.Setenv(name, value)
	}

	signInHTTP := loopbackAddress(t)
	nodeEnv(t, "identity", signInHTTP)
	signIn := startNode(t, ctx, "sign-in", buildSignInNode)

	nodeEnv(t, "bff", loopbackAddress(t))
	t.Setenv("MEMQL_IDENTITY_VERIFIER_BASE_URL", "http://"+signInHTTP)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER", nodesIdentityOrigin)
	t.Setenv("MEMQL_IDENTITY_VERIFIER_AUDIENCE", "memql")
	api, apiLog := startNodeLogging(t, ctx, "API", buildAPINode)
	apiStream := os.Getenv("MEMQL_GRPC_ADDRESS")
	for _, node := range []*App{signIn, api} {
		require.NoError(t, node.engine.ReloadCapabilityCatalog(ctx))
	}

	// A reader, and a session of theirs with a token the sign-in node signed,
	// as identity writes and mints them.
	store := &identity.Store{Engine: signIn.engine, Logger: signIn.Logger, DirectDB: func() *sql.DB {
		if db := signIn.directDBGetter()(); db != nil {
			return db.DB
		}
		return nil
	}}
	writer := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
	user := "v1:identity:user:" + id.NewShortId()
	require.NoError(t, store.CreateUserOnFirstLogin(writer, user, "Reader", "reader-"+id.NewShortId()+"@example.test", "reader", false, identity.UserProfileSeed{}))
	row, err := store.LookupUserById(ctx, user)
	require.NoError(t, err)
	require.NotNil(t, row)
	require.Equal(t, "reader", row.Role)
	sid, err := identity.NewRandomId("")
	require.NoError(t, err)
	token, _, err := signIn.identityService.Issuer().IssueAccessToken(identity.IssueInput{
		UserId: user, SessionId: sid, Email: row.PrimaryEmail, Name: row.DisplayName,
		Role: row.Role, RevocationEpoch: row.RevocationEpoch,
	}, time.Now().UTC())
	require.NoError(t, err)
	system := identity.ContextWithSystemActor(context.Background())
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	require.NoError(t, store.CreateAuthSession(system, sid, user, identity.HashSessionToken(token), "bff_exchange", user, "", "test", expires))
	require.NoError(t, store.RotateAuthSession(system, sid, identity.HashSessionToken("refresh-"+sid), "", expires))

	conn, err := client.Connect(ctx, client.ConnectConfig{Endpoint: apiStream, Token: token, Logger: api.Logger})
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	queries := client.NewQueryClient(conn.Dispatcher())

	// The reader may read: the stream is theirs, and the refusal below is
	// the write's alone.
	who, err := queries.CurrentUser(ctx, client.CurrentUserArgs{})
	require.NoError(t, err)
	require.Len(t, who.Rows(), 1)
	require.Equal(t, "reader", who.Rows()[0]["role"])

	// This annotated read reaches the DSL capability gate separately from
	// the data-plane write refusal below.
	t.Run("missing DSL capability", func(t *testing.T) {
		_, err := queries.PatIdentitiesForUser(ctx, client.PatIdentitiesForUserArgs{UserId: user})
		var refused *client.QueryError
		require.ErrorAs(t, err, &refused)
		require.Equal(t, "PermissionDenied", refused.Code)
		require.Equal(t, "capability_not_held", refused.ProtocolCode)
		require.Equal(t, publicerror.Message, refused.Message)
		require.True(t, publicerror.IsRef(refused.Reference))
		require.NotContains(t, err.Error(), "reader")
		require.NotContains(t, err.Error(), "principal")
		lines := apiLog.linesWith(refused.Reference)
		require.Len(t, lines, 1)
		for _, diagnosis := range []string{"capability_not_held", "patIdentitiesForUser", "update on principal", "reader"} {
			require.Contains(t, lines[0], diagnosis)
		}
	})

	account := "refused-" + id.NewShortId()
	_, err = queries.CreateAccount(ctx, client.CreateAccountArgs{AccountId: account, Name: "Refused"})
	var refused *client.QueryError
	require.True(t, errors.As(err, &refused), "%T %v is not a *client.QueryError", err, err)
	require.Equal(t, "PermissionDenied", refused.Code)
	require.Empty(t, refused.ProtocolCode, "the data plane's refusal has no protocol code")
	require.Equal(t, publicerror.Message, refused.Message)
	require.Regexp(t, regexp.MustCompile(`^ERR-[0-9a-f]{32}$`), refused.Reference)
	for _, detail := range []string{"reader", "capability", "data plane"} {
		require.NotContains(t, err.Error(), detail, "the answer says what went wrong")
	}

	// Nothing changed.
	db := api.directDBGetter()()
	require.NotNil(t, db)
	var stored int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM "MemoryNodes" WHERE id = ?`, "v1:identity:account:"+account).Scan(&stored))
	require.Zero(t, stored, "a refused write reached the table")

	// The API node's log: one line under the reference, and it says why.
	lines := apiLog.linesWith(refused.Reference)
	require.Len(t, lines, 1, "the API node's log under %s:\n%s", refused.Reference, apiLog.tail(40))
	line := lines[0]
	for _, want := range []string{`msg="public error"`, "level=INFO", "failure_kind=refusal", "grpc_code=PermissionDenied",
		`role \"reader\" holds no create capability on the data plane`} {
		require.True(t, strings.Contains(line, want), "the line under the reference does not hold %q: %s", want, line)
	}
}
