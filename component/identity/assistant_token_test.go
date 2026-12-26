package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/core/repowalk"
)

// assistant_token_test.go -- what an assistant's access token says, that one is
// never signed with a part missing, and who takes one. That nothing opens for it is
// in verifier, http, component/auth, component/grpc and app.

// helperConnection is one person's connection to the made-up assistant.
func helperConnection() AssistantIssueInput {
	return AssistantIssueInput{
		UserId: "v1:identity:user:u1", Email: "person@example.test", Name: "Example Person", Role: "admin",
		SessionId: "s1", RevocationEpoch: 3,
		Door: helperDoor, Assistant: "helper", Account: "a1", AccountName: "Example Organization",
	}
}

func TestAssistantTokenCarriesItsDoorLabelAndAccount(t *testing.T) {
	issuer := newBadgeTestIssuer(t)
	now := time.Now().UTC()

	tok, _, err := issuer.IssueAssistantAccessToken(helperConnection(), now)
	require.NoError(t, err)
	c, err := issuer.VerifyAccessToken(tok, now)
	require.NoError(t, err)

	require.Equal(t, "assistant", c.Class)
	require.Equal(t, helperDoor, c.Door)
	require.Equal(t, "helper", c.Assistant)
	require.Equal(t, "a1", c.Account)
	require.Equal(t, "Example Organization", c.AccountName)
	// The person it acts for, and the session that ends it.
	require.Equal(t, "v1:identity:user:u1", c.Subject)
	require.Equal(t, "person@example.test", c.Email)
	require.Equal(t, "Example Person", c.Name)
	require.Equal(t, "admin", c.Role)
	require.Equal(t, "s1", c.SessionId)
	require.Equal(t, int64(3), c.RevocationEpoch)

	require.False(t, c.IsPersonsOwnSession(), "an assistant's token is not its person's own session")
}

// Its lifetime, issuer and key are those of a person's own token minted at the
// same moment; its audience and its id are its own.
func TestAssistantTokenIsSignedAndExpiresLikeAPersons(t *testing.T) {
	issuer := newBadgeTestIssuer(t)
	now := time.Now().UTC()

	mine, minesEnd, err := issuer.IssueAccessToken(IssueInput{UserId: "v1:identity:user:u1", SessionId: "s1", Role: "admin"}, now)
	require.NoError(t, err)
	tok, ends, err := issuer.IssueAssistantAccessToken(helperConnection(), now)
	require.NoError(t, err)

	require.Equal(t, minesEnd, ends)
	person, err := issuer.VerifyAccessToken(mine, now)
	require.NoError(t, err)
	assistant, err := issuer.VerifyAccessToken(tok, now)
	require.NoError(t, err)
	require.Equal(t, person.Issuer, assistant.Issuer)
	require.Equal(t, jwt.ClaimStrings{"memql"}, person.Audience)
	require.Equal(t, jwt.ClaimStrings{"memql/assistant"}, assistant.Audience)
	require.Equal(t, person.IssuedAt, assistant.IssuedAt)
	require.Equal(t, person.NotBefore, assistant.NotBefore)
	require.Equal(t, person.ExpiresAt, assistant.ExpiresAt)
	require.NotEmpty(t, assistant.ID)
	require.NotEqual(t, person.ID, assistant.ID)

	_, err = issuer.VerifyAccessToken(tok, ends.Add(2*time.Minute))
	require.Error(t, err, "an expired token still verifies")
}

// WHOEVER ASKS FOR THE INSTANCE'S AUDIENCE REFUSES AN ASSISTANT, with no word of a
// class. The check of a node that knows no such class is written out here: the
// signature, the issuer, the audience and the times.
func TestAnAssistantTokenIsForAnAudienceOfItsOwn(t *testing.T) {
	issuer := newBadgeTestIssuer(t)
	now := time.Now().UTC()
	key := ed25519.PublicKey(issuer.keys.Current().Public)
	check := func(token string) error {
		_, err := jwt.Parse(token, func(*jwt.Token) (any, error) { return key, nil },
			jwt.WithIssuer(issuer.issuer), jwt.WithAudience("memql"), jwt.WithValidMethods([]string{"EdDSA"}),
			jwt.WithLeeway(30*time.Second), jwt.WithTimeFunc(func() time.Time { return now }))
		return err
	}

	mine, _, err := issuer.IssueAccessToken(IssueInput{UserId: "v1:identity:user:u1", SessionId: "s1", Role: "admin"}, now)
	require.NoError(t, err)
	require.Equal(t, []any{"memql"}, payload(t, mine)["aud"])
	require.NoError(t, check(mine))

	tok, _, err := issuer.IssueAssistantAccessToken(helperConnection(), now)
	require.NoError(t, err)
	require.Equal(t, []any{"memql/assistant"}, payload(t, tok)["aud"])
	require.ErrorIs(t, check(tok), jwt.ErrTokenInvalidAudience)
}

// CLASS AND AUDIENCE GO TOGETHER. The issuer signs no token in which they do
// not, so these are signed by hand with its own key.
func TestATokenIsForTheAudienceOfItsClass(t *testing.T) {
	issuer := newBadgeTestIssuer(t)
	now := time.Now().UTC()
	for _, class := range []string{"", ClassUser, ClassNode, ClassServiceAccount, ClassAppSession, ClassBadge, "a-class-nobody-defined", ClassAssistant, " assistant "} {
		for _, audience := range []jwt.ClaimStrings{{"memql"}, {"memql/assistant"}, {"memql", "memql/assistant"}, {"memql/assistant", "memql"}, {"elsewhere"}, {"elsewhere/assistant"}, {}} {
			claims := AccessTokenClaims{Class: class, SessionId: "s1", RegisteredClaims: jwt.RegisteredClaims{
				Issuer: issuer.issuer, Subject: "v1:identity:user:u1", Audience: audience, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
			}}
			tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
			tok.Header["kid"] = issuer.keys.Current().KID
			signed, err := tok.SignedString(issuer.keys.Current().Private)
			require.NoError(t, err)

			fits := "memql"
			if strings.TrimSpace(class) == ClassAssistant {
				fits = "memql/assistant"
			}
			got, err := issuer.VerifyAccessToken(signed, now)
			if slices.Equal(audience, []string{fits}) {
				require.NoError(t, err, "class %q for %q", class, audience)
				require.Equal(t, class, got.Class)
				require.NoError(t, CheckAudience(class, audience, "memql"))
				continue
			}
			require.Error(t, err, "class %q for %q", class, audience)
			require.Nil(t, got, "a refusal handed out claims")
			require.ErrorIs(t, CheckAudience(class, audience, "memql"), jwt.ErrTokenInvalidAudience, "class %q for %q", class, audience)
		}
	}
}

// The lifetime that is set while the instance runs wins, as for a person's own
// token.
func TestAssistantTokenLivesAsLongAsItIsTold(t *testing.T) {
	issuer := newBadgeTestIssuer(t)
	now := time.Now().UTC()
	in := helperConnection()
	in.TTLOverride = 7 * time.Minute

	tok, ends, err := issuer.IssueAssistantAccessToken(in, now)
	require.NoError(t, err)
	require.Equal(t, now.Add(7*time.Minute), ends)
	c, err := issuer.VerifyAccessToken(tok, now)
	require.NoError(t, err)
	require.Equal(t, 7*time.Minute, c.ExpiresAt.Sub(c.IssuedAt.Time))
}

// The call that signs a person's token takes a class, and takes nothing that
// says which connection a token is for. It signs none of an assistant's.
func TestAPersonsMintMakesNoAssistantToken(t *testing.T) {
	issuer := newBadgeTestIssuer(t)
	for _, class := range []string{"assistant", " assistant "} {
		tok, ends, err := issuer.IssueAccessToken(IssueInput{UserId: "v1:identity:user:u1", SessionId: "s1", Role: "admin", Class: class}, time.Now().UTC())
		require.Error(t, err)
		require.Empty(t, tok)
		require.True(t, ends.IsZero())
	}
}

func TestAssistantTokenNeedsEveryPart(t *testing.T) {
	issuer := newBadgeTestIssuer(t)
	now := time.Now().UTC()
	refused := func(t *testing.T, in AssistantIssueInput) {
		t.Helper()
		tok, ends, err := issuer.IssueAssistantAccessToken(in, now)
		require.Error(t, err)
		require.Empty(t, tok)
		require.True(t, ends.IsZero())
	}

	for part, set := range map[string]func(*AssistantIssueInput, string){
		"UserId":    func(in *AssistantIssueInput, v string) { in.UserId = v },
		"SessionId": func(in *AssistantIssueInput, v string) { in.SessionId = v },
		"Door":      func(in *AssistantIssueInput, v string) { in.Door = v },
		"Assistant": func(in *AssistantIssueInput, v string) { in.Assistant = v },
		"Account":   func(in *AssistantIssueInput, v string) { in.Account = v },
	} {
		for name, empty := range map[string]string{"missing": "", "blank": "  "} {
			t.Run(part+" "+name, func(t *testing.T) {
				in := helperConnection()
				set(&in, empty)
				refused(t, in)
			})
		}
	}

	t.Run("a test persona holds no credential", func(t *testing.T) {
		in := helperConnection()
		in.UserId = "v1:identity:user:" + auth.RoleTestUserPrefix + "p"
		refused(t, in)
	})

	t.Run("an account without a name is still an account", func(t *testing.T) {
		in := helperConnection()
		in.AccountName = ""
		tok, _, err := issuer.IssueAssistantAccessToken(in, now)
		require.NoError(t, err)
		require.NotContains(t, payload(t, tok), "account_name")
	})
}

// No other token names a connection, so the presence of one of these claims
// says what the class says.
func TestOnlyAnAssistantTokenNamesAConnection(t *testing.T) {
	issuer := newBadgeTestIssuer(t)
	now := time.Now().UTC()
	must := func(tok string, _ time.Time, err error) string {
		t.Helper()
		require.NoError(t, err)
		return tok
	}
	names := []string{"door", "assistant", "account", "account_name"}

	own := payload(t, must(issuer.IssueAssistantAccessToken(helperConnection(), now)))
	for _, name := range names {
		require.Contains(t, own, name)
	}

	labelled := ServiceAccountIssueInput{Subject: "v1:identity:user:u1", Label: "run-1"}
	for kind, tok := range map[string]string{
		"a person's":          must(issuer.IssueAccessToken(IssueInput{UserId: "v1:identity:user:u1", SessionId: "s1", Role: "admin"}, now)),
		"a service account's": must(issuer.IssueServiceAccountAccessToken(labelled, now)),
		"an app session's":    must(issuer.IssueAppSessionAccessToken(labelled, now)),
		"a badge's":           must(issuer.IssueBadgeGrantToken(BadgeGrantIssueInput{UserId: "v1:identity:user:u1", RoleCeiling: "writer"}, now)),
		"a node's":            must(issuer.IssueNodeAccessToken(NodeIssueInput{IdentityId: "v1:identity:identity:n1", NodeId: "bff-1", NodeType: "bff"}, now)),
	} {
		claims := payload(t, tok)
		for _, name := range names {
			require.NotContains(t, claims, name, "%s token", kind)
		}
	}
}

// WHOEVER TAKES A TOKEN IS NAMED HERE. An assistant's is as well signed as any other,
// and its digest finds a session that stands, so each of these functions has an answer
// for one. Whoever asks them refuses an assistant's by itself, or is the door.
// VerifyBearer is not among them: it takes none.
//
// app asks everything the nodes serve with one (assistant_sweep_db_test.go). A request
// does not find out all of it: a route may look at something else first, a package may
// mount routes of its own, and a node may listen at one more address. What takes a
// token there asks one of these functions, and is found here.
func TestWhoeverTakesATokenIsNamed(t *testing.T) {
	const signOut, refresh = "component/identity/http/logout.go handleLogout", "component/identity/refresh/rotate.go Rotate"
	named := map[string][]string{
		// Any token this instance signed.
		"VerifyAccessToken": {"app/cluster.go VerifyBearer", "component/identity/http/request_checks.go requireBearer", "component/identity/pat/verifier.go verifyJWT"},
		// An assistant's and no other: at the door, and on the line behind it.
		"VerifyAssistant": {"component/grpc/assistant_stream_interceptor.go admitAssistant", "component/identity/verifier/middleware.go assistantDoor"},
		// The session a token belongs to, by the token's digest.
		"LookupAuthSessionByTokenHash":                {signOut},
		"LookupAuthSessionByRefreshTokenHash":         {signOut, refresh},
		"LookupAuthSessionByPreviousRefreshTokenHash": {signOut, refresh},
	}
	found := map[string][]string{}
	const repository = "../.."
	require.NoError(t, filepath.WalkDir(repository, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir() && repowalk.SkipDir(entry.Name()):
			return filepath.SkipDir
		case !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go"):
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			where := strings.TrimPrefix(filepath.ToSlash(path), repository+"/")
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where += " " + fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if asks, ok := n.(*ast.SelectorExpr); ok && named[asks.Sel.Name] != nil {
					found[asks.Sel.Name] = append(found[asks.Sel.Name], where)
				}
				return true
			})
		}
		return nil
	}))
	require.Equal(t, named, found, "see that a new one refuses an assistant's token by itself, then name it")
}

// payload reads a token's claims as they are written on the wire.
func payload(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(raw, &claims))
	return claims
}
