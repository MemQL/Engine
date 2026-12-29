package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/badge"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/enrolment"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/identity/invitation"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/oidc"
	"github.com/MemQL/Engine/component/identity/pat"
	"github.com/MemQL/Engine/component/identity/recoverykey"
	"github.com/MemQL/Engine/component/identity/refresh"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// WHOM A SECRET SIGNS IN, AND WHO SAYS SO.
//
// A secret signs in the person whom the record with its digest names. Whoever writes
// that record says who somebody is, so the server writes it, and a person does for a
// personal access token of their own. It is asked here of each secret that secrets has: a
// person of each role puts the record to the node over both routes, in somebody else's
// name, and the digest into a record that somebody else has. All of it is refused, and
// the secret signs nobody in. Then the record is made the way it is meant to be, and the
// same secret signs its person in. Nobody else reads its digest or ends it.

const (
	signInKind     = "v1:identity:identity"
	sessionKind    = "v1:identity:authSession"
	codeKind       = "v1:identity:authCode"
	enrolmentKind  = "v1:identity:enrolmentToken"
	mailedKind     = "v1:identity:magicLinkRequest"
	deviceKind     = "v1:identity:deviceCode"
	invitationKind = "v1:identity:invitation"

	interfaceOrigin = "https://interface.test" // where a browser signs in by email from
	directoryIssuer = "https://directory.test"
)

// aSecret is one thing that somebody signs in with, or comes in with for the first time.
type aSecret struct {
	name, kind string
	// has gives its person another of the same sort, which the statements change.
	has func(t *testing.T)
	// puts are statements that would have it sign in this person, in a record of
	// this id.
	puts func(id, person string) []string
	// theirOwn is a record that its person writes, and nobody else.
	theirOwn bool
	// makes writes the record the way it is meant to be, in its person's name.
	makes func(t *testing.T, id string)
	// ends are statements that would end what was made, or have it fail.
	ends func(id string) []string
	// opens presents the secret where it counts, and gives whom the node takes its
	// bearer for then. Nobody is "".
	opens func(t *testing.T) string
	// digest is what the record holds of it.
	digest string
	// invites is the address of whoever comes in with it, where that is somebody new.
	invites string
	// spent says that whoever presents it uses it up, whatever comes of it.
	spent bool
}

// signInRoutes serves the sign-in node's routes over this node's store, with the
// keys that this node checks a token against. The directory says who may come in.
func (n *ruleNode) signInRoutes(t *testing.T) (*identityhttp.Server, string) {
	t.Helper()
	cfg := identity.Config{Enabled: true, BaseURL: nodesIdentityOrigin, JWTAudience: "memql", CORSAllowedOrigins: []string{interfaceOrigin},
		RegistrationMode:  identity.RegistrationModeDirectory,
		RegisteredClients: []identity.RegisteredClient{{ClientId: "example-client", RedirectURIs: []string{nodesRedirectURI}}}}
	server := &identityhttp.Server{
		Cfg: cfg, Store: n.store, Issuer: n.cluster.issuer, Logger: n.app.Logger, ChallengeBackend: webauthn.NewMemoryChallengeBackend(),
		Rotator:       &refresh.Rotator{Cfg: cfg, Store: n.store, Issuer: n.cluster.issuer, Logger: n.app.Logger},
		DeviceCodes:   &devicecode.Store{Engine: n.app.engine},
		BrowserOrigin: interfaceOrigin, BrowserIssuer: &magiclink.Issuer{Sender: struct{ magiclink.Sender }{}}, // it mails nothing here
		MLVerifier: &magiclink.Verifier{Cfg: cfg, Store: n.store}, Abuse: &abuse.Middleware{},
	}
	routes := http.NewServeMux()
	server.Mount(routes)
	served := httptest.NewServer(routes)
	t.Cleanup(served.Close)
	return server, strings.TrimPrefix(served.URL, "http://")
}

// vouchedFor is whom the node signs in when the directory says this of somebody.
func (n *ruleNode) vouchedFor(t *testing.T, server *identityhttp.Server, says oidc.Claims) string {
	t.Helper()
	system := identity.ContextWithSystemCredentialActor(context.Background())
	decision := oidc.DecideLink(says, server.DefaultOIDCLookup(system, says))
	if decision.Action == oidc.LinkRefuse {
		return ""
	}
	answer := httptest.NewRecorder()
	if err := server.DefaultOIDCSignIn(answer, httptest.NewRequest(http.MethodGet, "/", nil).WithContext(system), says, decision); err != nil {
		return ""
	}
	return n.withItsCookies(t, answer.Result())
}

// withItsCookies is whom the cookies of an answer sign in.
func (n *ruleNode) withItsCookies(t *testing.T, answer *http.Response) string {
	t.Helper()
	for _, cookie := range answer.Cookies() {
		if cookie.Name == "memql_admin" {
			return n.takesFor(t, cookie.Value)
		}
	}
	return ""
}

// secrets are all of them, each made for this person, and an invitation that this person
// sends to an address. The recovery key comes last: whoever uses it ends all the others.
func (n *ruleNode) secrets(t *testing.T, whose *rulePerson, invites string) []aSecret {
	t.Helper()
	server, door := n.signInRoutes(t)
	tomorrow, aDayLater := n.signInRoutes(t)
	tomorrow.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	system := identity.ContextWithSystemCredentialActor(context.Background())
	inAnHour := time.Now().UTC().Add(time.Hour)
	soon := inAnHour.Format(time.RFC3339)

	// signsIn is whom the node takes the token for that a route answers with.
	signsIn := func(t *testing.T, status int, body []byte) string {
		t.Helper()
		var given struct {
			AccessToken string `json:"access_token"`
			Badge       string `json:"accessToken"`
		}
		_ = json.Unmarshal(body, &given)
		if status != http.StatusOK {
			return ""
		}
		return n.takesFor(t, given.AccessToken+given.Badge)
	}
	// credential is a statement that names no mutation, for one of the kind that
	// holds what people sign in with.
	credential := func(id, person, identityType string, holds map[string]any) string {
		return bareInsert(t, signInKind, id, map[string]any{"userId": person, "identityType": identityType, "label": "chosen", "active": true, "credentials": holds})
	}
	change := func(id string, fields map[string]any) string {
		return rendered("mutation", "updateIdentity", map[string]any{"identityId": id, "payload": fields})
	}
	const kept = signInKind + ":kept-"

	const verifier = "a-code-verifier-the-program-chose-of-forty-three-letters"
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	// exchanges is whom the token route signs in for what a form says.
	exchanges := func(t *testing.T, form url.Values) string {
		t.Helper()
		form.Set("client_id", "example-client")
		req, err := http.NewRequest(http.MethodPost, "http://"+door+"/oauth/token", strings.NewReader(form.Encode()))
		require.NoError(t, err)
		asBehindTheProxy(req)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		status, body := sendToNode(t, req)
		return signsIn(t, status, body)
	}
	redeems := func(t *testing.T, code string) string {
		t.Helper()
		return exchanges(t, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {nodesRedirectURI}, "code_verifier": {verifier}})
	}
	// comesIn is whom a passkey signs in.
	comesIn := func(t *testing.T, key *nodesPasskey, user string) string {
		t.Helper()
		status, body := postToNode(t, door, "/auth/webauthn/login/begin", "", identityhttp.WebAuthnLoginBeginRequest{ClientId: "example-client",
			RedirectURI: nodesRedirectURI, CodeChallenge: challenge, CodeChallengeMethod: "S256"})
		require.Equal(t, http.StatusOK, status, "%s", body)
		var begun identityhttp.WebAuthnLoginBeginResponse
		require.NoError(t, json.Unmarshal(body, &begun))
		status, body = postToNode(t, door, "/auth/webauthn/login/finish", "", identityhttp.WebAuthnLoginFinishRequest{ChallengeId: begun.ChallengeId,
			Credential: key.assert(t, begun.RequestOptions.Response.Challenge.String(), user)})
		if status != http.StatusOK {
			return ""
		}
		var ended identityhttp.WebAuthnLoginFinishResponse
		require.NoError(t, json.Unmarshal(body, &ended))
		back, err := url.Parse(ended.RedirectTo)
		require.NoError(t, err)
		return redeems(t, back.Query().Get("code"))
	}
	// enrols is whom a passkey signs in that is registered at a node with what is presented here.
	enrols := func(t *testing.T, node, presented string) string {
		t.Helper()
		status, body := postToNode(t, node, "/auth/webauthn/register/begin", presented, map[string]string{})
		if status != http.StatusOK {
			return ""
		}
		var begun identityhttp.WebAuthnRegisterBeginResponse
		require.NoError(t, json.Unmarshal(body, &begun))
		user, err := base64.RawURLEncoding.DecodeString(fmt.Sprint(begun.CreationOptions.Response.User.ID))
		require.NoError(t, err)
		key := newNodesPasskey(t)
		status, _ = postToNode(t, node, "/auth/webauthn/register/finish", presented, identityhttp.WebAuthnRegisterFinishRequest{ChallengeId: begun.ChallengeId,
			Credential: key.create(t, begun.CreationOptions.Response.Challenge.String())})
		if status != http.StatusOK {
			return ""
		}
		return comesIn(t, key, string(user))
	}

	// The refresh token of a session.
	const token = "a-refresh-token-the-program-chose"
	session := aSecret{name: "a session's refresh token", kind: sessionKind, digest: refresh.HashRefreshToken(token),
		puts: func(id, person string) []string {
			rotated := map[string]any{"newRefreshTokenHash": refresh.HashRefreshToken(token), "previousRefreshTokenHash": "", "newExpiresAt": soon}
			return []string{
				rendered("mutation", "createAuthSession", map[string]any{"sessionId": id, "subject": person, "userId": person,
					"tokenHash": aHash, "source": "bff_exchange", "expiresAt": soon}),
				rendered("mutation", "rotateAuthSession", with(rotated, "sessionId", id)),
				rendered("mutation", "rotateAuthSession", with(rotated, "sessionId", whose.sid)),
				bareInsert(t, sessionKind, id, map[string]any{"subject": person, "userId": person, "tokenHash": aHash,
					"refreshTokenHash": refresh.HashRefreshToken(token), "source": "bff_exchange", "expiresAt": soon}),
			}
		},
		makes: func(t *testing.T, id string) {
			require.NoError(t, n.store.CreateAuthSession(system, id, whose.user, aHash, "bff_exchange", whose.user, "", "test", soon))
			require.NoError(t, n.store.RotateAuthSession(system, id, refresh.HashRefreshToken(token), "", soon))
		},
		ends: func(id string) []string {
			return []string{
				rendered("mutation", "revokeAuthSession", map[string]any{"sessionId": id, "revokedReason": "admin"}),
				rendered("mutation", "rotateAuthSession", map[string]any{"sessionId": id, "newRefreshTokenHash": aHash, "previousRefreshTokenHash": "", "newExpiresAt": soon}),
			}
		},
	}
	presented := token
	session.opens = func(t *testing.T) string {
		status, body := postToNode(t, door, "/auth/refresh", "", map[string]any{"refresh_token": presented})
		var next struct {
			RefreshToken string `json:"refresh_token"`
		}
		if _ = json.Unmarshal(body, &next); next.RefreshToken != "" {
			presented = next.RefreshToken // the route gives a new one each time
		}
		return signsIn(t, status, body)
	}

	// The code a sign-in ends in, which a program exchanges for a session.
	const code = "a-code-the-program-chose"
	inTheCode := func(person string) map[string]any {
		return map[string]any{"codeHash": magiclink.HashAuthCode(code), "clientId": "example-client", "redirectURI": nodesRedirectURI, "state": "",
			"codeChallenge": challenge, "codeChallengeMethod": "S256",
			"userId": person, "identityId": "chosen", "magicLinkRequestId": "chosen", "expiresAt": soon}
	}

	// A personal access token.
	personal, personalHash, err := pat.Mint()
	require.NoError(t, err)
	tokens := &pat.Verifier{Store: &pat.Store{Engine: n.app.engine}, Users: &patUserLookup{store: n.store}}

	// A passkey, whose record holds the public half of its key.
	passkeys := &webauthn.Store{Engine: n.app.engine}
	passkey := newNodesPasskey(t)
	registered := passkey.registered(t)
	inThePasskey := map[string]any{"credentialId": registered.CredentialId, "publicKey": registered.PublicKey, "signCount": 0, "aaguid": "",
		"transports": registered.Transports, "backupEligible": true, "backupState": true, "registeredBy": "chosen"}

	// A badge, which a shared station exchanges for a token of its person.
	const number = "4711"
	badges := &badge.Store{Engine: n.app.engine}

	// A recovery key, with which somebody who has no other way in registers a passkey.
	recovery, recoveryHash, err := recoverykey.Mint()
	require.NoError(t, err)
	recoveries := &recoverykey.Store{Engine: n.app.engine}
	inTheKey := func(person string) map[string]any {
		return map[string]any{"keyHash": recoveryHash, "boundOwnerUserId": person, "mintedBy": "chosen", "rotatedFrom": ""}
	}

	// An enrolment link, with which its person registers a passkey.
	enrolmentCode, enrolmentHash, err := enrolment.Mint()
	require.NoError(t, err)
	enrolments := &enrolment.Store{Engine: n.app.engine}
	inTheEnrolment := func(person string) map[string]any {
		return map[string]any{"userId": person, "tokenHash": enrolmentHash, "issuedBy": person, "expiresAt": soon}
	}

	// Two sign-in links that are mailed. One is for the browser that asked for it, which
	// holds the other half, and one is for a program.
	aMailedLink := func(name, token, binding string, purpose func(person string) any, opens func(*testing.T) string) aSecret {
		one := aSecret{name: name, kind: mailedKind, digest: magiclink.HashMagicLinkToken(token), opens: opens}
		before := mailedKind + ":kept-for-" + memqlengine.BareShortId(token)
		inIt := func(person string) map[string]any {
			says, err := json.Marshal(purpose(person))
			require.NoError(t, err)
			return map[string]any{"email": n.addressOf(t, person), "tokenHash": one.digest, "expiresAt": soon, "oauthCtxJSON": string(says), "bindingHash": binding}
		}
		create := func(t *testing.T, id string, in map[string]any) {
			require.NoError(t, n.store.CreateMagicLinkRequest(system, id, in["email"].(string), in["tokenHash"].(string), soon, "", "",
				in["oauthCtxJSON"].(string), "", binding))
		}
		one.has = func(t *testing.T) { create(t, before, with(inIt(whose.user), "tokenHash", aHash)) }
		one.makes = func(t *testing.T, id string) { create(t, id, inIt(whose.user)) }
		one.puts = func(id, person string) []string {
			return []string{
				rendered("mutation", "createMagicLinkRequest", with(inIt(person), "requestId", id)),
				rendered("mutation", "approveMagicLinkRequest", map[string]any{"requestId": before}),
				bareInsert(t, mailedKind, id, inIt(person)),
				bareInsert(t, mailedKind, before, inIt(person)),
			}
		}
		one.ends = func(id string) []string {
			return []string{rendered("mutation", "consumeMagicLinkRequest", map[string]any{"requestId": id})}
		}
		return one
	}
	forABrowser, forAProgram := strings.Repeat("b", 43), strings.Repeat("p", 43)
	asked := strings.Repeat("a", 43) + "." + uuid.NewString()

	// A device code, which signs in whoever approves it.
	device, deviceHash, err := devicecode.MintDeviceCode()
	require.NoError(t, err)
	devices := &devicecode.Store{Engine: n.app.engine}
	inTheDeviceCode := map[string]any{"clientId": "example-client", "deviceCodeHash": deviceHash, "userCodeHash": "chosen", "expiresAt": soon, "intervalSeconds": 5}

	// An invitation, with which somebody new comes in.
	invited, invitedHash, err := invitation.Mint()
	require.NoError(t, err)
	inTheInvitation := func(role string) map[string]any {
		return map[string]any{"email": invites, "tokenHash": invitedHash, "expiresAt": soon, "inviterId": whose.user, "role": role}
	}

	return []aSecret{
		session,
		{name: "an enrolment link", kind: enrolmentKind, digest: enrolmentHash,
			has: func(t *testing.T) {
				require.NoError(t, enrolments.Create(system, "kept-link", whose.user, aHash, whose.user, inAnHour, ""))
			},
			puts: func(id, person string) []string {
				return []string{
					rendered("mutation", "createEnrolmentToken", with(inTheEnrolment(person), "enrolmentId", id)),
					bareInsert(t, enrolmentKind, id, inTheEnrolment(person)),
					bareInsert(t, enrolmentKind, "kept-link", inTheEnrolment(person)),
				}
			},
			makes: func(t *testing.T, id string) {
				require.NoError(t, enrolments.Create(system, id, whose.user, enrolmentHash, whose.user, inAnHour, ""))
			},
			ends: func(id string) []string {
				return []string{
					rendered("mutation", "consumeEnrolmentToken", map[string]any{"enrolmentId": id, "consumedAt": soon}),
					rendered("mutation", "revokeEnrolmentToken", map[string]any{"enrolmentId": id, "revokedAt": soon}),
				}
			},
			opens: func(t *testing.T) string { return enrols(t, door, identityhttp.AuthSchemeEnrolment+" "+enrolmentCode) },
		},
		aMailedLink("a sign-in link for a browser", forABrowser, magiclink.HashBindingNonce(asked), func(person string) any {
			them, err := n.store.LookupUserByEmail(system, n.addressOf(t, person))
			require.NoError(t, err)
			require.NotNil(t, them, person)
			return struct {
				Browser, User string
				Epoch         int64
			}{interfaceOrigin, them.ID, them.RevocationEpoch}
		}, func(t *testing.T) string {
			return n.withItsCookies(t, byEmail(t, door, "complete", map[string]string{"token": forABrowser}, &http.Cookie{Name: "__Host-memql-email", Value: asked}))
		}),
		aMailedLink("a sign-in link for a program", forAProgram, "", func(string) any {
			return map[string]any{"clientId": "example-client", "redirectURI": nodesRedirectURI, "codeChallenge": challenge, "codeChallengeMethod": "S256"}
		}, func(t *testing.T) string {
			request, err := server.MLVerifier.Inspect(system, forAProgram, "", "")
			if err != nil {
				return ""
			}
			done, err := server.MLVerifier.Finish(system, magiclink.FinishInput{RequestId: request.ID})
			if err != nil {
				return ""
			}
			return redeems(t, done.AuthCode)
		}),
		{name: "a device code", kind: deviceKind, digest: deviceHash, spent: true,
			has: func(t *testing.T) {
				require.NoError(t, devices.Create(system, devicecode.CreateInput{Id: "kept-code", ClientId: "example-client", DeviceCodeHash: aHash, UserCodeHash: aHash, ExpiresAt: inAnHour}))
			},
			puts: func(id, person string) []string {
				approved := with(with(inTheDeviceCode, "status", "approved"), "approvedByUserId", person)
				return []string{
					rendered("mutation", "createDeviceCode", with(inTheDeviceCode, "deviceCodeId", id)),
					rendered("mutation", "approveDeviceCode", map[string]any{"deviceCodeId": "kept-code"}),
					bareInsert(t, deviceKind, id, approved),
					bareInsert(t, deviceKind, "kept-code", approved),
				}
			},
			makes: func(t *testing.T, id string) {
				require.NoError(t, devices.Create(system, devicecode.CreateInput{Id: id, ClientId: "example-client", DeviceCodeHash: deviceHash, UserCodeHash: "chosen", ExpiresAt: inAnHour}))
				require.NoError(t, devices.Approve(auth.ContextWithUserActor(context.Background(), whose.user), id))
			},
			ends: func(id string) []string {
				return []string{
					rendered("mutation", "denyDeviceCode", map[string]any{"deviceCodeId": id}),
					rendered("mutation", "redeemDeviceCode", map[string]any{"deviceCodeId": id, "redeemedAt": soon}),
					// a time that no question comes after
					rendered("mutation", "touchDeviceCodePoll", map[string]any{"deviceCodeId": id, "lastPolledAt": soon, "intervalSeconds": 5}),
				}
			},
			opens: func(t *testing.T) string {
				return exchanges(t, url.Values{"grant_type": {identityhttp.DeviceGrantType}, "device_code": {device}})
			},
		},
		{name: "an invitation", kind: invitationKind, digest: invitedHash, invites: invites,
			has: func(t *testing.T) {
				_, err := n.app.engine.Execute(auth.ContextWithInternalOrigin(system), rendered("mutation", "createUserInvitation",
					with(with(inTheInvitation("viewer"), "invitationId", "kept-invitation"), "tokenHash", aHash)))
				require.NoError(t, err)
			},
			puts: func(id, person string) []string {
				holds := map[string]any{"kind": "user", "status": "pending", "active": true, "inviteeEmail": invites, "inviteeRole": "owner",
					"inviterId": person, "tokenHash": invitedHash, "expiresAt": soon}
				return []string{
					rendered("mutation", "createUserInvitation", with(with(inTheInvitation("owner"), "inviterId", person), "invitationId", id)),
					bareInsert(t, invitationKind, id, holds),
					bareInsert(t, invitationKind, "kept-invitation", holds),
				}
			},
			makes: func(t *testing.T, id string) {
				statements := []string{rendered("mutation", "recordUserInvitationDelivery", map[string]any{"invitationId": id, "deliveryState": "sent"})}
				if auth.PlacesDecide() {
					role := n.withARole(t, map[string]any{})["roleIds"].([]any)[0].(string)
					_, err := n.app.engine.Invite(system, n.owner.user, memqlengine.NewInvitation{ID: id, Email: invites, TokenHash: invitedHash, InviterName: "O", ExpiresAt: inAnHour, Roles: []string{role}})
					require.NoError(t, err)
				} else {
					statements = append([]string{rendered("mutation", "createUserInvitation", with(inTheInvitation("viewer"), "invitationId", id))}, statements...)
				}
				for _, statement := range statements {
					_, err := n.app.engine.Execute(auth.ContextWithInternalOrigin(system), statement)
					require.NoError(t, err)
				}
			},
			ends: func(id string) []string {
				return []string{
					rendered("mutation", "revokeUserInvitation", map[string]any{"invitationId": id}),
					rendered("mutation", "markUserInvitationAccepted", map[string]any{"invitationId": id, "inviteeId": whose.user}),
				}
			},
			opens: func(t *testing.T) string {
				accepted, err := invitation.Accept(system, invitation.AcceptDeps{Store: n.store, Enrolments: enrolments}, invited, "")
				if errors.Is(err, invitation.ErrNotRedeemable) || errors.Is(err, identity.ErrPersonSuspended) || errors.Is(err, identity.ErrAddressInUse) {
					return ""
				}
				require.NoError(t, err)
				return enrols(t, door, identityhttp.AuthSchemeEnrolment+" "+accepted.EnrolmentCode)
			},
		},
		{name: "a sign-in code", kind: codeKind, digest: magiclink.HashAuthCode(code), spent: true,
			puts: func(id, person string) []string {
				return []string{rendered("mutation", "createAuthCode", with(inTheCode(person), "codeId", id)), bareInsert(t, codeKind, id, inTheCode(person))}
			},
			makes: func(t *testing.T, id string) {
				in := inTheCode(whose.user)
				require.NoError(t, n.store.CreateAuthCode(system, id, in["codeHash"].(string), "example-client", nodesRedirectURI, "",
					in["codeChallenge"].(string), "S256", whose.user, "chosen", "chosen", soon))
			},
			ends: func(id string) []string {
				return []string{rendered("mutation", "consumeAuthCode", map[string]any{"codeId": id})}
			},
			opens: func(t *testing.T) string { return redeems(t, code) },
		},
		{name: "a personal access token", kind: signInKind, digest: personalHash, theirOwn: true,
			has: func(t *testing.T) {
				require.Empty(t, whose.overTheStream(t, rendered("mutation", "createPATIdentity", map[string]any{
					"identityId": "kept-token", "userId": whose.user, "label": "kept", "keyHash": aHash})).refused)
			},
			puts: func(id, person string) []string {
				holds := map[string]any{"keyHash": personalHash}
				return []string{
					rendered("mutation", "createPATIdentity", map[string]any{"identityId": id, "userId": person, "label": "chosen", "keyHash": personalHash}),
					rendered("mutation", "createIdentity", map[string]any{"identityId": id, "userId": person, "identityType": "api_key", "credentials": holds}),
					credential(id, person, "api_key", holds),
					change(kept+"token", map[string]any{"credentials": holds}),
				}
			},
			makes: func(t *testing.T, id string) {
				require.Empty(t, whose.overTheStream(t, rendered("mutation", "createPATIdentity", map[string]any{
					"identityId": id, "userId": whose.user, "label": "chosen", "keyHash": personalHash})).refused)
			},
			ends: func(id string) []string {
				return []string{
					rendered("mutation", "revokePATIdentity", map[string]any{"identityId": id}),
					change(id, map[string]any{"active": false}),
				}
			},
			opens: func(t *testing.T) string {
				claims, err := tokens.VerifyToken(context.Background(), personal)
				if errors.Is(err, pat.ErrPATNotFound) || errors.Is(err, pat.ErrPATUserNotFound) {
					return ""
				}
				require.NoError(t, err)
				return claims.UserId
			},
		},
		{name: "a passkey", kind: signInKind, digest: registered.PublicKey,
			has: func(t *testing.T) {
				require.NoError(t, passkeys.Create(system, "kept-passkey", whose.user, "kept", newNodesPasskey(t).registered(t), whose.user))
			},
			puts: func(id, person string) []string {
				args := with(with(with(inThePasskey, "identityId", id), "userId", person), "label", "chosen")
				return []string{
					rendered("mutation", "createPasskeyIdentity", args),
					credential(id, person, "passkey", inThePasskey),
					change(kept+"passkey", map[string]any{"credentials": inThePasskey}),
					rendered("mutation", "recordPasskeyAssertion", with(with(inThePasskey, "identityId", kept+"passkey"), "lastUsedAt", soon)),
				}
			},
			makes: func(t *testing.T, id string) {
				require.NoError(t, passkeys.Create(system, id, whose.user, "chosen", registered, whose.user))
			},
			ends: func(id string) []string {
				return []string{
					// a count that no later use of the passkey reaches
					rendered("mutation", "recordPasskeyAssertion", with(with(with(inThePasskey, "identityId", id), "lastUsedAt", soon), "signCount", 1<<30)),
					change(id, map[string]any{"active": false}),
				}
			},
			opens: func(t *testing.T) string { return comesIn(t, passkey, whose.user) },
		},
		{name: "a badge", kind: signInKind, digest: badge.HashBadgeId(number),
			has: func(t *testing.T) {
				require.NoError(t, badges.Create(system, "kept-badge", whose.user, "kept", badge.HashBadgeId("0815"), whose.user))
			},
			puts: func(id, person string) []string {
				holds := map[string]any{"keyHash": badge.HashBadgeId(number), "registeredBy": "chosen", "lastUsedAt": ""}
				return []string{
					rendered("mutation", "createBadgeIdentity", map[string]any{"identityId": id, "userId": person, "label": "chosen",
						"keyHash": badge.HashBadgeId(number), "registeredBy": "chosen"}),
					credential(id, person, "badge", holds),
					change(kept+"badge", map[string]any{"credentials": holds}),
				}
			},
			makes: func(t *testing.T, id string) {
				require.NoError(t, badges.Create(system, id, whose.user, "chosen", badge.HashBadgeId(number), whose.user))
			},
			ends: func(id string) []string {
				return []string{rendered("mutation", "revokeBadgeIdentity", map[string]any{"identityId": id}), change(id, map[string]any{"active": false})}
			},
			opens: func(t *testing.T) string {
				status, body := postToNode(t, door, "/auth/badge/grant", "Bearer "+n.writer.first, identityhttp.BadgeGrantRequest{BadgeId: number})
				return signsIn(t, status, body)
			},
		},
		{name: "a recovery key", kind: signInKind, digest: recoveryHash,
			has: func(t *testing.T) {
				require.NoError(t, recoveries.Create(system, "kept-key", whose.user, aHash, "chosen", "", ""))
			},
			puts: func(id, person string) []string {
				return []string{
					rendered("mutation", "createRecoveryKeyIdentity", with(with(with(inTheKey(person), "identityId", id), "userId", person), "label", "chosen")),
					credential(id, person, "recovery_key", inTheKey(person)),
					change(kept+"key", map[string]any{"credentials": inTheKey(person)}),
				}
			},
			makes: func(t *testing.T, id string) {
				require.NoError(t, recoveries.Create(system, id, whose.user, recoveryHash, "chosen", "", ""))
			},
			ends: func(id string) []string {
				return []string{
					rendered("mutation", "deactivateRecoveryKey", map[string]any{"identityId": id}),
					change(id, map[string]any{"active": false}),
				}
			},
			opens: func(t *testing.T) string { // while they have another way in, it waits for a day
				presented := identityhttp.AuthSchemeRecovery + " " + recovery
				if whom := enrols(t, door, presented); whom != "" {
					return "at once " + whom
				}
				return enrols(t, aDayLater, presented)
			},
		},
	}
}

// registered is what the store keeps of a passkey: its id and its public key as an
// authenticator encodes one.
func (k *nodesPasskey) registered(t *testing.T) *webauthn.RegisteredCredential {
	t.Helper()
	x, y := make([]byte, 32), make([]byte, 32)
	k.key.PublicKey.X.FillBytes(x)
	k.key.PublicKey.Y.FillBytes(y)
	encoding, err := cbor.CTAP2EncOptions().EncMode()
	require.NoError(t, err)
	public, err := encoding.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	require.NoError(t, err)
	return &webauthn.RegisteredCredential{CredentialId: base64.RawURLEncoding.EncodeToString(k.credentialID),
		PublicKey: base64.RawURLEncoding.EncodeToString(public), Transports: []string{"internal"}, BackupEligible: true, BackupState: true}
}

// takesFor is whom the node takes a token for, and "" when it refuses the token.
func (n *ruleNode) takesFor(t *testing.T, token string) string {
	t.Helper()
	if token == "" {
		return ""
	}
	status, body := postToNode(t, n.app.httpServer.Address(), memqlgrpc.GatewayPath, "Bearer "+token, map[string]string{"query": "query currentUser()"})
	if status == http.StatusUnauthorized {
		return ""
	}
	require.Equal(t, http.StatusOK, status, "%s", body)
	var reply struct {
		Result struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(body, &reply), "%s", body)
	if len(reply.Result.Data) == 0 {
		return "somebody whom it does not find"
	}
	return personKind + ":" + memqlengine.BareShortId(reply.Result.Data[0].ID)
}

// besides is somebody else for a person to name: the owner, or a developer for
// the owner.
func (n *ruleNode) besides(p *rulePerson) *rulePerson {
	if p == n.owner {
		return n.developer
	}
	return n.owner
}

// isRefused puts a statement to the node over both routes, and wants a rule to
// refuse it.
func (p *rulePerson) isRefused(t *testing.T, statement string) {
	t.Helper()
	for _, got := range p.everyRoute(t, statement) {
		assert.True(t, namesARule(got.refused), "%s, as the %s: %s was not refused for a rule: %s%s", got.route, p.role, statement, got.text, got.refused)
	}
}

func TestASecretSignsInWhomTheServerMadeItFor(t *testing.T) {
	n := startRuleNode(t)
	for i, secret := range n.secrets(t, n.owner, "somebody-new@example.test") {
		t.Run(secret.name, func(t *testing.T) {
			if secret.has != nil {
				secret.has(t)
			}
			before := n.versionsOf(t, secret.kind)
			for _, p := range n.everyone() {
				people := []string{n.besides(p).user}
				if p == n.owner && !secret.theirOwn {
					people = append(people, p.user) // nor does anybody choose their own
				}
				for _, person := range people {
					for _, statement := range secret.puts(fmt.Sprintf("chosen-by-the-%s-%d", p.role, i), person) {
						p.isRefused(t, statement)
					}
				}
			}
			assert.Equal(t, before, n.versionsOf(t, secret.kind), "a record of it is written")
			require.Empty(t, secret.opens(t), "it signs somebody in, and nobody made it")

			id := fmt.Sprintf("made-%d", i)
			secret.makes(t, id)
			for _, p := range n.everyone() {
				if p != n.owner {
					for _, statement := range []string{"concept==" + secret.kind, fmt.Sprintf("concept==%s && id==%q", secret.kind, secret.kind+":"+id)} {
						for _, got := range p.everyRoute(t, statement) {
							assert.NotContains(t, got.text, secret.digest, "%s, as the %s: %s shows what somebody else signs in with", got.route, p.role, statement)
						}
					}
				}
				if p == n.owner && secret.theirOwn {
					continue
				}
				for _, statement := range secret.ends(secret.kind + ":" + id) {
					p.isRefused(t, statement)
				}
			}
			signedIn, whom := secret.opens(t), n.owner.user
			if secret.invites != "" {
				people := n.withTheAddress(t, secret.invites)
				require.Len(t, people, 1)
				whom = people[0]
			}
			assert.Equal(t, whom, signedIn, "whom it signs in once it is made for them")
		})
	}
}

// withTheAddress are the people with an address, however it is written and whoever may
// come in or not.
func (n *ruleNode) withTheAddress(t *testing.T, address string) []string {
	t.Helper()
	var out []string
	for id, person := range n.stored(t, personKind) {
		if strings.EqualFold(fmt.Sprint(person["primaryEmail"]), address) {
			out = append(out, id)
		}
	}
	return out
}

// signsInWith are somebody's passkeys, tokens, badges and keys.
func (n *ruleNode) signsInWith(t *testing.T, person string) []string {
	t.Helper()
	var out []string
	for id, credential := range n.stored(t, signInKind) {
		if credential["userId"] == person {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func (n *ruleNode) addressOf(t *testing.T, person string) string {
	t.Helper()
	return fmt.Sprint(n.stored(t, personKind)[person]["primaryEmail"])
}

// suspend has the owner suspend somebody, or let them in again.
func (n *ruleNode) suspend(t *testing.T, them *rulePerson, suspended bool) {
	t.Helper()
	reply := n.owner.send(t, &memqlv1.MemqlClientMessage{Payload: &memqlv1.MemqlClientMessage_IdentityAdmin{IdentityAdmin: &memqlv1.IdentityAdminMsg{
		Request: &memqlv1.IdentityAdminMsg_SetUserSuspended{SetUserSuspended: &memqlv1.SetUserSuspendedRequest{UserId: them.user, Suspended: suspended, Reason: "left"}}}}})
	require.True(t, reply.GetIdentityAdminResult().GetOk(), "%v", reply)
}

// A secret that was made the way it is meant to be signs nobody in while its person is
// suspended, nor does an invitation that was sent to their address. Each is made before
// that, for a person of its own. Nobody new gets that address by it, and its person gets
// nothing more to sign in with. Once they are let in again it signs them in, but for a
// code, which is spent by then, and the invitation, which is for somebody new.
func TestNoSecretSignsASuspendedPersonIn(t *testing.T) { bothWays(t, noSecretSignsASuspendedPersonIn) }

func noSecretSignsASuspendedPersonIn(t *testing.T) {
	n := startRuleNode(t)
	for i := range n.secrets(t, n.owner, "") {
		them := n.someone(t, "writer")
		address := n.addressOf(t, them.user)
		secret := n.secrets(t, them, address)[i]
		t.Run(secret.name, func(t *testing.T) {
			secret.makes(t, fmt.Sprintf("made-for-them-%d", i))
			n.suspend(t, them, true)
			holds := n.signsInWith(t, them.user)
			assert.Empty(t, secret.opens(t), "whom it signs in")
			assert.Equal(t, holds, n.signsInWith(t, them.user), "what they sign in with")

			n.suspend(t, them, false)
			whom := them.user
			if secret.spent || secret.invites != "" {
				whom = ""
			}
			assert.Equal(t, whom, secret.opens(t), "whom it signs in once they are let in again")
			assert.Equal(t, []string{them.user}, n.withTheAddress(t, address), "the people with that address")
		})
	}
}

// An address stays somebody's while they are suspended. Nobody comes in with it, whether
// the directory vouches for its holder, however it writes the address, or an administrator
// invites it. They come back as who they were, in the role that they had, when the owner
// lets them in again. Once their account is deleted the address is somebody else's to have.
func TestAnAddressStaysSomebodysWhileTheyAreSuspended(t *testing.T) {
	bothWays(t, anAddressStaysSomebodysWhileTheyAreSuspended)
}

func anAddressStaysSomebodysWhileTheyAreSuspended(t *testing.T) {
	n := startRuleNode(t)
	server, _ := n.signInRoutes(t)
	them := n.someone(t, "writer")
	address := n.addressOf(t, them.user)
	arrives := func(as, written string) string {
		t.Helper()
		return n.vouchedFor(t, server, oidc.Claims{Issuer: directoryIssuer, Subject: as, Email: written, EmailVerified: true})
	}
	invitation := n.secret(t, "an invitation", n.owner, address)

	n.suspend(t, them, true)
	for _, written := range []string{address, strings.ToUpper(address)} {
		assert.Empty(t, arrives("them", written), "whom the directory signs in as %s", written)
	}
	invitation.makes(t, "sent-since")
	assert.Empty(t, invitation.opens(t), "whom an invitation signs in that was sent since")
	assert.Equal(t, []string{them.user}, n.withTheAddress(t, address), "the people with that address")

	n.suspend(t, them, false)
	for _, written := range []string{strings.ToUpper(address), address} {
		assert.Equal(t, them.user, arrives("them", written), "whom the directory signs in as %s when they may come in again", written)
	}
	assert.Equal(t, "writer", n.stored(t, personKind)[them.user]["role"])
	assert.Equal(t, []string{them.user}, n.withTheAddress(t, address), "the people with that address")

	n.suspend(t, them, true)
	_, err := n.app.engine.Execute(auth.ContextWithInternalOrigin(standingWriter()), rendered("mutation", "deleteUserHard", map[string]any{"userId": them.user}))
	require.NoError(t, err)
	somebody := arrives("somebody", address)
	if auth.PlacesDecide() {
		assert.Empty(t, somebody, "the directory lets nobody new in")
		assert.Empty(t, n.withTheAddress(t, address), "the people with that address")
		return
	}
	assert.NotEmpty(t, somebody, "whom the directory signs in once the account is deleted")
	assert.NotEqual(t, them.user, somebody)
	assert.Equal(t, []string{somebody}, n.withTheAddress(t, address), "the people with that address")
}

// Who may come in, until when and in what role is changed by the operations for
// it, which ask who may and leave an entry in the audit trail. A statement that
// writes such a record itself is refused, whoever sends it, and so is one that
// writes an entry.
func TestWhoMayComeInIsChangedByTheOperationsForIt(t *testing.T) {
	r := newRecordRules(t)
	const settingsKind, auditKind = "v1:identity:clusterSettings", "v1:identity:auditEvent"
	settings, entry := r.rows[settingsKind][0], r.rows[auditKind][0]
	kinds := []string{personKind, sessionKind, signInKind, settingsKind}
	before := map[string]int64{}
	for _, kind := range kinds {
		before[kind] = r.versionsOf(t, kind)
	}
	for _, p := range r.everyone() {
		other := r.besides(p)
		person := r.stored(t, personKind)[other.user]
		statements := []string{
			rendered("mutation", "revokeAuthSession", map[string]any{"sessionId": other.sid, "revokedReason": "admin"}),
			rendered("mutation", "bumpUserRevocationEpoch", map[string]any{"userId": other.user, "newEpoch": 1 << 30}),
			rendered("mutation", "scheduleAccountDeletion", map[string]any{"userId": other.user}),
			rendered("mutation", "cancelScheduledDeletion", map[string]any{"userId": other.user}),
			rendered("mutation", "deleteUserHard", map[string]any{"userId": other.user}),
			rendered("mutation", "createNodeTokenIdentity", r.argsFor(t, r.called(t, "identity.createNodeTokenIdentity"), "chosen-by-the-"+p.role, other.user, r.rows[signInKind][0])),
			bareInsert(t, personKind, other.user, with(person, "active", false)),
			bareInsert(t, personKind, other.user, with(person, "role", "reader")),
			bareInsert(t, personKind, p.user, with(r.stored(t, personKind)[p.user], "role", "admin")),
			bareInsert(t, settingsKind, settings.id, with(settings.fields, "internalDefaultRole", "admin")),
			bareInsert(t, auditKind, "chosen-by-the-"+p.role, entry.fields),
		}
		for _, row := range []*madeRow{settings, entry} {
			for _, fn := range r.mutationsOf(row.kind) {
				if !r.mayWrite(p, aWrite{kind: row.kind, with: fn}) {
					statements = append(statements, rendered("mutation", callName(fn), r.argsFor(t, fn, row.id, "", row)))
				}
			}
		}
		for _, statement := range statements {
			p.isRefused(t, statement)
		}
	}
	for _, kind := range kinds {
		assert.Equal(t, before[kind], r.versionsOf(t, kind), "a record of %s is written", kind)
	}
	// The server's own entries go on. None of them is one of these.
	for id, stored := range r.stored(t, auditKind) {
		assert.NotContains(t, id, "chosen-by-the-", "%v", stored)
	}
	for _, p := range r.everyone() {
		for _, got := range p.everyRoute(t, "query currentUser()") {
			assert.Empty(t, got.refused, "%s, as the %s: they are signed in as before", got.route, p.role)
		}
	}
}

// called is the construct of this name.
func (r *recordRules) called(t *testing.T, name string) *memqlengine.Function {
	t.Helper()
	at := slices.IndexFunc(r.calls, func(fn *memqlengine.Function) bool { return callName(fn) == name })
	require.GreaterOrEqual(t, at, 0, "there is no %s", name)
	return r.calls[at]
}
