package http

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/oidc"
	"github.com/MemQL/Engine/component/identity/recoverykey"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// suspended_person_test.go -- somebody whom a sign-in does not find, at the doors: they are
// suspended, or their account has the address in other letters than whoever asks. The address is
// theirs, so nobody new is made for it (identity.ErrPersonSuspended, identity.ErrAddressInUse),
// and each door where somebody new comes in says so before it writes anything. Nor is a passkey
// added to a suspended person's account.

// aSuspendedPerson is somebody suspended who has the address.
func aSuspendedPerson(address string) map[string]any {
	return map[string]any{"id": "v1:identity:user:them", "primaryEmail": address, "role": "developer", "active": false,
		"suspendedAt": "2026-05-02T08:00:00Z", "suspendedReason": "left"}
}

// anActivePerson is somebody active who has the address.
func anActivePerson(address string) map[string]any {
	return map[string]any{"id": "v1:identity:user:them", "primaryEmail": address, "role": "developer", "active": true}
}

// engineWithPeople knows these people, and gives them in this order, which is the newest first.
type engineWithPeople struct {
	identity.EngineExecutor
	people []map[string]any
	fails  string // nobody answers what begins like this
}

func (e engineWithPeople) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	byEmail := strings.HasPrefix(q, "query userByEmail(") // whoever is active, by the address as it is written
	switch {
	case e.fails != "" && strings.HasPrefix(q, e.fails):
		return nil, errors.New("statement timeout")
	case byEmail || strings.HasPrefix(q, "query usersByEmailIncludingInactive("):
		var out []any
		for _, person := range e.people {
			if !byEmail || person["active"] == true && person["primaryEmail"] == extractField(q, "primaryEmail") {
				out = append(out, person)
			}
		}
		return memqlengine.NewResultWithOutput(out), nil
	}
	return e.EngineExecutor.Execute(ctx, q)
}

// THE DIRECTORY VOUCHES FOR AN ADDRESS THAT IS SOMEBODY'S ALREADY, and they are suspended, or
// their account has it in other letters. The callback refuses with the reason that names it and
// starts no session, and the entry in the audit trail names the person.
func TestADirectorySignInForSomebodysAddressIsRefused(t *testing.T) {
	p := newStandInProvider(t) // vouches for team@acme.test
	for name, tc := range map[string]struct {
		person map[string]any
		reason string
	}{
		"suspended":                    {aSuspendedPerson("team@acme.test"), "oidc_email_matches_deactivated_user"},
		"suspended, in other letters":  {aSuspendedPerson("Team@Acme.Test"), "oidc_email_matches_deactivated_user"},
		"active, but in other letters": {anActivePerson("Team@Acme.Test"), "oidc_email_in_use"},
	} {
		t.Run(name, func(t *testing.T) {
			s := federatedServer(t, p)
			audit := &capturingAudit{}
			s.Audit = audit
			s.Cfg.RegistrationMode = identity.RegistrationModeOpen
			s.Store = &identity.Store{Engine: engineWithPeople{EngineExecutor: s.Store.Engine, people: []map[string]any{tc.person}}, Logger: slog.Default()}
			s.OIDCLookup = s.DefaultOIDCLookup

			rec := callback(s, goodQuery(), stateCookie(p.nonce))
			require.Equal(t, http.StatusSeeOther, rec.Code)
			require.Equal(t, "/login?oidc_error="+tc.reason, rec.Header().Get("Location"))
			if c := setCookies(rec)[adminCookieName]; c != nil {
				require.Empty(t, c.Value, "a refused sign-in left a session cookie")
			}
			events := audit.all()
			require.Len(t, events, 1)
			require.Equal(t, []any{"oidc_sign_in_decided", "v1:identity:user:them", tc.reason, "link_refuse", "upstream-1"},
				[]any{events[0].Action, events[0].ActorUserId, events[0].Detail["reason"], events[0].Detail["action"], events[0].Detail["subject"]})
		})
	}
}

// THE DIRECTORY FINDS WHOEVER HAS THE ADDRESS AS IT WRITES IT, and otherwise whoever has it in
// small letters. Two people may have the same address but for its capitals. It stays theirs while
// they are suspended, so nobody is taken for the other one, and a refusal names whose it is. An
// account that is closed has none. When nobody can say, nobody is found, and the address is asked
// about once more before anything is written (TestTheDirectoryAsksOnceMoreWhoseAnAddressIs).
func TestTheDirectoryFindsWhoeverHasTheAddressAsItWritesIt(t *testing.T) {
	const written, small, other = "First.Last@Acme.Test", "first.last@acme.test", "FIRST.LAST@ACME.TEST"
	who := func(id string, person map[string]any) map[string]any {
		person["id"] = id
		return person
	}
	active := func(id, address string) map[string]any { return who(id, anActivePerson(address)) }
	suspended := func(id, address string) map[string]any { return who(id, aSuspendedPerson(address)) }
	closed := active("closed", written)
	closed["active"] = false
	const signsIn, areSuspended, inOthers, nobody = "oidc_verified_email_link", "oidc_email_matches_deactivated_user", "oidc_email_in_use", "oidc_new_user"

	for name, tc := range map[string]struct {
		people        []map[string]any // the newest first
		whose, reason string
	}{
		"as it writes it, and somebody else in small letters":               {[]map[string]any{active("small", small), active("written", written)}, "written", signsIn},
		"as it writes it but suspended, and somebody else in small letters": {[]map[string]any{active("small", small), suspended("written", written)}, "written", areSuspended},
		"as it writes it but closed, and somebody else in small letters":    {[]map[string]any{closed, active("small", small)}, "small", signsIn},
		"in small letters, and somebody else in others":                     {[]map[string]any{active("other", other), active("small", small)}, "small", signsIn},
		"in small letters but suspended, and somebody else in others":       {[]map[string]any{active("other", other), suspended("small", small)}, "small", areSuspended},
		"in others alone":                 {[]map[string]any{active("other", other)}, "other", inOthers},
		"in others and suspended":         {[]map[string]any{suspended("other", other)}, "other", areSuspended},
		"as it writes it, twice":          {[]map[string]any{suspended("before", written), active("written", written)}, "written", signsIn},
		"as it writes it but for a blank": {[]map[string]any{active("blank", written+" ")}, "blank", signsIn},
		"as it writes it but for a blank, suspended, and somebody else in small letters": {[]map[string]any{active("small", small), suspended("blank", written+" ")}, "blank", areSuspended},
		"nobody": {nil, "", nobody},
	} {
		t.Run(name, func(t *testing.T) {
			claims := oidc.Claims{Issuer: "https://idp", Subject: "upstream-1", Email: written, EmailVerified: true}
			decides := func(fails string) []string {
				s := &Server{Store: &identity.Store{Engine: engineWithPeople{EngineExecutor: &oidcArrivalEngine{}, people: tc.people, fails: fails}}}
				decision := oidc.DecideLink(claims, s.DefaultOIDCLookup(t.Context(), claims))
				return []string{decision.UserId, decision.Reason}
			}
			require.Equal(t, []string{tc.whose, tc.reason}, decides(""))
			for _, read := range []string{"query userByEmail(", "query usersByEmailIncludingInactive("} {
				require.Contains(t, [][]string{{"", nobody}, {tc.whose, tc.reason}}, decides(read), "nobody else is found when a read fails")
			}
			require.Equal(t, []string{"", nobody}, decides("query "), "nobody can say whose it is")
		})
	}
}

// engineThatFailsFirst answers nobody who has an address, as often as it says.
type engineThatFailsFirst struct {
	identity.EngineExecutor
	left int
}

func (e *engineThatFailsFirst) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.HasPrefix(q, "query usersByEmailIncludingInactive(") && e.left > 0 {
		e.left--
		return nil, errAway
	}
	return e.EngineExecutor.Execute(ctx, q)
}

var errAway = errors.New("statement timeout")

// THE READ THAT FINDS A PERSON MAY FAIL, and then the directory's sign-in goes on like somebody
// new's. The address is asked about once more before anything is written for it. Whoever has it is
// refused: nobody new is made where something places the address in an account, and no request for
// one is filed where nothing does. When nobody can say this time either, nothing is written for
// anybody. Somebody who is new comes in or waits, as they would have without that.
func TestTheDirectoryAsksOnceMoreWhoseAnAddressIs(t *testing.T) {
	authtest.RolesDecide(t) // where places decide it lets nobody new in
	const address = "team@acme.test"
	for name, tc := range map[string]struct {
		people  []map[string]any
		fails   int
		refused error // nil for somebody new
	}{
		"somebody active":                   {[]map[string]any{anActivePerson(address)}, 1, identity.ErrAddressInUse},
		"somebody active, in other letters": {[]map[string]any{anActivePerson("Team@Acme.Test")}, 1, identity.ErrAddressInUse},
		"somebody suspended":                {[]map[string]any{aSuspendedPerson(address)}, 1, identity.ErrPersonSuspended},
		"nobody can say":                    {[]map[string]any{anActivePerson(address)}, 2, errAway},
		"nobody has it":                     {nil, 1, nil},
	} {
		for where, placed := range map[string]bool{"an address that something places in an account": true, "an address that nothing places": false} {
			t.Run(name+", "+where, func(t *testing.T) {
				r := newOIDCArrivalRig(t, "directory", func(string, string) (bool, error) { return placed, nil })
				r.srv.Store.Engine = &engineThatFailsFirst{engineWithPeople{EngineExecutor: r.engine, people: tc.people}, tc.fails}
				claims := staffClaims(address)
				require.Equal(t, oidc.LinkRegister, oidc.DecideLink(claims, r.srv.DefaultOIDCLookup(t.Context(), claims)).Action, "the read has failed")

				_, err := r.srv.provisionOidcUser(t.Context(), claims, arrivalOrigin{})
				if tc.refused != nil {
					require.ErrorIs(t, err, tc.refused)
					require.NotErrorIs(t, err, ErrAwaitingPlacement)
					require.Empty(t, r.engine.writes)
					return
				}
				if placed {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, ErrAwaitingPlacement)
				}
				require.Len(t, r.engine.written("createUserOnFirstLogin"), map[bool]int{true: 1}[placed])
				require.Len(t, r.engine.written("createAccessRequest"), map[bool]int{false: 1}[placed])
			})
		}
	}
}

// A CLAIM NAMES SOMEBODY'S ADDRESS. It is refused before anything is reserved, so the instance
// is still claimed with another address, by whoever runs the deployment. An instance that nobody
// has claimed has nobody yet, unless its records were restored without their owner or a
// directory let somebody in first.
func TestSomebodysAddressClaimsNoInstance(t *testing.T) {
	another := ownerDetails
	another.OwnerEmail = "another@example.test"
	for code, person := range map[string]map[string]any{
		"account_suspended": aSuspendedPerson(ownerDetails.OwnerEmail),
		"address_in_use":    anActivePerson(strings.ToUpper(ownerDetails.OwnerEmail)),
	} {
		for name, settings := range map[string]map[string]any{
			"an instance without settings": nil,
			"an instance whose settings name the address": {"id": "cluster", "clusterDomain": "test", "brandName": "Example Organization",
				"bootstrapEmail": ownerDetails.OwnerEmail, "bootstrapFirstName": "Ada", "bootstrapLastName": "Owner"},
		} {
			t.Run(name+", "+code, func(t *testing.T) {
				first, second, e := bootstrapServers(t, "docker-local")
				e.settings, e.somebody = settings, person

				w := postSetup(t, first, "https://identity.test", ownerDetails)
				require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
				require.Contains(t, w.Body.String(), `"`+code+`"`)
				require.Zero(t, enrolmentRows(t, first), "a refused claim reserved something")
				require.Zero(t, e.users)

				claimsThroughSetup(t, first, second, another)
				require.Equal(t, 1, e.users, "the claim made one owner")
				require.Equal(t, another.OwnerEmail, e.user["primaryEmail"])
			})
		}
	}

	t.Run("an invitation to claim it", func(t *testing.T) {
		a, b, e, letters, post := setupPair(t)
		for _, s := range []*Server{a, b} {
			s.FirstOwner.Send = func(_ context.Context, _, link string, _ time.Duration) error {
				letters <- strings.Split(link, "#verify=")[1]
				return nil
			}
		}
		session := sessionFor(t, a, post)
		claims := func(address string) *httptest.ResponseRecorder {
			t.Helper()
			sent := post(a, firstPath+"send", map[string]string{"first": "A", "last": "Reader", "email": address}, session)
			require.Equal(t, http.StatusOK, sent.Code, sent.Body.String())
			return post(b, firstPath+"verify", map[string]string{"proof": <-letters}, session)
		}
		for _, person := range []map[string]any{aSuspendedPerson("reader@example.test"), anActivePerson("Reader@Example.Test")} {
			e.somebody = person
			refused := claims("Reader@example.test")
			require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
			require.Zero(t, enrolmentRows(t, a), "a refused claim reserved something")

			h, err := a.readHandoff(t.Context())
			require.NoError(t, err)
			h.Retry = time.Time{} // the half minute between two mails is over
			require.NoError(t, a.saveHandoff(t.Context(), h))
		}
		verified := claims("another@example.test")
		require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())
		require.Equal(t, 1, enrolmentRows(t, a))
	})
}

// A CLAIM THAT STOPPED AFTER IT HAD MADE ITS OWNER GOES ON. The address is theirs by then, and it
// is the same claim that takes it up again, on either server, in whichever letters it names
// them. It finds them when the next step has failed, when nobody has heard that they were made,
// and when their account has the address in the same letters as the claim.
func TestAClaimGoesOnOnceItsOwnerIsMade(t *testing.T) {
	const small, capitals = "owner@example.test", "Owner@Example.test"
	for name, tc := range map[string]struct {
		address    string
		fail, lost string
		has        string // the owner's address in the end
	}{
		"the next step has failed":                                   {address: small, fail: "configureSelfAccount", has: small},
		"the next step has failed, and the claim has capitals":       {address: capitals, fail: "configureSelfAccount", has: small},
		"nobody has heard of it, and the claim has capitals":         {address: capitals, lost: "createUserOnFirstLogin", has: small},
		"the claim has capitals, and the owner has the same letters": {address: capitals, fail: "configureSelfAccount", has: capitals},
	} {
		t.Run(name, func(t *testing.T) {
			first, second, e := bootstrapServers(t, "hosted")
			token := beginBootstrapFor(t, first, tc.address, true)
			challenge := decodeBegin(t, bootstrapRegister(t, first, token, false, map[string]string{}))
			e.fail, e.lost = tc.fail, tc.lost
			stopped := bootstrapRegister(t, second, token, true, WebAuthnRegisterFinishRequest{ChallengeId: challenge.ChallengeId,
				Credential: newHTTPSoftwareAuthenticator(t).create(challenge.CreationOptions.Response.Challenge.String())})
			require.NotEqual(t, http.StatusOK, stopped.Code)
			require.Equal(t, 1, e.users)
			e.fail, e.lost = "", ""
			if tc.has == capitals { // so has the claim, as they were made with it
				claim, err := first.Store.ReservedBootstrap(t.Context())
				require.NoError(t, err)
				claim.Settings.BootstrapEmail = capitals
				require.NoError(t, first.Store.SaveBootstrapEnrollmentLocked(t.Context(), claim))
				e.user["primaryEmail"] = capitals
			}

			again := beginBootstrapFor(t, second, tc.address, true)
			signsInItsOwner(t, first, bootstrapRegister(t, first, again, true, map[string]string{}))
			require.Equal(t, 1, e.users, "the claim made one owner")
			require.Equal(t, tc.has, e.user["primaryEmail"])
			require.NotEmpty(t, e.settings["bootstrappedAt"])
		})
	}
}

// A PASSKEY SIGNS SOMEBODY IN FOR GOOD, SO NONE IS ADDED WHILE THEY ARE NOT ACTIVE. An enrolment
// link and a recovery key name the account themselves and come with no session, so its person
// is asked about at either step. Nothing is written or spent for somebody who is not active,
// and the link or the key works once they are back. When nobody can say, the caller tries again.
func TestNoPasskeyIsAddedWhileItsPersonIsNotActive(t *testing.T) {
	link, linkHash, err := enrolment.Mint()
	require.NoError(t, err)
	key, keyHash, err := recoverykey.Mint()
	require.NoError(t, err)
	for _, tc := range []struct {
		name, authorization, row string
		engine                   passkeyStubEngine
	}{
		{"an enrolment link", AuthSchemeEnrolment + " " + link, "v1:identity:enrolmentToken:enr-1", passkeyStubEngine{enrolment: enrolmentRow(linkHash, nil)}},
		{"a recovery key", AuthSchemeRecovery + " " + key, "v1:identity:identity:rec-1", passkeyStubEngine{recovery: recoveryRow(keyHash, true, nil)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, audit := newRecoveryTestServer(t, &tc.engine)
			authenticator := newHTTPSoftwareAuthenticator(t)
			begin := func() *httptest.ResponseRecorder {
				return driveWithScheme(t, s, "/auth/webauthn/register/begin", tc.authorization, WebAuthnRegisterBeginRequest{}, s.handleWebAuthnRegisterBegin)
			}
			first := begin()
			require.Equal(t, http.StatusOK, first.Code, first.Body.String())
			begun := decodeBegin(t, first)
			finish := func() *httptest.ResponseRecorder {
				return driveWithScheme(t, s, "/auth/webauthn/register/finish", tc.authorization, WebAuthnRegisterFinishRequest{ChallengeId: begun.ChallengeId,
					Credential: authenticator.create(begun.CreationOptions.Response.Challenge.String())}, s.handleWebAuthnRegisterFinish)
			}

			for denied, step := range map[string]func() *httptest.ResponseRecorder{
				"passkey_registration_challenge_denied": begin,
				"passkey_registration_denied":           finish,
			} {
				tc.engine.noPerson = true
				before := len(audit.snapshot())
				refused := step()
				require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
				require.Contains(t, refused.Body.String(), `"`+codeAccountNotActive+`"`)
				events := audit.snapshot()[before:]
				require.Len(t, events, 1)
				require.Equal(t, []any{denied, identity.AuditOutcomeBlocked, codeAccountNotActive, passkeyTestUserId, tc.row},
					[]any{events[0].Action, events[0].Outcome, events[0].FailureReason, events[0].ActorUserId, events[0].TargetId})

				tc.engine.noPerson, tc.engine.standingFailure = false, errors.New("statement timeout")
				unknown := step()
				require.Equal(t, http.StatusServiceUnavailable, unknown.Code, unknown.Body.String())
				require.NotEmpty(t, unknown.Header().Get("Retry-After"))
				require.Len(t, audit.snapshot(), before+2)
				event := audit.snapshot()[before+1]
				require.Equal(t, []any{denied, identity.AuditOutcomeFailure, "person_lookup_failed"}, []any{event.Action, event.Outcome, event.FailureReason})
				tc.engine.standingFailure = nil
				require.Empty(t, tc.engine.mutations, "a refusal wrote something")
			}

			done := finish()
			require.Equal(t, http.StatusOK, done.Code, done.Body.String())
		})
	}
}

// claimsThroughSetup claims the instance from outside: POST /setup begins the owner's passkey
// enrolment on one server, and the passkey routes of both take its token.
func claimsThroughSetup(t *testing.T, first, second *Server, details SetupRequest) {
	t.Helper()
	w := postSetup(t, first, "https://identity.test", details)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var answer SetupResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer))
	require.NotEmpty(t, answer.BootstrapToken)

	// The token is the one the passkey routes take, on any server.
	begin := bootstrapRegister(t, second, answer.BootstrapToken, false, map[string]string{})
	require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
	challenge := decodeBegin(t, begin)
	a := newHTTPSoftwareAuthenticator(t)
	done := bootstrapRegister(t, first, answer.BootstrapToken, true, WebAuthnRegisterFinishRequest{
		ChallengeId: challenge.ChallengeId, Credential: a.create(challenge.CreationOptions.Response.Challenge.String()),
	})
	signsInItsOwner(t, first, done)
}

// WHOEVER SIGNS IN WITH A PASSKEY AND IS REFUSED IS TOLD WHY, once the passkey has shown that it
// is them: they are suspended, or they are no longer on the team. A passkey whose person is not
// there is told what any other is that is not accepted. Nothing is written for any of them.
// Where roles decide the code is made, and is refused where it is used.
func TestAPasskeyOfSomebodyWhoIsNotActiveSaysWhy(t *testing.T) {
	const day = "2026-12-01T00:00:00Z"
	for name, tc := range map[string]struct {
		inactive map[string]any
		status   int
		code     string
	}{
		"suspended":      {map[string]any{"id": passkeyTestUserId, "active": false, "suspendedAt": day}, http.StatusForbidden, codeAccountNotActive},
		"removed":        {map[string]any{"id": passkeyTestUserId, "active": false, "removedAt": day}, http.StatusForbidden, "person_removed"},
		"no such person": {nil, http.StatusUnauthorized, "assertion_rejected"},
	} {
		for arm, begin := range map[string]WebAuthnLoginBeginRequest{"for a client": pkceBeginRequest(), "for the browser": {FirstParty: true}} {
			t.Run(name+", "+arm, func(t *testing.T) {
				signIn := func(places bool) (*httptest.ResponseRecorder, *passkeyLoginEngine, []identity.AuditEvent) {
					defer auth.SetPlacesDecide(places)()
					a := newHTTPSoftwareAuthenticator(t)
					s, engine := newPasskeyLoginServer(t, loginPasskeyRow(a, passkeyTestUserId, 0, true))
					audit := &recordingAudit{}
					s.Audit = audit
					engine.noPerson, engine.inactive, a.signCount = true, tc.inactive, 1
					return runPasskeyLogin(t, s, a, passkeyTestUserId, begin), engine, audit.snapshot()
				}
				refused, engine, events := signIn(true)
				require.Equal(t, tc.status, refused.Code, refused.Body.String())
				require.Equal(t, tc.code, decodeLoginFinish(t, refused).ErrorCode)
				require.Empty(t, refused.Result().Cookies())
				require.Nil(t, engine.authCode)
				require.Empty(t, engine.mutations)
				last := events[len(events)-1]
				require.Equal(t, []any{"passkey_login_denied", identity.AuditOutcomeBlocked, tc.code, passkeyTestUserId}, []any{last.Action, last.Outcome, last.FailureReason, last.ActorUserId})

				if !begin.FirstParty {
					before, engine, _ := signIn(false)
					require.Equal(t, http.StatusOK, before.Code, before.Body.String())
					require.NotNil(t, engine.authCode)
				}
			})
		}
	}
}

// While it cannot be read whether somebody was removed, whoever has their ended passkey is told
// to try again. One read says so.
func TestAnEndedPasskeySaysToTryAgainWhileItsPersonCannotBeRead(t *testing.T) {
	defer auth.SetPlacesDecide(true)()
	a := newHTTPSoftwareAuthenticator(t)
	s, engine := newPasskeyLoginServer(t, loginPasskeyRow(a, passkeyTestUserId, 0, false))
	audit := &recordingAudit{}
	s.Audit = audit
	engine.standingFailure, a.signCount = errors.New("statement timeout"), 1
	refused := runPasskeyLogin(t, s, a, passkeyTestUserId, pkceBeginRequest())
	require.Equal(t, http.StatusServiceUnavailable, refused.Code, refused.Body.String())
	require.Equal(t, "lookup_failed", decodeLoginFinish(t, refused).ErrorCode)
	require.NotEmpty(t, refused.Header().Get("Retry-After"))
	require.Empty(t, engine.mutations)
	reads := 0
	for _, query := range engine.queries {
		if strings.Contains(query, "userByIdIncludingInactive") {
			reads++
		}
	}
	require.Equal(t, 1, reads)
	events := audit.snapshot()
	last := events[len(events)-1]
	require.Equal(t, []any{"passkey_login_denied", identity.AuditOutcomeFailure, "person_lookup_failed"}, []any{last.Action, last.Outcome, last.FailureReason})
}
