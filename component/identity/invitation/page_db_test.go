package invitation_test

// page_db_test.go -- the page that the link of an invitation opens, over a real engine:
// what it reads, that reading changes nothing, that an invitation lets one person in
// however often it is accepted, and that one which cannot be accepted any more is
// answered as one that never was.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/component/database/dbtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/invitation"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// opened is the page of an instance over the real engine, wired as the sign-in node wires
// it.
func (c ownerInvitationCast) opened(t *testing.T, cfg identity.Config) *invitation.Page {
	t.Helper()
	gates, err := database.NewGatePool(dbtest.DSN(), 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = gates.Close() })
	c.store.DirectDB, c.store.GateDB = func() *sql.DB { return c.db.DB }, func() *sql.DB { return gates }
	return &invitation.Page{
		AcceptDeps: invitation.AcceptDeps{
			Store: c.store, Enrolments: c.enrolments,
			AccountAcceptable: func(ctx context.Context, row *identity.InvitationRow) error {
				return c.eng.AccountInvitationAcceptable(ctx, row.ID)
			},
			PlaceInAccount: func(ctx context.Context, userId string, row *identity.InvitationRow) {
				if err := c.eng.AcceptAccountInvitation(ctx, row.ID, userId); err != nil {
					t.Errorf("placing %s: %v", userId, err)
				}
			},
		},
		Cfg:         cfg,
		AccountName: c.eng.AccountInvitationAccountName,
		Roles:       c.eng.RolesOfInvitation,
	}
}

// versions is how many versions of rows there are of whatever an acceptance writes.
func (c ownerInvitationCast) versions(t *testing.T) (count int) {
	t.Helper()
	require.NoError(t, c.db.QueryRowContext(context.Background(), `SELECT count(*) FROM "MemoryNodes" WHERE concept IN
		('v1:identity:user', 'v1:identity:invitation', 'v1:identity:enrolmentToken', 'v1:identity:groupMembership', 'v1:accounts:account')`).Scan(&count))
	return count
}

// changed writes a newer version of a row with some of its values changed, as another node
// does: this one's engine is not told.
func (c ownerInvitationCast) changed(t *testing.T, id string, set string) {
	t.Helper()
	_, err := c.db.ExecContext(context.Background(), `INSERT INTO "MemoryNodes" (id,"createdAt","createdBy",concept,type,schema,payload,provenance)
		SELECT id, ?, "createdBy", concept, type, schema, payload || ?::jsonb, provenance FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`,
		time.Now().UTC().Truncate(time.Microsecond), set, id)
	require.NoError(t, err)
}

func (c ownerInvitationCast) people(t *testing.T) []*identity.UserRow {
	t.Helper()
	people, err := c.store.UsersByEmailIncludingInactive(c.system, c.invitee)
	require.NoError(t, err)
	return people
}

// THE LINK OPENS WHAT IT IS FOR: who invites whom, to which account and as what, and until
// when. Reading it changes nothing, so a mail program that opens links ahead uses nothing
// up. Accepting makes the person, at that role in that account, and gives the page a code
// that adds their first passkey. It is good for that and once, and so is the link.
func TestTheLinkOfAnInvitationOpensItAndLetsOnePersonIn(t *testing.T) {
	c := issueInvitation(t, "page", auth.AccountMember)
	page := c.opened(t, identity.Config{})
	before := c.versions(t)
	var offer *invitation.Offer
	for range 3 {
		var err error
		offer, err = page.Read(c.system, c.token)
		require.NoError(t, err)
	}
	require.Equal(t, before, c.versions(t), "reading the page wrote something")
	require.WithinDuration(t, time.Now().Add(invitation.DefaultTTL), offer.Until, time.Minute)
	offer.Until = time.Time{}
	require.Equal(t, &invitation.Offer{InvitedBy: c.clientOwner + "@example.test", Email: c.invitee, Account: "Acme", Role: auth.AccountMember}, offer)

	accepted, err := page.Accept(c.system, c.token, "203.0.113.7")
	require.NoError(t, err)
	people := c.people(t)
	require.Len(t, people, 1)
	require.Equal(t, accepted.UserId, people[0].ID)
	require.Equal(t, "viewer", people[0].Role, "the instance itself gives them nothing more")
	require.False(t, people[0].Internal, "nobody proved the address, so it says nothing of the person")
	require.Equal(t, memqlengine.BareShortId(accepted.InvitationId), people[0].LetInBy)
	require.True(t, people[0].AddressNotShown())
	var role string
	require.NoError(t, c.db.QueryRowContext(context.Background(),
		`SELECT payload->>'organizationRole' FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`,
		"v1:identity:groupMembership:acct-"+c.account+"-"+memqlengine.BareShortId(accepted.UserId)).Scan(&role))
	require.Equal(t, "member", role)
	row, state, err := c.enrolments.Resolve(c.system, accepted.EnrolmentCode, time.Now().UTC())
	require.NoError(t, err)
	require.Equal(t, enrolment.StateValid, state)
	require.Equal(t, accepted.UserId, row.UserId)

	c.addsAPasskey(t, accepted.UserId)
	c.isOver(t, page, "unknown_or_used")
}

// addsAPasskey gives a person a passkey, as the page does with the code it got.
func (c ownerInvitationCast) addsAPasskey(t *testing.T, person string) (passkey string) {
	t.Helper()
	passkey = "v1:identity:identity:passkey-" + c.account
	require.NoError(t, (&webauthn.Store{Engine: c.eng}).Create(c.system, "passkey-"+c.account, person, "Theirs",
		&webauthn.RegisteredCredential{CredentialId: "credential-" + c.account, PublicKey: "key", AAGUID: "test"}, person))
	t.Cleanup(func() {
		_, err := c.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?`, passkey)
		require.NoError(t, err)
	})
	return passkey
}

// isOver says that the link neither opens nor lets anybody in, and writes nothing.
func (c ownerInvitationCast) isOver(t *testing.T, page *invitation.Page, reason string) {
	t.Helper()
	before := c.versions(t)
	_, err := page.Read(c.system, c.token)
	require.ErrorIs(t, err, invitation.ErrNotRedeemable)
	_, err = page.Accept(c.system, c.token, "203.0.113.7")
	var refused *invitation.Refused
	require.ErrorAs(t, err, &refused)
	require.Equal(t, reason, refused.Reason)
	require.Equal(t, before, c.versions(t), "a link that is over wrote something")
}

// WHOEVER WAS LET IN AND HAS NO PASSKEY YET GOES ON WITH THE SAME LINK, until its own end:
// they closed the page, or the answer never reached them. They are the same person, in the
// place that they have, and get another code that adds a passkey. The one before it is over.
func TestTheSameLinkGoesOnUntilItsPersonHasAPasskey(t *testing.T) {
	c := issueInvitation(t, "goes-on", auth.AccountMember)
	page := c.opened(t, identity.Config{})
	offered, err := page.Read(c.system, c.token)
	require.NoError(t, err)
	first, err := page.Accept(c.system, c.token, "203.0.113.7")
	require.NoError(t, err)
	require.False(t, first.Again)
	person, before := c.people(t), c.versions(t)

	again, err := page.Read(c.system, c.token)
	require.NoError(t, err)
	require.Equal(t, offered, again)
	second, err := page.Accept(c.system, c.token, "203.0.113.7")
	require.NoError(t, err)
	require.True(t, second.Again)
	require.Equal(t, person, c.people(t))
	require.Equal(t, before+2, c.versions(t), "going on wrote more than the code that adds a passkey and the end of the last one")
	require.NotEqual(t, first.EnrolmentCode, second.EnrolmentCode)
	row, state, err := c.enrolments.Resolve(c.system, second.EnrolmentCode, time.Now().UTC())
	require.NoError(t, err)
	require.Equal(t, enrolment.StateValid, state)
	require.Equal(t, []string{first.UserId, second.InvitationId}, []string{row.UserId, row.InvitationId})
	_, state, err = c.enrolments.Resolve(c.system, first.EnrolmentCode, time.Now().UTC())
	require.NoError(t, err)
	require.Equal(t, enrolment.StateRevoked, state)
	second.EnrolmentCode, second.Again = first.EnrolmentCode, false
	require.Equal(t, first, second)

	// A passkey ends it, also one that was taken from them since: whoever finds the link
	// would come back with it.
	passkey := c.addsAPasskey(t, first.UserId)
	c.isOver(t, page, "unknown_or_used")
	c.changed(t, passkey, `{"active": false}`)
	c.isOver(t, page, "unknown_or_used")
}

// IT GOES ON FOR THE PERSON THAT IT LET IN, and only while nothing has ended it.
func TestTheSameLinkGoesOnForNobodyElse(t *testing.T) {
	for name, tc := range map[string]struct {
		reason string
		change func(t *testing.T, c ownerInvitationCast, person, invitationId string)
	}{
		"they showed their address": {change: func(t *testing.T, c ownerInvitationCast, person, _ string) {
			c.changed(t, person, `{"addressShownAt": "2026-05-02T08:00:00Z"}`)
		}},
		"they were suspended": {change: func(t *testing.T, c ownerInvitationCast, person, _ string) {
			c.changed(t, person, `{"active": false, "suspendedAt": "2026-05-02T08:00:00Z"}`)
			t.Cleanup(func() { c.changed(t, person, `{"active": true, "suspendedAt": ""}`) })
		}},
		"another invitation let them in": {change: func(t *testing.T, c ownerInvitationCast, person, _ string) {
			c.changed(t, person, `{"letInBy": "another"}`)
		}},
		// Whoever has the link would come to look after the instance with it.
		"they were made an administrator": {change: func(t *testing.T, c ownerInvitationCast, person, _ string) {
			c.changed(t, person, `{"role": "admin"}`)
		}},
		"they got a role that the instance made for itself": {change: func(t *testing.T, c ownerInvitationCast, person, _ string) {
			c.changed(t, person, `{"role": "people-desk"}`)
		}},
		"no link let them in": {change: func(t *testing.T, c ownerInvitationCast, person, _ string) {
			c.changed(t, person, `{"letInBy": ""}`)
		}},
		"it was withdrawn": {change: func(t *testing.T, c ownerInvitationCast, _, id string) {
			c.changed(t, id, `{"active": false, "status": "dismissed"}`)
		}},
		"its time is over": {change: func(t *testing.T, c ownerInvitationCast, _, id string) {
			c.changed(t, id, `{"expiresAt": "2026-01-01T00:00:00Z"}`)
		}},
		"their account took them out": {reason: "lapsed", change: func(t *testing.T, c ownerInvitationCast, person, _ string) {
			c.changed(t, "v1:identity:groupMembership:acct-"+c.account+"-"+memqlengine.BareShortId(person), `{"status": "removed"}`)
		}},
		"its inviter was suspended": {reason: "lapsed", change: func(t *testing.T, c ownerInvitationCast, _, _ string) {
			c.changed(t, "v1:identity:user:"+c.clientOwner, `{"active": false, "suspendedAt": "2026-05-02T08:00:00Z"}`)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			c := issueInvitation(t, "goes-on", auth.AccountMember)
			page := c.opened(t, identity.Config{})
			accepted, err := page.Accept(c.system, c.token, "203.0.113.7")
			require.NoError(t, err)
			_, err = page.Read(c.system, c.token)
			require.NoError(t, err, "precondition: the link goes on")
			tc.change(t, c, accepted.UserId, accepted.InvitationId)
			if tc.reason == "" {
				tc.reason = "unknown_or_used"
			}
			c.isOver(t, page, tc.reason)
		})
	}
}

// AN ACCEPTANCE THAT BROKE OFF IN THE MIDDLE IS FINISHED BY THE NEXT PRESS: the same person,
// the invitation used, and their place in the account.
func TestTheNextPressFinishesAnAcceptanceThatBrokeOff(t *testing.T) {
	for _, broke := range []string{"mutation markUserInvitationAccepted(", "mutation createEnrolmentToken("} {
		t.Run(broke, func(t *testing.T) {
			c := issueInvitation(t, "broke", auth.AccountMember)
			page := c.opened(t, identity.Config{})
			breaks := &breaksOnce{EngineExecutor: c.eng, at: broke}
			c.store.Engine, c.enrolments.Engine = breaks, breaks
			_, err := page.Accept(c.system, c.token, "203.0.113.7")
			require.ErrorIs(t, err, errBroke)
			left := c.people(t)
			require.Len(t, left, 1, "precondition: the person was made")

			_, err = page.Read(c.system, c.token)
			require.NoError(t, err)
			accepted, err := page.Accept(c.system, c.token, "203.0.113.7")
			require.NoError(t, err)
			require.Equal(t, left, c.people(t))
			require.Equal(t, left[0].ID, accepted.UserId)
			row, err := c.store.LookupInvitationByTokenHash(c.system, invitation.Hash(c.token))
			require.NoError(t, err)
			require.Equal(t, "accepted", row.Status)
			var role string
			require.NoError(t, c.db.QueryRowContext(context.Background(),
				`SELECT payload->>'organizationRole' FROM "MemoryNodes" WHERE id = ? ORDER BY "createdAt" DESC LIMIT 1`,
				"v1:identity:groupMembership:acct-"+c.account+"-"+memqlengine.BareShortId(accepted.UserId)).Scan(&role))
			require.Equal(t, "member", role)
			c.addsAPasskey(t, accepted.UserId)
			c.isOver(t, page, "unknown_or_used")
		})
	}
}

var errBroke = errors.New("the node stopped here")

// breaksOnce is the engine until it is asked for one statement. That one fails, once.
type breaksOnce struct {
	identity.EngineExecutor
	at string
}

func (b *breaksOnce) Execute(ctx context.Context, statement string) (*memqlengine.ExecuteResult, error) {
	if b.at != "" && strings.HasPrefix(statement, b.at) {
		b.at = ""
		return nil, errBroke
	}
	return b.EngineExecutor.Execute(ctx, statement)
}

// ONE INVITATION LETS ONE PERSON IN, and one address belongs to one person, however many
// tabs and nodes accept at the same moment. Each press of the link that let them in is
// theirs, and none of another link is.
func TestAnInvitationLetsOnePersonInHoweverManyAcceptIt(t *testing.T) {
	c := issueInvitation(t, "tabs", auth.AccountMember)
	// Another one for the same address, as when somebody invites a second time.
	row, err := c.store.LookupInvitationByTokenHash(c.system, invitation.Hash(c.token))
	require.NoError(t, err)
	second, hash, err := invitation.Mint()
	require.NoError(t, err)
	other := "v1:identity:invitation:second-" + c.account
	_, err = c.db.ExecContext(context.Background(), `INSERT INTO "MemoryNodes" (id,"createdAt","createdBy",concept,type,schema,payload,provenance)
		SELECT ?, "createdAt", "createdBy", concept, type, schema, payload || jsonb_build_object('tokenHash', ?::text), provenance FROM "MemoryNodes" WHERE id = ?`,
		other, hash, row.ID)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := c.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?`, other)
		require.NoError(t, err)
	})

	// The other node of the instance, with an engine and what it holds in memory of its own.
	elsewhere := c
	elsewhere.eng, err = memqlengine.New(c.db)
	require.NoError(t, err)
	elsewhere.eng.Logger = discardLogger()
	require.NoError(t, elsewhere.eng.Init(concept.DefaultRegistry()))
	elsewhere.store = &identity.Store{Engine: elsewhere.eng, Logger: discardLogger()}
	elsewhere.enrolments = &enrolment.Store{Engine: elsewhere.eng, Logger: discardLogger()}

	pages := []*invitation.Page{c.opened(t, identity.Config{}), elsewhere.opened(t, identity.Config{})}
	codes := []string{c.token, second}
	for _, page := range pages {
		for _, code := range codes {
			_, err := page.Read(c.system, code)
			require.NoError(t, err, "precondition: each link is good on each node")
		}
	}
	type result struct {
		invitation.AcceptResult
		link int
		err  error
	}
	results := make(chan result)
	const tries = 12
	for i := range tries {
		go func() {
			link := i / 2 % 2
			accepted, err := pages[i%2].Accept(c.system, codes[link], "203.0.113.7")
			results <- result{accepted, link, err}
		}()
	}
	made, good, links := 0, 0, map[int]int{}
	var given []string
	people := map[string]bool{}
	for range tries {
		r := <-results
		if r.err != nil {
			require.ErrorIs(t, r.err, invitation.ErrNotRedeemable)
			continue
		}
		links[r.link]++
		people[r.UserId] = true
		given = append(given, r.EnrolmentCode)
		if !r.Again {
			made++
		}
	}
	require.Equal(t, 1, made, "how many presses made somebody")
	require.Len(t, people, 1, "how many people were let in")
	require.Len(t, c.people(t), 1, "how many people have the address")
	require.Len(t, links, 1, "how many of the two links let somebody in: %v", links)
	for _, presses := range links {
		require.Equal(t, tries/2, presses, "how many presses of that link went on")
	}
	for _, code := range given {
		_, state, err := c.enrolments.Resolve(memqlengine.ContextWithFreshRead(c.system), code, time.Now().UTC())
		require.NoError(t, err)
		if state == enrolment.StateValid {
			good++
		}
	}
	require.LessOrEqual(t, good, 2, "the first code, and the last one of those who went on")
	require.Positive(t, good)
}

// AS MANY AS LIKE ACCEPT AT ONCE. Each of them waits for its address's turn and for the
// connections that its acceptance works on, and a node has ten of those. Whoever waits holds
// none that somebody else needs to go on, so all of them get in and nobody else on the node
// waits for them.
func TestTwentyPeopleAcceptAtOnceOnANodeWithTenConnections(t *testing.T) {
	const people = 20
	c := issueInvitation(t, "crowd", auth.AccountMember)
	svc, err := adminops.New(&adminops.Service{Engine: c.eng, Audit: &identity.SlogAuditLogger{Logger: discardLogger()}, Logger: discardLogger(),
		IdentityBaseURL: func(context.Context) string { return "https://identity.example.test" }})
	require.NoError(t, err)
	manager := "v1:identity:user:" + c.clientOwner
	asThem := auth.ContextWithToken(auth.ContextWithAccess(context.Background(), &auth.AccessContext{
		UserId: manager, PrimaryEmail: c.clientOwner + "@example.test", Role: "viewer",
	}), &auth.TokenInfo{Subject: manager})
	links := []string{c.token}
	for i := 1; i < people; i++ {
		another := c
		another.invitee = fmt.Sprintf("p%d-%s", i, c.invitee)
		removeWhatTheAcceptanceWrites(t, another)
		issued := svc.IssueUserInvitation(asThem, adminops.UserInvitation{Email: another.invitee, AccountId: c.account, AccountRole: "member"})
		require.True(t, issued.OK, issued.ErrorMessage)
		row := "v1:identity:invitation:" + memqlengine.BareShortId(issued.InvitationID)
		t.Cleanup(func() {
			_, err := c.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?`, row)
			require.NoError(t, err)
		})
		links = append(links, tokenFromInvitationURL(t, issued.InvitationURL))
	}
	page := c.opened(t, identity.Config{})
	c.db.SetMaxOpenConns(10)
	t.Cleanup(func() { c.db.SetMaxOpenConns(0) })

	ctx, cancel := context.WithTimeout(c.system, 30*time.Second)
	defer cancel()
	results := make(chan error)
	for _, link := range links {
		go func() {
			_, err := page.Accept(ctx, link, "203.0.113.7")
			results <- err
		}()
	}
	for range links {
		require.NoError(t, <-results)
	}
}

// WHAT CANNOT BE ACCEPTED IS ANSWERED LIKE WHAT NEVER WAS, whether it is read or accepted,
// and nothing is written. So whoever tries a link does not learn that there was an
// invitation. The refusal says which one it was, for the audit trail alone.
//
// WHAT THE ADDRESS IS ALREADY, NO OPENED LINK SAYS. Whoever may invite could else make a link
// for any address, open it and read from it who has an account. So it opens as every other
// one does, and is refused when somebody accepts it.
func TestALinkThatIsOverIsAnsweredLikeOneThatNeverWas(t *testing.T) {
	nothing := func(*testing.T, ownerInvitationCast, string) {}
	withOwnRoles(t, "elsewhere-editor", "elsewhere")
	for name, tc := range map[string]struct {
		role   auth.AccountRole
		code   func(string) string
		change func(t *testing.T, c ownerInvitationCast, invitationId string)
		opens  bool   // it is refused on accepting only
		reason string // what the trail says, "unknown_or_used" when it is empty
	}{
		"unknown":          {code: func(string) string { return invitation.TokenPrefix + strings.Repeat("a", invitation.TokenBodyChars) }, change: nothing},
		"no code":          {code: func(string) string { return "" }, change: nothing},
		"the row's digest": {code: invitation.Hash, change: nothing},
		"withdrawn": {change: func(t *testing.T, c ownerInvitationCast, id string) {
			c.changed(t, id, `{"active": false, "status": "dismissed"}`)
		}},
		"expired": {change: func(t *testing.T, c ownerInvitationCast, id string) {
			c.changed(t, id, `{"expiresAt": "2026-01-01T00:00:00Z"}`)
		}},
		"without an account": {reason: "names_no_account", change: func(t *testing.T, c ownerInvitationCast, id string) {
			c.changed(t, id, `{"accountRole": ""}`)
		}},
		"the account is closed": {reason: "lapsed", change: func(t *testing.T, c ownerInvitationCast, _ string) {
			c.changed(t, "v1:accounts:account:"+c.account, `{"status": "archived"}`)
		}},
		"its inviter is suspended": {reason: "lapsed", change: func(t *testing.T, c ownerInvitationCast, _ string) {
			c.changed(t, "v1:identity:user:"+c.clientOwner, `{"active": false, "suspendedAt": "2026-05-02T08:00:00Z"}`)
		}},
		"somebody has the address": {opens: true, reason: "address_in_use", change: func(t *testing.T, c ownerInvitationCast, _ string) {
			require.NoError(t, authtest.FromBefore(func() error {
				return c.store.CreateUserOnFirstLogin(c.system, "holder-"+c.account, "Holder", c.invitee, "viewer", false, identity.UserProfileSeed{})
			}))
		}},
		"its person is suspended": {opens: true, reason: "account_suspended", change: func(t *testing.T, c ownerInvitationCast, _ string) {
			holder := "holder-" + c.account
			require.NoError(t, authtest.FromBefore(func() error {
				return c.store.CreateUserOnFirstLogin(c.system, holder, "Holder", c.invitee, "viewer", false, identity.UserProfileSeed{})
			}))
			t.Cleanup(func() {
				_, err := c.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE id = ?`, "v1:identity:user:"+holder)
				require.NoError(t, err)
			})
			c.changed(t, "v1:identity:user:"+holder, `{"active": false, "suspendedAt": "2026-05-02T08:00:00Z"}`)
		}},
		// The rule was saved after the invitation was made.
		"the instance admits other domains only": {reason: "domain_not_allowed", change: func(t *testing.T, c ownerInvitationCast, _ string) {
			admits := func(mode identity.RegistrationMode) error {
				return c.store.PersistClusterSettings(c.system, identity.ClusterSettingsRow{RegistrationMode: string(mode), RegistrationDomains: "elsewhere.test", InternalDefaultRole: "writer"})
			}
			t.Cleanup(func() { require.NoError(t, admits(identity.RegistrationModeOpen)) })
			require.NoError(t, admits(identity.RegistrationModeDomainRestricted))
		}},
		// Whoever takes it has to show first that they read that address (byLink),
		// which nobody can show here.
		"an administrator of the instance": {reason: "address_not_shown", change: func(t *testing.T, c ownerInvitationCast, id string) {
			c.changed(t, id, `{"inviteeRole": "admin"}`)
		}},
		"a developer of the instance": {reason: "address_not_shown", change: func(t *testing.T, c ownerInvitationCast, id string) {
			c.changed(t, id, `{"inviteeRole": "developer"}`)
		}},
		// Its name and its rank say nothing of what it may do.
		"a role that the instance made for itself": {reason: "address_not_shown", change: func(t *testing.T, c ownerInvitationCast, id string) {
			c.changed(t, id, `{"inviteeRole": "people-desk"}`)
		}},
		"a role of another account": {reason: "address_not_shown", change: func(t *testing.T, c ownerInvitationCast, id string) {
			c.changed(t, id, `{"inviteeRole": "elsewhere-editor"}`)
		}},
		"an administrator, where only the account's role says so": {reason: "address_not_shown", change: func(t *testing.T, c ownerInvitationCast, id string) {
			c.changed(t, id, `{"accountId": "self", "accountRole": "admin"}`)
		}},
		"the same, with the account's whole id": {reason: "address_not_shown", change: func(t *testing.T, c ownerInvitationCast, id string) {
			c.changed(t, id, `{"accountId": "v1:accounts:account:self", "accountRole": "admin"}`)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.role == "" {
				tc.role = auth.AccountMember
			}
			c := issueInvitation(t, "over", tc.role)
			page := c.opened(t, identity.Config{})
			row, err := c.store.LookupInvitationByTokenHash(c.system, invitation.Hash(c.token))
			require.NoError(t, err)
			_, err = page.Read(c.system, c.token)
			require.NoError(t, err, "precondition: the link is good")
			tc.change(t, c, row.ID)
			code := c.token
			if tc.code != nil {
				code = tc.code(code)
			}
			before := c.versions(t)
			if tc.reason == "" {
				tc.reason = "unknown_or_used"
			}
			refusal := &invitation.Refused{Reason: tc.reason, InvitationId: row.ID}
			if tc.code != nil {
				refusal.InvitationId = ""
			}
			offer, err := page.Read(c.system, code)
			if tc.opens {
				require.NoError(t, err)
				require.Equal(t, c.invitee, offer.Email)
			} else {
				require.Equal(t, refusal, err)
				require.ErrorIs(t, err, invitation.ErrNotRedeemable)
				require.Nil(t, offer)
			}
			accepted, err := page.Accept(c.system, code, "203.0.113.7")
			require.Equal(t, refusal, err)
			require.Zero(t, accepted)
			require.Equal(t, before, c.versions(t), "something was written")
		})
	}
}

// withOwnRoles gives the instance the roles it is delivered with and two that people made:
// people-desk, which is the instance's, and one that is an account's own.
func withOwnRoles(t *testing.T, scoped, account string) {
	t.Helper()
	previous := auth.InstalledCapabilityCatalog()
	auth.SetCapabilityCatalog(ownRoles{scoped, account})
	t.Cleanup(func() { auth.SetCapabilityCatalog(previous) })
}

type ownRoles struct{ scoped, account string }

func (o ownRoles) Rank(slug string) (int, bool) {
	rank, known := map[string]int{"owner": 100, "developer": 80, "admin": 60, "people-desk": 50, "user": 40, "writer": 40, o.scoped: 30, "viewer": 20, "reader": 20}[slug]
	return rank, known
}
func (ownRoles) Name(slug string) string           { return slug }
func (ownRoles) Holds(slug, _, _ string) bool      { return slug == "people-desk" }
func (ownRoles) Grants(string) []auth.VerbResource { return nil }
func (o ownRoles) Active(slug string) bool         { _, known := o.Rank(slug); return known }
func (o ownRoles) Scope(slug string) string {
	if slug == o.scoped {
		return o.account
	}
	return ""
}

// BY A LINK SOMEBODY MAY COME IN WITH A ROLE THAT IS THE ACCOUNT'S OWN, which gives them
// nothing outside it.
func TestALinkGivesARoleOfItsAccount(t *testing.T) {
	c := issueInvitation(t, "own-role", auth.AccountMember)
	page := c.opened(t, identity.Config{})
	page.JoinsOrganization = func(_ context.Context, _ []string, account string) (bool, error) {
		return memqlengine.BareShortId(account) == c.account, nil
	}
	row, err := c.store.LookupInvitationByTokenHash(c.system, invitation.Hash(c.token))
	require.NoError(t, err)
	c.changed(t, row.ID, `{"inviteeRole": "acme-editor"}`)
	withOwnRoles(t, "acme-editor", "v1:accounts:account:"+c.account)
	_, err = page.Read(c.system, c.token)
	require.NoError(t, err)
	_, err = page.Accept(c.system, c.token, "203.0.113.7")
	require.NoError(t, err)
	require.Equal(t, "acme-editor", c.people(t)[0].Role)
}

// The domain of an address gives a role to people who showed that the address is theirs. A
// link shows nothing of the kind, also where the node knows the domain as its own.
func TestALinkGivesNothingForTheDomainOfItsAddress(t *testing.T) {
	c := issueInvitation(t, "own-domain", auth.AccountMember)
	page := c.opened(t, identity.Config{})
	page.InternalEmail, page.InternalDefaultRole = func(string) bool { return true }, "admin"
	row, err := c.store.LookupInvitationByTokenHash(c.system, invitation.Hash(c.token))
	require.NoError(t, err)
	c.changed(t, row.ID, `{"inviteeRole": ""}`)
	_, err = page.Accept(c.system, c.token, "203.0.113.7")
	require.NoError(t, err)
	person := c.people(t)[0]
	require.Equal(t, "reader", person.Role)
	require.False(t, person.Internal)
}

// NOBODY COMES TO OWN AN ACCOUNT BY A LINK: whoever opened it first would. Somebody who
// follows a letter to the address does.
func TestALinkGivesNobodyAnAccount(t *testing.T) {
	c := issueOwnerInvitation(t, "owner-link")
	page := c.opened(t, identity.Config{})
	c.isOver(t, page, "address_not_shown")
	row, err := c.store.LookupInvitationByTokenHash(c.system, invitation.Hash(c.token))
	require.NoError(t, err)
	_, err = invitation.PrepareConfirmed(c.system, page.AcceptDeps, row.ID, c.invitee)
	require.NoError(t, err)
}

// AN INVITATION THAT IS CALLED OFF WHILE IT IS ACCEPTED LETS NOBODY IN. What was asked before
// may be from a moment ago, so it is read again before the person is made, whichever way it
// is accepted: on its page, or by a letter that was sent for it.
func TestAnInvitationCalledOffMeanwhileLetsNobodyIn(t *testing.T) {
	c := issueInvitation(t, "meanwhile", auth.AccountMember)
	row, err := c.store.LookupInvitationByTokenHash(c.system, invitation.Hash(c.token))
	require.NoError(t, err)
	page := c.opened(t, identity.Config{})
	confirmed, err := invitation.PrepareConfirmed(c.system, page.AcceptDeps, row.ID, c.invitee)
	require.NoError(t, err)
	asked, ask := 0, page.AccountAcceptable
	page.AccountAcceptable = func(ctx context.Context, row *identity.InvitationRow) error {
		if asked++; asked == 2 { // the last question before the person is made
			defer c.changed(t, row.ID, `{"active": false, "status": "dismissed"}`)
		}
		return ask(ctx, row)
	}
	_, err = page.Accept(c.system, c.token, "203.0.113.7")
	require.ErrorIs(t, err, invitation.ErrNotRedeemable)
	require.Equal(t, 2, asked)
	require.ErrorIs(t, confirmed.Spend(c.system, "meanwhile-"+c.account, "Somebody"), invitation.ErrNotRedeemable)
	require.Empty(t, c.people(t))
}

// A LINK THAT CANNOT BE READ JUST NOW IS NOT OVER: the person is told to try again, and
// not to ask for another one.
func TestALinkThatCannotBeReadIsNotOver(t *testing.T) {
	c := issueInvitation(t, "unread", auth.AccountMember)
	broken := errors.New("the rows cannot be read")
	for name, page := range map[string]*invitation.Page{
		"its account": func() *invitation.Page {
			page := c.opened(t, identity.Config{})
			page.AccountAcceptable = func(context.Context, *identity.InvitationRow) error { return fmt.Errorf("asking: %w", broken) }
			return page
		}(),
		"any row": func() *invitation.Page {
			page := c.opened(t, identity.Config{})
			page.Store = &identity.Store{Engine: unreadable{broken}, Logger: discardLogger()}
			return page
		}(),
	} {
		_, err := page.Read(c.system, c.token)
		require.ErrorIs(t, err, broken, name)
		require.NotErrorIs(t, err, invitation.ErrNotRedeemable, name)
		_, err = page.Accept(c.system, c.token, "")
		require.ErrorIs(t, err, broken, name)
		require.NotErrorIs(t, err, invitation.ErrNotRedeemable, name)
	}
	require.Empty(t, c.people(t))
}

type unreadable struct{ failure error }

func (u unreadable) Execute(context.Context, string) (*memqlengine.ExecuteResult, error) {
	return nil, u.failure
}
