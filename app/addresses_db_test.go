package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	identityhttp "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/oidc"
)

// letterBox takes the sign-in letters that a node mails.
type letterBox chan magiclink.SendInput

func (b letterBox) SendMagicLink(_ context.Context, letter magiclink.SendInput) error {
	b <- letter
	return nil
}

func (letterBox) SendSignInDisabledNotice(context.Context, magiclink.NoticeInput) error { return nil }

// mailsLetters has the sign-in routes mail their letters into the box that it gives.
func (n *ruleNode) mailsLetters(server *identityhttp.Server) letterBox {
	letters := make(letterBox, 4)
	server.BrowserIssuer = &magiclink.Issuer{Cfg: server.Cfg, Store: n.store, Sender: letters,
		IsBootstrapped: func(context.Context) bool { return true }}
	return letters
}

// byEmail is what a browser gets of a route for signing in by letter, with the cookies that it
// has kept.
func byEmail(t *testing.T, door, step string, says map[string]string, kept ...*http.Cookie) *http.Response {
	t.Helper()
	body, err := json.Marshal(says)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, "http://"+door+"/auth/email/"+step, bytes.NewReader(body))
	require.NoError(t, err)
	asBehindTheProxy(req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", interfaceOrigin)
	for _, cookie := range kept {
		req.AddCookie(cookie)
	}
	answer, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.NoError(t, answer.Body.Close())
	return answer
}

// byLetter is whom the letter signs in that somebody asks for with an address as they write it.
func (n *ruleNode) byLetter(t *testing.T, door string, letters letterBox, written string) string {
	t.Helper()
	asked := byEmail(t, door, "request", map[string]string{"email": written})
	require.Equal(t, http.StatusNoContent, asked.StatusCode)
	select {
	case letter := <-letters:
		_, token, _ := strings.Cut(letter.LinkURL, "#signin=")
		return n.withItsCookies(t, byEmail(t, door, "complete", map[string]string{"token": token}, asked.Cookies()...))
	case <-time.After(patient):
		return "nobody, since no letter came"
	}
}

// overBoth is each of these people over the stream and over HTTP.
func overBoth(people []*rulePerson) (asks []func(*testing.T, string) ruleAnswer) {
	for _, p := range people {
		asks = append(asks, p.overTheStream, p.overHTTP)
	}
	return asks
}

// secret is the one of somebody's secrets that has this name.
func (n *ruleNode) secret(t *testing.T, name string, whose *rulePerson, invites string) aSecret {
	t.Helper()
	all := n.secrets(t, whose, invites)
	at := slices.IndexFunc(all, func(one aSecret) bool { return one.name == name })
	require.GreaterOrEqual(t, at, 0, "there is no secret %q", name)
	return all[at]
}

// somebodyWith stores somebody with this address as it is written here, whoever else has it.
// Where places decide nobody is there without a role, so the owner adds them with one and with an
// address of their own, and the server changes that.
func (n *ruleNode) somebodyWith(t *testing.T, id, address string) *rulePerson {
	t.Helper()
	if auth.PlacesDecide() {
		added := n.owner.overTheStream(t, rendered("mutation", "createUser", n.withARole(t, map[string]any{
			"userId": id, "displayName": "Somebody", "primaryEmail": id + "@added.test"})))
		require.Empty(t, added.refused)
		n.change(t, personKind+":"+id, map[string]any{"primaryEmail": address})
		return &rulePerson{signedIn: signedIn{user: personKind + ":" + id}}
	}
	_, err := n.app.engine.Execute(standingWriter(), rendered("mutation", "createUserOnFirstLogin", map[string]any{
		"userId": id, "displayName": "Somebody", "primaryEmail": address, "role": "viewer", "internal": false}))
	require.NoError(t, err)
	return &rulePerson{signedIn: signedIn{user: personKind + ":" + id}}
}

// HOWEVER AN ADDRESS IS WRITTEN, IT SIGNS IN THE PERSON WHOSE IT IS.
//
// A phone writes the first letter of an address as a capital, and a company's directory often has
// a capital for each name. A letter is asked for in small letters, and it finds whoever has the
// address in just those. So whoever comes in has theirs in small letters: when an administrator
// adds them by hand, over the stream or over HTTP, when they are invited, and when the directory is
// the first to let them in. Each of them signs in with a letter where nobody may register, and
// with the directory, which writes the address with its capitals.
func TestAnAddressSignsItsPersonInHoweverItIsWritten(t *testing.T) {
	bothWays(t, anAddressSignsItsPersonInHoweverItIsWritten)
}

func anAddressSignsItsPersonInHoweverItIsWritten(t *testing.T) {
	n := startRuleNode(t)
	server, door := n.signInRoutes(t)
	server.Cfg.RegistrationMode = identity.RegistrationModeInviteOnly
	letters := n.mailsLetters(server)
	vouches := func(t *testing.T, subject, address string) string {
		t.Helper()
		return n.vouchedFor(t, server, oidc.Claims{Issuer: directoryIssuer, Subject: subject, Email: address, EmailVerified: true})
	}
	byHand := func(over func(*testing.T, string) ruleAnswer) func(*testing.T, string, string) string {
		return func(t *testing.T, id, address string) string {
			t.Helper()
			// A phone writes a blank after a word that it completes, too.
			got := over(t, rendered("mutation", "createUser", n.withARole(t, map[string]any{"userId": id, "displayName": "Added", "primaryEmail": address + " "})))
			require.Empty(t, got.refused, got.route)
			return personKind + ":" + id
		}
	}
	for name, comesIn := range map[string]func(t *testing.T, id, address string) string{
		"added by an admin over the stream": byHand(n.admin.overTheStream),
		"added by another over HTTP":        byHand(n.administrators()[1].overHTTP),
		"invited": func(t *testing.T, id, address string) string {
			sent := n.secret(t, "an invitation", n.owner, strings.ToLower(address)) // as it is kept when it is issued
			sent.makes(t, id)
			return sent.opens(t)
		},
		"let in by the directory": func(t *testing.T, id, address string) string {
			server.Cfg.RegistrationMode = identity.RegistrationModeDirectory
			defer func() { server.Cfg.RegistrationMode = identity.RegistrationModeInviteOnly }()
			return vouches(t, id, address)
		},
	} {
		if name == "let in by the directory" && auth.PlacesDecide() {
			continue // it lets nobody new in there, because nobody says their roles
		}
		t.Run(name, func(t *testing.T) {
			id := strings.ReplaceAll(name, " ", "-")
			address := "First.Last-" + id + "@Example.test"
			person := comesIn(t, id, address)
			require.NotEmpty(t, person)
			assert.Equal(t, person, n.byLetter(t, door, letters, address), "whom a letter signs in")
			assert.Equal(t, person, vouches(t, "another subject for "+id, address), "whom the directory signs in")
			assert.Equal(t, []string{person}, n.withTheAddress(t, address), "the people with that address")
		})
	}
}

// WHOEVER HAS CAPITALS IN THEIR ADDRESS IS FOUND WITH THEM.
//
// The store takes an address in any letters, and two people may have the same one but for its
// capitals. The directory finds whoever has it as the directory writes it, and otherwise whoever
// has it in small letters. A letter finds the latter alone. Nobody else is taken for the person,
// not while they are suspended either. An administrator's link signs in whoever neither of them
// finds.
func TestSomebodyWithCapitalsInTheirAddressIsFoundWithThem(t *testing.T) {
	bothWays(t, somebodyWithCapitalsInTheirAddressIsFoundWithThem)
}

func somebodyWithCapitalsInTheirAddressIsFoundWithThem(t *testing.T) {
	n := startRuleNode(t)
	server, door := n.signInRoutes(t)
	letters := n.mailsLetters(server)
	system := identity.ContextWithSystemCredentialActor(context.Background())
	const capitals, small, alone, kiosk = personKind + ":capitals", personKind + ":small", personKind + ":alone", personKind + ":kiosk"
	// Whoever has the capitals comes after whoever has not, so they are the first that a read of
	// everybody with the address gives.
	people := []struct{ person, address string }{
		{small, "first.last@example.test"}, {capitals, "First.Last@Example.test"}, {alone, "Only.Capitals@Example.test"}, {kiosk, "kiosk@example.test"}}
	for _, one := range people {
		n.somebodyWith(t, strings.TrimPrefix(one.person, personKind+":"), one.address)
	}
	sent := 0
	vouches := func(address string) string { // for somebody whom it has not sent before, so that the address decides
		t.Helper()
		sent++
		return n.vouchedFor(t, server, oidc.Claims{Issuer: directoryIssuer, Subject: fmt.Sprintf("sent-%d", sent), Email: address, EmailVerified: true})
	}

	byEmail(t, door, "request", map[string]string{"email": "Only.Capitals@Example.test"})
	for _, one := range people {
		found, err := n.store.LookupUserByEmail(system, one.address)
		require.NoError(t, err)
		require.NotNil(t, found, one.address)
		assert.Equal(t, one.person, found.ID, "who has %s", one.address)
		assert.Equal(t, one.person, vouches(one.address), "whom the directory signs in as %s", one.address)
	}
	assert.Equal(t, small, vouches("FIRST.LAST@EXAMPLE.TEST"), "whom the directory signs in")
	assert.Empty(t, vouches("only.capitals@example.test"), "whom the directory signs in")
	assert.NotEqual(t, kiosk, vouches("\u212Aiosk@example.test"), "a kelvin sign is no k")
	for _, address := range []string{"First.Last@Example.test", "first.last@example.test"} {
		assert.Equal(t, small, n.byLetter(t, door, letters, address), "whom a letter to %s signs in", address)
	}
	assert.Empty(t, letters, "the letters to anybody else")

	n.suspend(t, &rulePerson{signedIn: signedIn{user: capitals}}, true)
	assert.Empty(t, vouches("First.Last@Example.test"), "whom the directory signs in while they are suspended")
	assert.Equal(t, small, vouches("first.last@example.test"), "whom the directory signs in")

	link := n.secret(t, "an enrolment link", &rulePerson{signedIn: signedIn{user: alone}}, "")
	link.makes(t, "from-an-administrator")
	assert.Equal(t, alone, link.opens(t), "whom an administrator's link signs in")
}

// NOBODY IS ADDED FOR AN ADDRESS THAT SOMEBODY HAS.
//
// An address signs one person in. So whoever adds people by hand is told when it is somebody's: with
// one code when that person has an account, and with another when they are suspended and can be let in
// again. It is theirs in any letters, and the server gets the same answer before it makes somebody
// itself. Nobody is added by it, and a letter goes on signing in whoever has the address. One that
// nobody has is free, as is one whose person was deleted, and whoever adds the same person twice
// is told so the second time.
func TestNobodyIsAddedForAnAddressThatSomebodyHas(t *testing.T) {
	bothWays(t, nobodyIsAddedForAnAddressThatSomebodyHas)
}

func nobodyIsAddedForAnAddressThatSomebodyHas(t *testing.T) {
	n := startRuleNode(t)
	server, door := n.signInRoutes(t)
	letters := n.mailsLetters(server)
	const inUse, suspended = "address_in_use", "account_suspended"
	says := map[string]string{inUse: "somebody who has an account", suspended: "somebody who is suspended and can be let in again"}

	owners := n.addressOf(t, n.owner.user)
	n.somebodyWith(t, "capitals", "Only.Capitals@Example.test ")
	n.suspend(t, n.somebodyWith(t, "away", "away@example.test"), true)
	// Three people have one address, and the one in the middle may come in.
	for i, id := range []string{"shared-1", "shared-2", "shared-3"} {
		if them := n.somebodyWith(t, id, "shared@example.test"); i != 1 {
			n.suspend(t, them, true)
		}
	}
	n.change(t, n.somebodyWith(t, "closed", "closed@example.test").user, map[string]any{"active": false})
	gone := n.somebodyWith(t, "gone", "gone@example.test")
	_, err := n.app.engine.Execute(standingWriter(), rendered("mutation", "deleteUserHard", map[string]any{"userId": gone.user}))
	require.NoError(t, err)

	add := func(id, address, role string) string {
		return rendered("mutation", "createUser", n.withARole(t, map[string]any{"userId": id, "displayName": "Added", "primaryEmail": address, "role": role}))
	}
	for i, one := range []struct{ whose, address, code string }{
		{"the owner's", owners, inUse},
		{"the owner's, with a capital and a blank", strings.ToUpper(owners[:1]) + owners[1:] + " ", inUse},
		{"somebody's who has it with capitals and a blank", "only.capitals@example.test", inUse},
		{"somebody's who is suspended", "away@example.test", suspended},
		{"somebody's who is suspended, with a capital", "Away@example.test", suspended},
		{"somebody's who is active, and theirs who are suspended", "shared@example.test", inUse},
		{"theirs no more whose account is closed", "closed@example.test", ""},
		{"theirs no more who was deleted", "gone@example.test", ""},
		{"nobody's, and a part of the owner's", owners[1:], ""},
		{"nobody's", "unused@example.test", ""},
	} {
		t.Run(one.whose, func(t *testing.T) {
			holder, err := n.store.HolderOfAddress(standingWriter(), one.address)
			require.NoError(t, err)
			told := ""
			if holder != nil {
				told, _ = holder.AddressRefusal()
			}
			assert.Equal(t, one.code, told, "what the server is told before it makes somebody itself")

			code := one.code
			for j, over := range overBoth(n.administrators()[1:]) {
				people, id := n.stored(t, personKind), fmt.Sprintf("added-%d-%d", i, j)
				got := over(t, add(id, one.address, "reader"))
				if code == "" {
					require.Empty(t, got.refused, got.route)
					assert.Contains(t, n.withTheAddress(t, one.address), personKind+":"+id, "the people with that address")
					code = inUse // from now on it is theirs
					continue
				}
				refusedWith(t, got, "FailedPrecondition", code, got.route)
				assert.Contains(t, got.refused, says[code], "%s: what the log says", got.route)
				assert.Equal(t, people, n.stored(t, personKind), "%s: the people", got.route)
			}
		})
	}
	assert.Equal(t, n.owner.user, n.byLetter(t, door, letters, owners), "whom a letter signs in")

	// Whoever may not add the person at all is told that, and nothing about the address.
	for _, one := range []struct {
		p         *rulePerson
		role, why string
	}{{n.writer, "reader", "requires the create on principal capability"}, {n.admin, "admin", "role_above_caller"}} {
		if auth.PlacesDecide() && one.p == n.admin {
			continue // whoever is added is a member, and no role is given
		}
		for _, got := range one.p.everyRoute(t, add("not-theirs-to-add", owners, one.role)) {
			assert.Contains(t, got.refused, one.why, "%s, as the %s", got.route, one.p.role)
			assert.NotContains(t, got.text+got.refused, inUse, "%s, as the %s", got.route, one.p.role)
		}
	}
}

// WHOEVER IS ADDED BY HAND HAS ONE ADDRESS, OR NONE. Whatever is mailed to them goes to it, and a
// letter signs in whoever has it, so text that is no address is refused, and so are two of them.
// Blanks around it are no part of it.
func TestWhoeverIsAddedByHandHasOneAddressOrNone(t *testing.T) {
	bothWays(t, whoeverIsAddedByHandHasOneAddressOrNone)
}

func whoeverIsAddedByHandHasOneAddressOrNone(t *testing.T) {
	n := startRuleNode(t)
	for i, one := range []struct {
		written, kept string
		refused       bool
	}{
		{written: "one%d@example.test", kept: "one%d@example.test"},
		{written: "\t Two%d@Example.test \n", kept: "two%d@example.test"},
		{written: "zoë+notes_%d@exämple.test", kept: "zoë+notes_%d@exämple.test"},
		{written: "o'brien.%d@localhost", kept: "o'brien.%d@localhost"},
		{written: ""}, {written: " "},
		{written: "somebody", refused: true},
		{written: "@example.test", refused: true},
		{written: "one@", refused: true},
		{written: "one@two@example.test", refused: true},
		{written: "one more@example.test", refused: true},
		{written: "one@example.test two@example.test", refused: true},
		{written: "one@example.test,two", refused: true},
		{written: "one@example.test;", refused: true},
		{written: "one@example.test\ntwo", refused: true},
		{written: "<one@example.test>", refused: true},
		{written: "One <one@example.test>", refused: true},
		{written: "mailto:one@example.test", refused: true},
		{written: "one@example.test:", refused: true},
	} {
		t.Run(fmt.Sprintf("%q", one.written), func(t *testing.T) {
			for j, over := range []func(*testing.T, string) ruleAnswer{n.admin.overTheStream, n.admin.overHTTP, n.owner.overTheStream, n.owner.overHTTP} {
				people, id := n.stored(t, personKind), fmt.Sprintf("by-hand-%d-%d", i, j)
				got := over(t, rendered("mutation", "createUser", n.withARole(t, map[string]any{"userId": id, "displayName": "Added", "primaryEmail": strings.ReplaceAll(one.written, "%d", fmt.Sprint(j))})))
				if one.refused {
					assert.Regexp(t, `argument validation failed: argument \\?"primaryEmail\\?"`, got.refused, got.route)
					assert.Equal(t, people, n.stored(t, personKind), "%s: the people", got.route)
					continue
				}
				require.Empty(t, got.refused, got.route)
				assert.Equal(t, strings.ReplaceAll(one.kept, "%d", fmt.Sprint(j)), n.stored(t, personKind)[personKind+":"+id]["primaryEmail"], got.route)
			}
		})
	}
}
