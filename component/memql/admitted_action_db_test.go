package memql

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// The kinds of the app "letters" and of another one, a kind of personal things that is no
// app's, and one that the people of an account share and that is no app's either.
const (
	actionLetter = "v1:letters:letter"
	actionSlip   = "v1:letters:slip"
	actionParcel = "v1:letters:parcel"
	actionNote   = "v1:letters:note"
	actionBoard  = "v1:letters:pinboard"
	actionDraft  = "v1:letters:draft"
)

const actionConcepts = `/// A letter of the app.
@rowAuthz(owner="ownerUserId", account="accountId")
@belongsTo(account, stated)
concept letter {
  ownerUserId string
  accountId   string
  text        string!
}

/// A slip, which is filed under the account of the call that makes it.
@rowAuthz(owner="ownerUserId", account="accountId")
@belongsTo(account)
concept slip {
  ownerUserId string
  accountId   string
  text        string!
}

/// A parcel, which is another app's.
@rowAuthz(owner="ownerUserId", account="accountId")
@belongsTo(account, stated)
concept parcel {
  ownerUserId string
  accountId   string
  text        string!
}

/// Somebody's own note.
@rowAuthz(owner="ownerUserId")
@belongsTo(cluster)
concept note {
  ownerUserId string
  text        string!
}

/// A draft, which records an account and is its owner's alone.
@rowAuthz(owner="ownerUserId")
@belongsTo(account, stated)
concept draft {
  ownerUserId string
  accountId   string
  text        string!
}

/// A pinboard, which the people of its account read.
@rowAuthz(owner="ownerUserId", account="accountId")
@belongsTo(account, stated)
concept pinboard {
  ownerUserId string
  accountId   string
  text        string!
}
`

// actionMutations has, for each kind, a mutation that makes a row of the caller's and one
// that changes a row. Neither says who may call it.
func actionMutations() string {
	var b strings.Builder
	write := func(kind, name, above, account string) {
		fmt.Fprintf(&b, "/// Makes one.\n%s@actor\nmutation %s %s {\n  args {\n    id string!\n    text string!\n  }\n  insert {\n    id: args.id\n    ownerUserId: actor.userId\n%s    text: args.text\n  }\n}\n\n", above, kind, name, account)
	}
	const self = "    accountId: \"self\"\n"
	write("letter", "jotLetter", "", self)
	write("letter", "writeLetter", "@requiresCapability(\"execute\", \"app:letters/write\")\n", self)
	write("letter", "flooredLetter", "@requiresRank(\"user\")\n", self)
	write("slip", "writeSlip", "@requiresCapability(\"execute\", \"app:letters/write\")\n", "")
	write("parcel", "jotParcel", "", self)
	write("note", "keepNote", "", "")
	write("pinboard", "pinBoard", "", self)
	for _, kind := range []string{"letter", "slip", "note", "pinboard"} {
		fmt.Fprintf(&b, "/// Changes one.\nmutation %s change%s {\n  args {\n    id string!\n    text string!\n  }\n  update {\n    id: args.id\n    text: args.text\n  }\n}\n\n", kind, kind)
	}
	return b.String()
}

const actionBuiltins = `/// Writes letters.
@executor("integration.letters.write")
@requiresCapability("execute", "app:letters/write")
builtin lettersWrite {
  of any
}

/// Sends letters.
@executor("integration.letters.send")
@requiresCapability("execute", "app:letters/send")
builtin lettersSend { }

/// Reads a letter out, which takes no right.
@executor("integration.letters.plain")
builtin lettersPlain {
  of string
}

/// Looks at letters.
@executor("integration.letters.look")
@requiresCapability("read", "app:letters")
builtin lettersLook { }

/// Looks a letter over, which is another app's action.
@executor("integration.letters.review")
@requiresCapability("execute", "app:letters/review")
builtin lettersReview { }
`

const actionQueries = `/// Every draft.
query draft everyDraft {
  filter row => row.id != ""
}
`

const actionLogics = `/// Makes the round of the letters.
@requiresCapability("execute", "app:letters/write")
logic lettersRound {
  args {
    of any
  }
  return args.of
}
`

// lettersApp is the app: what each of its actions does is the test's to say.
type lettersApp struct {
	*MemQLEngine
	other *MemQLEngine // another node over the same rows
	does  map[string]func(ctx context.Context) error
}

func (a *lettersApp) IntegrationName() string { return "letters" }

func (a *lettersApp) Capabilities() []IntegrationCapability {
	var all []IntegrationCapability
	for _, name := range []string{"write", "send", "look", "review", "plain"} {
		all = append(all, IntegrationCapability{Name: name, Handler: func(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
			if do := a.does[name]; do != nil {
				return nil, do(ctx)
			}
			return nil, nil
		}})
	}
	return all
}

// newLettersApp is an engine with the app where places decide. In it are "member", with
// "letters/see" and "letters/write", "ticked", with every tick, "manager", "bare", with
// nothing ticked, and "primary-owner", who is the Owner.
func newLettersApp(t *testing.T) *lettersApp {
	t.Helper()
	opens := func(id, needs string, rights ...auth.VerbResource) auth.Permission {
		return auth.Permission{ID: id, Says: id, For: auth.ForTeam, Money: auth.NotMoney, Needs: needs, Opens: rights}
	}
	does := func(verb, resource string) auth.VerbResource {
		return auth.VerbResource{Verb: verb, Resource: resource}
	}
	for _, app := range []string{"letters", "parcels", "reviews"} {
		t.Cleanup(func() { auth.UnregisterPermissions(app) })
	}
	auth.RegisterPermissions("letters", auth.Own,
		opens("see", "", does(auth.VerbRead, "app:letters")),
		opens("write", "see", does(auth.VerbExecute, "app:letters/write")),
		opens("send", "see", does(auth.VerbExecute, "app:letters/send")))
	auth.RegisterPermissions("parcels", auth.Own,
		opens("see", "", does(auth.VerbRead, "app:parcels")),
		opens("pack", "see", does(auth.VerbExecute, "app:parcels/pack")))
	auth.RegisterPermissions("reviews", auth.Own,
		opens("review", "", does(auth.VerbExecute, "app:letters/review")))

	sharedReadMergeEngine(t) // starts without the app, which other tests do not know
	before := memorynodes.All()
	t.Cleanup(func() { memorynodes.ReplaceAll(before) })
	seeds := deskSeeds + deskGives("letters-write", "app:letters/write") + deskGives("letters-send", "app:letters/send") +
		deskGives("letters-review", "app:letters/review") +
		"@description(\"owner: the letters.\")\nseed capability letters-see { roleSlug: \"owner\"  verb: \"read\"  resourceType: \"app:letters\"  predefined: true }\n"
	registerPack(t, "letters", map[string]string{"concepts.memql": actionConcepts, "mutations.memql": actionMutations(), "builtins.memql": actionBuiltins, "logic.memql": actionLogics, "queries.memql": actionQueries, "seeds.memql": seeds})
	_, skips, err := LoadUnifiedConceptsWithSkips(nil)
	require.NoError(t, err)
	require.Empty(t, skips)
	RegisterOrganizationOwned(actionLetter, "app:letters")
	RegisterOrganizationOwned(actionParcel, "app:parcels")
	t.Cleanup(func() { UnregisterOrganizationOwned(actionLetter); UnregisterOrganizationOwned(actionParcel) })

	e, other, _ := boundaryFixture(t)
	a := &lettersApp{MemQLEngine: e, other: other, does: map[string]func(context.Context) error{}}
	require.NoError(t, e.RegisterIntegration(a))
	e.SetLogicRunner(&logicsRun{})
	for _, name := range []string{"jotLetter", "writeLetter", "writeSlip", "flooredLetter", "jotParcel", "keepNote", "pinBoard", "lettersWrite", "lettersReview", "lettersRound"} {
		_, ok := e.Functions().Lookup(name)
		require.True(t, ok, "%s was not loaded", name)
	}

	seedGroup(t, e, "acct-self", "Primary", "account", "self")
	for _, person := range []string{"ticked", "manager", "bare"} {
		seedPrincipal(t, e, person, auth.Role("viewer"))
	}
	for _, person := range []string{"member", "ticked", "manager", "bare"} {
		placeStaff(t, e, "self", person, auth.AccountMember)
	}
	placesDecide(t, e)
	changePerson(t, e, "manager", `{place: "manager"}`)
	ticks := map[string][]string{"member": {"letters/see", "letters/write"},
		"ticked": {"letters/see", "letters/write", "letters/send", "parcels/see", "parcels/pack", "reviews/review"}}
	for person, all := range ticks {
		for _, tick := range all {
			setTick(t, e, person, tick, true)
		}
	}
	return a
}

// as is one request of somebody's own.
func (a *lettersApp) as(t *testing.T, person string) context.Context {
	t.Helper()
	return request(a.MemQLEngine, signedInOn(t, a.MemQLEngine, person))
}

// runs is what a statement ends with.
func (a *lettersApp) runs(ctx context.Context, format string, args ...any) error {
	_, err := a.Execute(ctx, fmt.Sprintf(format, args...))
	return err
}

// makes stores one row with a mutation that says nothing of who may call it.
func (a *lettersApp) makes(ctx context.Context, mutation, id string) error {
	return a.runs(ctx, `mutation %s(id: %s, text: "x")`, mutation, langparser.QuoteString(id))
}

// action calls a builtin of the app, which does what it is told.
func (a *lettersApp) action(ctx context.Context, name string, do func(ctx context.Context) error) error {
	a.does[name] = do
	defer delete(a.does, name)
	return a.runs(ctx, "builtin letters%s()", strings.ToUpper(name[:1])+name[1:])
}

func (a *lettersApp) stored(t *testing.T, concept, id string) map[string]any {
	t.Helper()
	row, found, err := authorityRow(context.Background(), a.database(), concept, id)
	require.NoError(t, err)
	if !found {
		return nil
	}
	return accountRowPayload(row)
}

const notYours = "organization_forbidden"

func TestAnActionWritesInItsOwnApp(t *testing.T) {
	a := newLettersApp(t)
	for _, person := range []string{"member", "manager", "primary-owner"} {
		require.NoError(t, a.action(a.as(t, person), "write", func(ctx context.Context) error {
			return a.makes(ctx, "jotLetter", "in-"+person)
		}), person)
		assert.Equal(t, person, BareShortId(stringFromAny(a.stored(t, actionLetter, "in-"+person)["ownerUserId"])), "it is theirs")
		require.NoError(t, a.runs(a.as(t, person), `mutation writeLetter(id: "said-%s", text: "x")`, person), "a mutation that asks for the right")
	}
	// The other app's record is not the action's, though its person may do that there as well.
	setTick(t, a.MemQLEngine, "member", "parcels/see", true)
	setTick(t, a.MemQLEngine, "member", "parcels/pack", true)
	for _, person := range []string{"member", "manager"} {
		err := a.action(a.as(t, person), "write", func(ctx context.Context) error { return a.makes(ctx, "jotParcel", "parcel-"+person) })
		require.ErrorContains(t, err, notYours, person)
		assert.Nil(t, a.stored(t, actionParcel, "parcel-"+person))
	}
	// Nor is one that asks to read.
	require.ErrorContains(t, a.action(a.as(t, "member"), "look", func(ctx context.Context) error { return a.makes(ctx, "jotLetter", "looked") }), notYours)
	// An app that has a right in another one's name writes that one's records with it.
	require.NoError(t, a.action(a.as(t, "ticked"), "review", func(ctx context.Context) error { return a.makes(ctx, "jotLetter", "reviewed") }))
	require.ErrorContains(t, a.action(a.as(t, "ticked"), "review", func(ctx context.Context) error { return a.makes(ctx, "jotParcel", "reviewed") }), notYours)
	// Without the tick nothing runs, and a floor lends nothing.
	require.ErrorIs(t, a.action(a.as(t, "bare"), "write", func(ctx context.Context) error { return a.makes(ctx, "jotLetter", "bare") }), ErrCapabilityNotHeld)
	require.ErrorContains(t, a.makes(a.as(t, "ticked"), "flooredLetter", "floored"), notYours)
	// A colleague's letter, inside the action and without one.
	require.ErrorContains(t, a.makes(a.as(t, "member"), "changeletter", "in-manager"), "row-authz")
	require.NoError(t, a.action(a.as(t, "member"), "write", func(ctx context.Context) error { return a.makes(ctx, "changeletter", "in-manager") }))
}

func TestAnActionLendsNothingToTheNext(t *testing.T) {
	a := newLettersApp(t)
	ctx := a.as(t, "member")
	require.NoError(t, a.action(ctx, "write", func(ctx context.Context) error {
		err := a.action(ctx, "send", func(ctx context.Context) error { return a.makes(ctx, "jotLetter", "sent") })
		assert.ErrorIs(t, err, ErrCapabilityNotHeld, "an action that they may not do")
		err = a.action(ctx, "look", func(ctx context.Context) error { return a.makes(ctx, "jotLetter", "looked") })
		assert.ErrorContains(t, err, notYours, "a read inside the action")
		return a.makes(ctx, "jotLetter", "after") // the action goes on
	}))
	require.ErrorContains(t, a.makes(ctx, "jotLetter", "later"), notYours, "the action is over")

	// What the action leaves behind goes on without the mark, also in a context that does not
	// end with the call, and on one that a nested action of the same person had.
	var left, nested context.Context
	require.NoError(t, a.action(ctx, "write", func(ctx context.Context) error {
		left = context.WithoutCancel(ctx)
		return a.runs(ctx, `mutation writeLetter(id: "nested", text: "x")`)
	}))
	require.ErrorContains(t, a.makes(left, "jotLetter", "left"), notYours)
	require.Error(t, a.action(ctx, "write", func(ctx context.Context) error { nested = ctx; return errors.New("it failed") }))
	require.ErrorContains(t, a.makes(nested, "jotLetter", "failed"), notYours, "an action that failed is over too")
	func() {
		defer func() { _ = recover() }()
		_ = a.action(ctx, "write", func(ctx context.Context) error { nested = ctx; panic("it broke") })
	}()
	require.ErrorContains(t, a.makes(nested, "jotLetter", "broken"), notYours, "and so is one that broke")

	// It is one person's. Somebody else on the same context has none.
	require.NoError(t, a.action(ctx, "write", func(ctx context.Context) error {
		other, _ := auth.AccessFromContext(a.as(t, "ticked"))
		assert.ErrorContains(t, a.makes(auth.ContextWithAccess(ctx, other), "jotLetter", "other"), notYours)
		return nil
	}))
}

// A gated query replaces the mark as every other gate does: what it calls runs in no action.
func TestAGatedQueryInsideAnActionLendsNothing(t *testing.T) {
	a := newLettersApp(t)
	require.NoError(t, a.Functions().Upsert(&Function{Name: "lettersGlance", FunctionKind: "query", Enabled: true,
		Expr: &FunctionCallExpression{Name: "lettersPlain"}, RequiresCapability: CapabilityRequirement{Verb: auth.VerbRead, Resource: "app:letters"}}))
	ran := 0
	a.does["plain"] = func(ctx context.Context) error {
		ran++
		return a.makes(ctx, "jotLetter", fmt.Sprintf("glanced-%d", ran))
	}
	require.NoError(t, a.action(a.as(t, "member"), "write", func(ctx context.Context) error {
		assert.ErrorContains(t, a.runs(ctx, "query lettersGlance()"), notYours)
		assert.NoError(t, a.runs(ctx, "builtin lettersPlain()"), "a call that states no right is part of the action")
		// The server's own call was not asked, so it stays in the action.
		assert.NoError(t, a.runs(auth.ContextWithInternalOrigin(ctx), "query lettersGlance()"))
		return a.makes(ctx, "jotLetter", "after") // the action goes on
	}))
	assert.Equal(t, 3, ran)
	assert.Nil(t, a.stored(t, actionLetter, "glanced-1"))
}

// What a gated call is given as an argument is not part of it: it is handed on as it is
// written, or refused, and never runs. What stands beside a gated call in a text does run,
// and outside of its action.
func TestAGatedCallLendsItsArgumentsNothing(t *testing.T) {
	a := newLettersApp(t)
	wrote, ran := 0, 0
	a.does["write"] = func(ctx context.Context) error {
		wrote++
		return a.makes(ctx, "jotLetter", fmt.Sprintf("own-%d", wrote))
	}
	a.does["plain"] = func(ctx context.Context) error {
		ran++
		_, marked := auth.AdmittedAction(ctx, "member")
		assert.False(t, marked)
		return a.makes(ctx, "jotLetter", fmt.Sprintf("lent-%d", ran))
	}
	for _, c := range []struct{ text, refused string }{
		{`builtin lettersWrite(of: lettersPlain())`, ""},
		{`mutation writeLetter(id: "given", text: lettersPlain())`, "argument validation failed"},
		{`logic lettersRound(of: lettersPlain())`, ""},
	} {
		if err := a.runs(a.as(t, "member"), "%s", c.text); c.refused == "" {
			assert.NoError(t, err, "%s", c.text)
		} else {
			assert.ErrorContains(t, err, c.refused, "%s", c.text)
		}
		assert.Zero(t, ran, "%s", c.text)
	}
	assert.Equal(t, 1, wrote, "the gated builtin itself writes")

	assert.ErrorContains(t, a.runs(a.as(t, "member"), "lettersWrite() || lettersPlain()"), notYours)
	assert.Equal(t, 1, ran, "the call beside it ran")
	assert.Equal(t, 2, wrote)
	assert.Nil(t, a.stored(t, actionLetter, "lent-1"))
}

func TestADirectWriteIsTheOwners(t *testing.T) {
	a := newLettersApp(t)
	seedRowIn(t, a.MemQLEngine, actionLetter, "there", "ownerUserId", userRef("primary-owner"), "self", map[string]any{"text": "x"})
	statements := map[string]string{
		"insert":                       `insert("` + actionLetter + `", id="made-%s", payload={"accountId":"self","text":"x"})`,
		"update":                       `insert("` + actionLetter + `", id="there", payload={"accountId":"self","text":"%s"})`,
		"a mutation that says nothing": `mutation jotLetter(id: "jotted-%s", text: "x")`,
		"a change that says nothing":   `mutation changeletter(id: "there", text: "%s")`,
	}
	for person, may := range map[string]bool{"primary-owner": true, "manager": false, "ticked": false} {
		for name, statement := range statements {
			ctx := a.as(t, person)
			statement = fmt.Sprintf(statement, person)
			assert.Equal(t, may, a.WriteAdmitted(ctx, statement), "the door, %s: %s", person, name)
			err := a.runs(ctx, "%s", statement)
			if may {
				assert.NoError(t, err, "%s: %s", person, name)
			} else {
				assert.Error(t, err, "%s: %s", person, name)
			}
		}
		// Rows are not taken away in the language: no text of it removes one.
		assert.Error(t, a.runs(a.as(t, person), `delete("%s", id="there")`, actionLetter), person)
	}
	assert.Equal(t, "primary-owner", a.stored(t, actionLetter, "there")["text"])

	door := func(person, text string) bool { return a.WriteAdmitted(a.as(t, person), text) }
	for _, text := range []string{`mutation writeLetter(id: "d", text: "x")`, `mutation flooredLetter(id: "d", text: "x")`, `builtin lettersWrite()`, `mutation keepNote(id: "d", text: "x")`} {
		assert.True(t, door("bare", text), "the gate or the row decides about %s", text)
	}
	for _, text := range []string{`insert("` + actionNote + `", id="d", payload={"text":"x"})`, `query allNotes()`, `no text`, ``,
		`mutation cancelMyScheduledDeletion()`} {
		assert.False(t, door("bare", text), "%q", text)
	}
	// A text with more than one call is no call that asks for all of it.
	for _, text := range []string{
		`mutation writeLetter(id: "d", text: "x") && mutation jotLetter(id: "d", text: "x")`,
		`mutation writeLetter(id: "d", text: "x") && mutation writeLetter(id: "e", text: "x")`,
		`builtin lettersWrite() && mutation jotLetter(id: "d", text: "x")`,
		`builtin lettersWrite() && builtin lettersPlain()`,
		`builtin lettersPlain(of: lettersWrite())`,
		`mutation jotLetter(id: "d", text: lettersWrite())`,
	} {
		assert.False(t, door("ticked", text), "%s", text)
	}
	// And what stands beside a call that asks for a right, or takes it as an argument, runs
	// without the mark, in whichever order they stand.
	for i, text := range []string{`builtin lettersWrite() && builtin lettersPlain()`, `builtin lettersPlain() && builtin lettersWrite()`,
		`builtin lettersPlain(of: lettersWrite())`, `mutation jotLetter(id: "beside-2", text: lettersWrite())`} {
		id := fmt.Sprintf("beside-%d", i)
		ran := false
		a.does["plain"] = func(ctx context.Context) error {
			ran = true
			_, marked := auth.AdmittedAction(ctx, "ticked")
			assert.False(t, marked, "%s", text)
			assert.ErrorContains(t, a.makes(ctx, "jotLetter", id), notYours, "%s", text)
			return nil
		}
		err := a.runs(a.as(t, "ticked"), "%s", text)
		assert.True(t, ran || err != nil, "%s", text)
		assert.Nil(t, a.stored(t, actionLetter, id), "%s", text)
	}
	delete(a.does, "plain")

	// Where places do not decide the door asks what it asked.
	undo := auth.SetPlacesDecide(false)
	defer undo()
	writer := rankActorCtx("member", auth.RoleWriter)
	assert.True(t, a.WriteAdmitted(writer, statements["insert"]))
	assert.False(t, a.WriteAdmitted(rankActorCtx("member", auth.RoleReader), `mutation keepNote(id: "d", text: "x")`))
}

func TestEverybodyKeepsTheirOwnThings(t *testing.T) {
	a := newLettersApp(t)
	for _, call := range []string{
		`mutation updateMyName(firstName: "B", displayName: "B")`,
		`mutation updateMyPreferences(language: "en-US")`,
		`mutation setMyAvatar(avatar: "data:image/png;base64,AAAA")`,
		`mutation clearMyAvatar()`,
		`mutation keepNote(id: "mine", text: "x")`,
		`mutation changenote(id: "mine", text: "y")`,
	} {
		ctx := a.as(t, "bare")
		assert.True(t, a.WriteAdmitted(ctx, call), "%s", call)
		require.NoError(t, a.runs(ctx, "%s", call), "%s", call)
	}
	assert.Equal(t, "B", a.stored(t, conceptIdentityUser, "bare")["displayName"])
	assert.Equal(t, "y", a.stored(t, actionNote, "mine")["text"])

	// Somebody else's rows, also for a Manager and for whoever has every tick.
	for _, person := range []string{"ticked", "manager"} {
		require.ErrorContains(t, a.makes(a.as(t, person), "changenote", "mine"), "row-authz", person)
		require.ErrorContains(t, a.makes(a.as(t, person), "keepNote", "mine"), "row-authz", person)
	}
	require.Error(t, a.runs(a.as(t, "ticked"), `insert("%s", id="bare", payload={"displayName":"T"})`, conceptIdentityUser))
	// What the people of an account read together is changed by whose it is.
	require.NoError(t, a.makes(a.as(t, "bare"), "pinBoard", "board"))
	require.NoError(t, a.makes(a.as(t, "bare"), "changepinboard", "board"))
	for _, person := range []string{"ticked", "manager"} {
		require.ErrorContains(t, a.makes(a.as(t, person), "changepinboard", "board"), "row-authz", person)
	}

	// A session is ended by the server, for whom it signs in.
	seedAuthorityFixture(t, a.MemQLEngine, "v1:identity:authSession", "own", map[string]any{
		"userId": "bare", "subject": "bare", "tokenHash": "h", "refreshTokenHash": "r", "source": "oidc_cookie", "expiresAt": "2999-01-01T00:00:00Z"})
	end := `mutation revokeAuthSession(sessionId: "own", revokedReason: "user_action")`
	require.Error(t, a.runs(a.as(t, "ticked"), "%s", end))
	require.NoError(t, a.runs(auth.ContextWithInternalOrigin(a.as(t, "bare")), "%s", end))
	assert.NotEmpty(t, a.stored(t, "v1:identity:authSession", "own")["revokedAt"])
}

func TestTheFloorAdminIsOwnerAndManager(t *testing.T) {
	a := newLettersApp(t)
	floors := map[string][]*Function{}
	a.Functions().Range(func(_ string, fn *Function) bool {
		if fn != nil && fn.RequiresRank != "" {
			floors[fn.RequiresRank] = append(floors[fn.RequiresRank], fn)
		}
		return true
	})
	t.Logf("%d with admin, %d with owner", len(floors["admin"]), len(floors["owner"]))
	assert.NotEmpty(t, floors["admin"])
	assert.NotEmpty(t, floors["owner"])
	passes := func(ctx context.Context, fn *Function) bool {
		return a.refuseBelowRequiredRank(ctx, fn, fn.Name) == nil
	}
	for person, want := range map[string]map[string]bool{
		"primary-owner": {"admin": true, "developer": true, "owner": true, "user": true, "viewer": true},
		"manager":       {"admin": true, "developer": true, "owner": false, "user": true, "viewer": true},
		"ticked":        {"admin": false, "developer": false, "owner": false, "user": true, "viewer": true},
	} {
		ctx := a.as(t, person)
		for floor, may := range want {
			for _, fn := range append(floors[floor], &Function{Name: "one more", RequiresRank: floor}) {
				assert.Equal(t, may, passes(ctx, fn), "%s: %s asks for %s", person, fn.Name, floor)
			}
			assert.Equal(t, may, a.readFloorAdmits(ctx, floor), "%s: a kind shown from %s up", person, floor)
			assert.Equal(t, may, rankFloorAdmits(a.rankScopeFor(ctx).ladder, floor, a.rankScopeFor(ctx).actorRank), "%s: nobody's rows from %s up", person, floor)
		}
		for _, floor := range []string{"writer", "manager", "member", "steward"} {
			assert.False(t, passes(ctx, &Function{Name: "f", RequiresRank: floor}), "%s: %s is no word for a floor", person, floor)
		}
	}
	// The server's own work clears what it clears without places.
	for role, clears := range map[auth.Role]map[string]bool{
		auth.RoleOwner:  {"admin": true, "developer": true, "owner": true, "user": true},
		auth.RoleWriter: {"admin": false, "user": true, "viewer": true},
		auth.RoleReader: {"user": false, "viewer": true},
	} {
		ctx := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "system:floors", Role: role, Synthetic: true, Unranked: true})
		for floor, may := range clears {
			assert.Equal(t, may, passes(ctx, &Function{Name: "f", RequiresRank: floor}), "the server as %s: %s", role, floor)
		}
	}
}

func TestABadgeActsAsABadgeThroughout(t *testing.T) {
	a := newLettersApp(t)
	badge := func(person string) context.Context {
		ctx, err := signInOn(t, a.MemQLEngine, person, map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "manager"})
		require.NoError(t, err)
		return request(a.MemQLEngine, ctx)
	}
	require.NoError(t, a.action(badge("member"), "write", func(ctx context.Context) error {
		return a.makes(ctx, "jotLetter", "badge")
	}))
	for _, owner := range []string{"primary-owner", "manager"} {
		assert.False(t, a.WriteAdmitted(badge(owner), `mutation jotLetter(id: "b", text: "x")`), owner)
		require.ErrorIs(t, a.action(badge(owner), "write", nil), ErrCapabilityNotHeld, owner)
	}
	// Work in somebody's name that a badge began writes inside the action and not after it.
	var after context.Context
	require.NoError(t, a.action(badge("member"), "write", func(ctx context.Context) error {
		after = context.WithoutCancel(ctx)
		assert.NoError(t, a.makes(auth.ContextWithUserActor(ctx, "member"), "jotLetter", "borrowed"), "in their own name")
		assert.ErrorContains(t, a.makes(auth.ContextWithUserActor(ctx, "member"), "jotParcel", "borrowed"), notYours, "another app's")
		assert.ErrorContains(t, a.makes(auth.ContextWithUserActor(ctx, "primary-owner"), "jotLetter", "owners"), notYours, "in the Owner's")
		instance, err := ContextAsInstance(ctx, "system:desk")
		require.NoError(t, err)
		assert.ErrorContains(t, a.makes(auth.ContextWithUserActor(instance, "primary-owner"), "jotLetter", "owners"), notYours, "through the instance")
		return nil
	}))
	for _, person := range []string{"member", "ticked", "primary-owner"} {
		require.ErrorContains(t, a.makes(auth.ContextWithUserActor(after, person), "jotLetter", "after-"+person), notYours, person)
	}
}

func TestWorkInAPersonsNameWritesTheirData(t *testing.T) {
	a := newLettersApp(t)
	for _, person := range []string{"member", "manager", "primary-owner"} {
		ctx := request(a.MemQLEngine, auth.ContextWithUserActor(context.Background(), person))
		require.NoError(t, a.makes(ctx, "jotLetter", "for-"+person), person)
		require.NoError(t, a.makes(ctx, "changeletter", "for-"+person), person)
	}
	gone := request(a.MemQLEngine, auth.ContextWithUserActor(context.Background(), "nobody"))
	require.Error(t, a.makes(gone, "jotLetter", "for-nobody"), "somebody who is not stored")
	require.ErrorContains(t, a.makes(request(a.MemQLEngine, auth.ContextWithUserActor(context.Background(), "bare")), "jotLetter", "for-bare"), notYours,
		"somebody who does not see the app")

	// What was queued in an action and is taken up on its context starts outside of it.
	resolver := auth.NewIdentityResolver(auth.QueryRunnerFunc(func(ctx context.Context, query string) (any, error) {
		res, err := a.Execute(ctx, query)
		if err != nil {
			return nil, err
		}
		return res.OutputPayload(), nil
	}), nil)
	require.NoError(t, a.action(a.as(t, "member"), "write", func(ctx context.Context) error {
		taken, err := auth.ContextWithPersistedOwner(ctx, userRef("member"), map[string]any{"credentialClass": auth.ForwardedClassUser, "roleCeiling": "member"}, resolver)
		require.NoError(t, err)
		_, marked := auth.AdmittedAction(taken, "member")
		assert.False(t, marked)
		return a.makes(taken, "jotLetter", "taken-up")
	}))
}

// The mark is of the node that the action runs on. A call that its handler makes of another
// one arrives there as its person's, who writes there in an action of that node alone.
func TestAnActionLendsNothingOnAnotherNode(t *testing.T) {
	a := newLettersApp(t)
	now := time.Now()
	for class, from := range map[string]context.Context{
		auth.ForwardedClassUser: signedInOn(t, a.MemQLEngine, "member"), auth.ForwardedClassBadge: badgeSignIn(t, a.MemQLEngine, "member")} {
		require.NoError(t, a.action(request(a.MemQLEngine, from), "write", func(ctx context.Context) error {
			ac, _ := auth.AccessFromContext(ctx)
			ceiling := auth.Role("")
			if class == auth.ForwardedClassBadge {
				ceiling = auth.RoleMember
			}
			says, err := auth.ForwardedAuthorityForUser(ac, class, ceiling, now.Add(time.Hour), now)
			require.NoError(t, err)
			actor, err := auth.VerifyForwardedAuthority(says, now)
			require.NoError(t, err)
			there := request(a.other, auth.BindForwardedContext(context.Background(), says.Principal().Claims, actor, says))
			_, marked := auth.AdmittedAction(there, "member")
			assert.False(t, marked, class)
			_, err = a.other.Execute(there, fmt.Sprintf(`mutation jotLetter(id: "there-%s", text: "x")`, class))
			assert.ErrorContains(t, err, notYours, class)
			_, err = a.other.Execute(there, fmt.Sprintf(`mutation writeLetter(id: "gated-%s", text: "x")`, class))
			assert.NoError(t, err, "%s: an action of that node", class)
			return a.makes(ctx, "jotLetter", "here-"+class)
		}), class)
		assert.Nil(t, a.stored(t, actionLetter, "there-"+class), class)
		assert.NotNil(t, a.stored(t, actionLetter, "here-"+class), class)
	}
}

// badgeSignIn is somebody's sign-in with a badge.
func badgeSignIn(t *testing.T, e *MemQLEngine, person string) context.Context {
	t.Helper()
	ctx, err := signInOn(t, e, person, map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "manager"})
	require.NoError(t, err)
	return ctx
}

// The roles of an account give nobody a right to write there: a place and an action do.
func TestARoleInAnAccountGivesNoRightToWrite(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	for _, verb := range []string{auth.VerbCreate, auth.VerbUpdate, auth.VerbDelete} {
		for person, account := range map[string]string{"member": "client", "client-owner": "client", "ticked": "self"} {
			assert.False(t, e.OrganizationCapable(a.as(t, person), account, verb, auth.ResourceData), "%s in %s: %s", person, account, verb)
		}
	}
	assert.False(t, e.OrganizationCapable(a.as(t, "member"), "client", auth.VerbRead, auth.ResourceData))
	// Nor does a high role in the organization itself.
	seedPrincipal(t, e, "high", auth.Role("viewer"))
	placeStaff(t, e, "self", "high", auth.AccountDeveloper)
	assert.True(t, e.OrganizationCapable(a.as(t, "high"), "self", auth.VerbRead, auth.ResourceData))
	for _, verb := range []string{auth.VerbCreate, auth.VerbUpdate, auth.VerbDelete} {
		assert.False(t, e.OrganizationCapable(a.as(t, "high"), "self", verb, auth.ResourceData), verb)
	}
	require.ErrorContains(t, a.makes(a.as(t, "high"), "jotLetter", "by-a-high-role"), notYours)
}

func TestWhatIsOfferedIsWhatACallMayWrite(t *testing.T) {
	a := newLettersApp(t)
	offered := func(person string) []string {
		signIn, _ := auth.AccessFromContext(signedInOn(t, a.MemQLEngine, person))
		ctx := request(a.MemQLEngine, discoveryPerson(person, signIn.Role, "self"))
		var names []string
		for _, name := range []string{"jotLetter", "writeLetter", "keepNote", "lettersSend"} {
			if _, ok := a.DiscoverableFunction(ctx, name); ok {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		return names
	}
	assert.Equal(t, []string{"jotLetter", "keepNote", "lettersSend", "writeLetter"}, offered("primary-owner"))
	assert.Equal(t, []string{"keepNote", "lettersSend", "writeLetter"}, offered("ticked"))
	assert.Equal(t, []string{"keepNote", "writeLetter"}, offered("member"))
	assert.Equal(t, []string{"keepNote"}, offered("bare"))
}

// The checks of what a definition says find with places what they find without them.
func TestTheChecksAtLoadFindTheSameWithPlaces(t *testing.T) {
	t.Cleanup(auth.SetPlacesDecide(true))
	t.Run("what a floor shows every caller", TestTheFloorAdmitsEveryCallerFromItsRankUp)
	for word, below := range map[string]bool{"owner": false, "developer": false, "admin": false, "user": true, "writer": true, "viewer": true, "reader": true} {
		with := roleLadder{}.rankAtLoad(word)
		undo := auth.SetPlacesDecide(false)
		assert.Equal(t, roleLadder{}.rankAtLoad(word), with, word)
		undo()
		assert.Equal(t, below, standsBelowTheAdministrators(with), word)
	}
	t.Run("what says too little", TestAConceptThatDoesNotSayItsRulesIsNotLoaded)
	t.Run("what ranks as everybody", TestRowsOfNoAccountAreShownByRankAsTheirConceptSays)
	for _, c := range rankRules {
		for _, belongs := range inAccounts {
			skips := checkedMemo(t, c.rule, belongs)
			require.Len(t, skips, map[bool]int{true: 0, false: 1}[c.does == ""], "%s %s", c.rule, belongs)
			if c.does != "" {
				require.ErrorContains(t, skips[0].Err, RuleShownAcrossAccounts)
			}
		}
	}
	t.Run("queries", func(t *testing.T) {
		var want []string
		var queries []string
		for _, q := range deskQueries {
			// These two words are other names of a role, and no floor where places decide.
			queries = append(queries, accountQuery(q.name, strings.ReplaceAll(q.gate, `"writer"`, `"user"`), q.kind, q.filter))
			if q.shownTo != "" {
				want = append(want, "desk."+q.name)
			}
		}
		desk := accountDesk(queries...)
		desk["mutations.memql"] = strings.ReplaceAll(desk["mutations.memql"], `"writer"`, `"user"`)
		registerPack(t, accountDeskDomain, desk)
		var refused []string
		for name := range refusedStart(t) {
			refused = append(refused, name)
		}
		require.ElementsMatch(t, want, refused)
	})
	t.Run("words that are no floor", func(t *testing.T) {
		e := &MemQLEngine{}
		e.rbacCatalog.Store(buildRbacCatalog(roleNodes(ofTheInstance("clerk", 150), ofTheInstance("writer", 100)), nil))
		fns := newFunctionRegistry()
		for _, word := range []string{"admin", "developer", "owner", "user", "viewer", "clerk", "writer", "reader", "manager", "member", "nobody"} {
			require.NoError(t, fns.add(&Function{Name: "asksFor" + word, RequiresRank: word}))
		}
		assert.Len(t, e.validateRequiresRankSlugs(context.Background(), fns), 6)
	})
}

// Whoever has a place makes personal access tokens for themselves and ends them. The rules of
// the row and of a token say whose, and a token does what its person may at the time.
func TestEverybodyHasTokensOfTheirOwn(t *testing.T) {
	a := newLettersApp(t)
	session := func(person string) context.Context {
		signIn, _ := auth.AccessFromContext(signedInOn(t, a.MemQLEngine, person))
		return request(a.MemQLEngine, discoveryPerson(person, signIn.Role, "self"))
	}
	limited := func(person string, limits map[string]any) context.Context {
		ctx, err := signInOn(t, a.MemQLEngine, person, limits)
		require.NoError(t, err)
		return request(a.MemQLEngine, ctx)
	}
	makes := func(ctx context.Context, id, whose string) error {
		call := fmt.Sprintf(`mutation createPATIdentity(identityId: %q, userId: %q, label: "mine", keyHash: %q)`, id, userRef(whose), "hash-"+id)
		assert.True(t, a.WriteAdmitted(ctx, call), "the door leaves it to the rules")
		return a.runs(ctx, "%s", call)
	}
	ends := func(ctx context.Context, id string) error {
		return a.runs(ctx, `mutation revokePATIdentity(identityId: %q)`, id)
	}
	active := func(id string) any { return a.stored(t, conceptIdentityIdentity, id)["active"] }

	for _, person := range []string{"bare", "ticked", "manager", "primary-owner"} {
		require.NoError(t, makes(session(person), "of-"+person, person), person)
		require.Equal(t, true, active("of-"+person))
		_, offered := a.DiscoverableFunction(session(person), "createPATIdentity")
		assert.True(t, offered, person)
	}
	for _, person := range []string{"bare", "manager"} {
		require.Error(t, makes(session(person), "for-another", "ticked"), person)
		require.Nil(t, a.stored(t, conceptIdentityIdentity, "for-another"))
		require.Error(t, ends(session(person), "of-ticked"), person)
		require.Error(t, makes(session(person), "of-ticked", person), "%s, over somebody else's", person)
		require.Equal(t, true, active("of-ticked"))
	}
	badge := map[string]any{"class": auth.ForwardedClassBadge, "role_ceiling": "manager"}
	require.Error(t, makes(limited("bare", badge), "by-badge", "bare"))
	require.Nil(t, a.stored(t, conceptIdentityIdentity, "by-badge"))
	require.Error(t, ends(limited("bare", badge), "of-bare"))
	require.Equal(t, true, active("of-bare"))

	// The gate lends nothing, and the right itself is nobody's but the Owner's.
	subject, _ := auth.SubjectFromContext(session("bare"))
	assert.False(t, auth.CapableFor(session("bare"), subject, auth.VerbCreate, auth.ResourceData))
	marked, end := insideAction(session("bare"), CapabilityRequirement{Verb: auth.VerbCreate, Resource: auth.ResourceData})
	defer end()
	_, lent := auth.AdmittedAction(marked, "bare")
	assert.False(t, lent)

	// Each use of a token goes by what its person has then.
	token := func() context.Context {
		return limited("bare", map[string]any{"class": auth.ForwardedClassPat, "pat_id": "of-bare"})
	}
	write := func(id string) error {
		return a.runs(token(), `mutation writeLetter(id: %q, text: "x")`, id)
	}
	require.ErrorIs(t, write("early"), ErrCapabilityNotHeld)
	setTick(t, a.MemQLEngine, "bare", "letters/see", true)
	setTick(t, a.MemQLEngine, "bare", "letters/write", true)
	require.NoError(t, write("ticked"))
	require.ErrorContains(t, a.makes(token(), "jotLetter", "direct"), notYours)
	require.Error(t, makes(token(), "by-token", "bare"), "a token makes no token")
	setTick(t, a.MemQLEngine, "bare", "letters/write", false)
	require.ErrorIs(t, write("late"), ErrCapabilityNotHeld)

	require.NoError(t, ends(session("bare"), "of-bare"))
	require.Equal(t, false, active("of-bare"))

	// Nobody without a place passes the gate, nor anybody whose place cannot be read.
	gate := &Function{RequiresCapability: CapabilityRequirement{Verb: auth.VerbCreate, Resource: auth.ResourceData}}
	stranger := request(a.MemQLEngine, auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "nobody", Role: auth.RoleMember}))
	require.ErrorIs(t, a.refuseBelowRequiredCapability(stranger, gate, "f"), ErrCapabilityNotHeld)
	auth.SetStandingSource(&MemQLEngine{db: closedDatabase(t)})
	unread, failures := auth.ContextWithReadFailures(session("primary-owner"))
	require.Error(t, a.refuseBelowRequiredCapability(unread, gate, "f"))
	require.Error(t, failures.Err(), "whoever answers is told, and says to try again")
}

// Everybody on the team is let in for these without a tick, and the rule of the row says
// whose rows they change. A new one is a mutation that asks nobody who they are.
func TestWhatEverybodyIsLetInFor(t *testing.T) {
	var open []string
	loadedTreeRegistry(t).Range(func(name string, fn *Function) bool {
		if !fn.ServerOnly && writesOwnRows(fn) && !fn.RequiresCapability.declared() && fn.RequiresRank == "" {
			open = append(open, name)
		}
		return true
	})
	assert.ElementsMatch(t, []string{"identity.archiveAccount", "identity.clearMyAvatar", "identity.createAccount", "identity.setMyAvatar",
		"identity.updateAccount", "identity.updateMyName", "identity.updateMyPreferences"}, open)
}
