package memql

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// opensByPlace registers a construct for one test.
func opensByPlace(t *testing.T, construct string) {
	t.Helper()
	RegisterOpenByPlace(construct, "its handler asks for the permission of the page")
	t.Cleanup(func() { UnregisterOpenByPlace(construct) })
}

// A builtin that is open by place is there for everybody with a place, by whichever way it is
// called, and lends nobody a right to write. Whatever else asks for the same right goes on
// asking for it.
func TestWhoReachesABuiltinThatIsOpenByPlace(t *testing.T) {
	a, c, cast := newCast(t)
	e := a.MemQLEngine
	cells := 0
	for i, right := range c.rights {
		if right.Verb != auth.VerbRead {
			continue
		}
		opensByPlace(t, fmt.Sprintf("cast.castAct%d", i))
		stated, _ := e.Functions().Lookup(fmt.Sprintf("cast.castAct%d", i))
		for _, who := range cast {
			cells++
			for _, name := range []string{fmt.Sprintf("castAct%d", i), fmt.Sprintf("cast.castAct%d", i)} {
				cell := fmt.Sprintf("%s, %s, %s %s", who.name, name, right.Verb, right.Resource)
				ctx := request(e, who.ctx)
				subject, _ := auth.SubjectFromContext(ctx)
				ran := false
				c.inside = func(inside context.Context) {
					ran = true
					for _, verb := range writesOfData {
						owner := who.place == auth.PlaceOwner && !who.badge
						assert.Equal(t, owner, auth.DecideFor(inside, subject, verb, auth.ResourceData).Held, "%s: %s data inside", cell, verb)
					}
				}
				err := a.runs(ctx, "builtin %s()", name)
				assert.Equal(t, who.place != "", ran, "%s: the call, which said %v", cell, err)
				plan, parsed := e.parseWithFunctionsAmbient("builtin "+name+"()", e.functions, auth.OriginFromContext(ctx), buildAmbientEnvelope(ctx, e))
				require.NoError(t, parsed, cell)
				require.NotEmpty(t, plan.RequiredCapabilities, cell)
				planned := e.refusePlanBelowRequiredCapability(ctx, plan)
				_, called := e.refuseBuiltinBelowRequiredCapability(ctx, &BuiltinFunctionExpression{Name: name})
				if who.place != "" {
					assert.NoError(t, planned, "%s: the plan", cell)
					assert.NoError(t, called, "%s: the builtin", cell)
				} else {
					for _, refused := range []error{err, planned, called} {
						assert.ErrorIs(t, refused, ErrCapabilityNotHeld, cell)
					}
				}
			}
			err := a.runs(request(e, who.ctx), "query castQuery%d()", i)
			assert.Equal(t, who.shouldHold(c.table, right), err == nil, "%s: a query with %s %s", who.name, right.Verb, right.Resource)
		}
		assert.Equal(t, CapabilityRequirement(right), stated.RequiresCapability, "what the DSL says")
	}
	require.Greater(t, cells, 100)
}

func TestWhatIsOpenByPlaceIsOfferedAndCalledAlike(t *testing.T) {
	a := newLettersApp(t)
	e := a.MemQLEngine
	const look = "letters.lettersLook"
	reaches := func(ctx context.Context) bool {
		ran := false
		err := a.action(ctx, "look", func(context.Context) error { ran = true; return nil })
		require.Equal(t, ran, err == nil, "%v", err)
		return ran
	}
	asking := func(person string) map[string]context.Context {
		signIn, _ := auth.AccessFromContext(signedInOn(t, e, person))
		return map[string]context.Context{
			"in their own session": discoveryPerson(person, signIn.Role, "self"),
			"by an agent provider": discoveryAssistant(person, signIn.Role, "self"),
		}
	}
	both := func(want bool, person string) {
		t.Helper()
		for how, ctx := range asking(person) {
			for _, name := range []string{"lettersLook", look} {
				_, offered := e.DiscoverableFunction(request(e, ctx), name)
				assert.Equal(t, want, offered, "%s %s is offered %s", person, how, name)
			}
			assert.Equal(t, want, reaches(request(e, ctx)), "%s %s", person, how)
		}
	}
	both(false, "bare")
	both(true, "member")
	opensByPlace(t, look)
	for _, person := range []string{"bare", "member", "manager", "primary-owner"} {
		both(true, person)
	}
	assert.True(t, reaches(request(e, badgeSignIn(t, e, "bare"))), "a badge")

	// It ends the action that it is called in, as every right to read does.
	require.ErrorContains(t, a.action(a.as(t, "member"), "write", func(ctx context.Context) error {
		return a.action(ctx, "look", func(ctx context.Context) error { return a.makes(ctx, "jotLetter", "looked") })
	}), notYours)
	assert.Nil(t, a.stored(t, actionLetter, "looked"))

	for who, ctx := range map[string]context.Context{
		"a visitor":   auth.ContextWithAnonymousActor(context.Background()),
		"a connector": auth.ContextWithConnectorActor(context.Background(), "shop"),
	} {
		assert.False(t, reaches(request(e, ctx)), who)
	}

	// A place that could not be read is no place, and whoever answers hears why.
	signIn := signedInOn(t, e, "bare")
	blind := &blindTo{names: []string{conceptRbacTick}}
	e.database().AddQueryHook(blind)
	blind.while.Store(true)
	ctx, failures := auth.ContextHearingReadFailures(request(e, signIn))
	assert.False(t, reaches(ctx))
	assert.Error(t, failures.Err())
	blind.while.Store(false)

	// Without places the right decides.
	viewer := discoveryPerson("bare", auth.Role("viewer"), "self")
	defer auth.SetPlacesDecide(false)()
	assert.False(t, reaches(request(e, viewer)))
	_, offered := e.DiscoverableFunction(request(e, viewer), look)
	assert.False(t, offered)
}

func TestOnlyABuiltinThatReadsIsOpenByPlace(t *testing.T) {
	registerPack(t, "desk", map[string]string{
		"builtins.memql": deskAsks("deskLook", "read", "data") + deskAsks("deskSend", "execute", "data") +
			"/// Asks for nothing.\n@executor(\"help\")\nbuiltin deskHelp { }\n",
		"logic.memql": "/// Says it back.\n@requiresCapability(\"read\", \"data\")\nlogic deskSay {\n  args {\n    of any\n  }\n  return args.of\n}\n",
	})
	e, err, _ := startOverTree(t)
	require.NoError(t, err)
	require.NoError(t, e.CheckOpenByPlace())
	require.Empty(t, OpenByPlace())

	opensByPlace(t, "desk.deskLook")
	require.NoError(t, e.CheckOpenByPlace())
	listed := OpenByPlace()
	require.Equal(t, map[string]string{"desk.deskLook": "its handler asks for the permission of the page"}, listed)
	listed["desk.deskSend"] = "x"
	require.Len(t, OpenByPlace(), 1, "a copy")
	require.Panics(t, func() { RegisterOpenByPlace("desk.deskLook", "again") })
	require.Panics(t, func() { RegisterOpenByPlace("desk.deskHelp", " ") })

	for _, construct := range []string{"desk.deskSend", "desk.deskHelp", "desk.deskSay", "desk.deskGone", "deskLook"} {
		opensByPlace(t, construct)
	}
	require.EqualError(t, e.CheckOpenByPlace(), strings.Join([]string{
		"desk.deskGone is open by place, and is no builtin",
		"desk.deskHelp is open by place, and asks for no right to read",
		"desk.deskSay is open by place, and is no builtin",
		"desk.deskSend is open by place, and asks for no right to read",
		"deskLook is open by place, and is no builtin",
	}, "\n"))

	// On the list by hand it is one without a right.
	own := map[string]*Function{}
	e.Functions().Range(func(name string, fn *Function) bool {
		if name == "desk.deskLook" {
			own[name] = fn
		}
		return true
	})
	require.ErrorContains(t, CheckBuiltinRights(own, nil), "desk.deskLook asks for no right: ")
	require.NoError(t, CheckBuiltinRights(own, map[string]string{"desk.deskLook": "its handler asks for the permission of the page"}))
	UnregisterOpenByPlace("desk.deskLook")
	require.NoError(t, CheckBuiltinRights(own, nil))
}
