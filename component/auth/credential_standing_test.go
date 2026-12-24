package auth

import (
	"context"
	"errors"
	"testing"
)

// A credential is asked about while whoever came with it acts, in either spelling of
// their id. What the server does for itself or in somebody else's name on the same
// context has not come with it, and a context that says nothing of one has none to ask
// about.
func TestACredentialIsAskedAboutWhileItsPersonActs(t *testing.T) {
	const bare = "somebody"
	ended := errors.New("ended")
	asked := 0
	as := func(ctx context.Context, person string) context.Context {
		return ContextWithAccess(ctx, &AccessContext{UserId: person, Role: RoleAdmin})
	}
	came := ContextWithCredentialStanding(as(context.Background(), bare), canonicalUserIdPrefix+bare, func() error { asked++; return ended })
	for name, tc := range map[string]struct {
		ctx  context.Context
		asks bool
	}{
		"as they came":                       {came, true},
		"under their full id":                {as(came, canonicalUserIdPrefix+bare), true},
		"the server's code, on their behalf": {ContextWithInternalOrigin(came), true},
		"in somebody else's name":            {as(came, "another"), false},
		"the server for itself":              {ContextWithSystemActor(came, "sweep"), false},
		"in nobody's name":                   {as(came, ""), false},
		"they again, after the server":       {as(ContextWithSystemActor(came, "sweep"), bare), true},
		"who came without one":               {as(context.Background(), bare), false},
		"a credential of nobody":             {ContextWithCredentialStanding(as(context.Background(), ""), "", func() error { return ended }), false},
		"nothing to ask with":                {ContextWithCredentialStanding(as(context.Background(), bare), bare, nil), false},
	} {
		t.Run(name, func(t *testing.T) {
			asked = 0
			if CredentialHasStanding(tc.ctx) != tc.asks || asked != 0 {
				t.Fatalf("whether there is something to ask is not told as %t, or it was asked", tc.asks)
			}
			err := CredentialStands(tc.ctx)
			if tc.asks && (!errors.Is(err, ended) || asked != 1) || !tc.asks && (err != nil || asked != 0) {
				t.Fatalf("it answers %v, and was asked %d times", err, asked)
			}
		})
	}
	if err := CredentialStands(ContextWithCredentialStanding(as(context.Background(), bare), bare, func() error { return nil })); err != nil {
		t.Fatalf("one that stands: %v", err)
	}
}
