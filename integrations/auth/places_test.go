package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	componentAuth "github.com/MemQL/Engine/component/auth"
)

type stands struct {
	of   map[string]componentAuth.Standing
	fail error
}

func (s stands) StandingOf(ctx context.Context, userID string) (componentAuth.Standing, error) {
	return componentAuth.KeepStanding(ctx, userID, func(person string) (componentAuth.Standing, error) { return s.of[person], s.fail })
}

// Where places decide, checkPermission goes by the place that is stored now, and not by the
// role that the token names.
func TestCheckPermissionGoesByThePlace(t *testing.T) {
	before := componentAuth.InstalledStandingSource()
	t.Cleanup(func() { componentAuth.SetStandingSource(before) })
	t.Cleanup(componentAuth.SetPlacesDecide(true))
	source := stands{of: map[string]componentAuth.Standing{
		"o": {Place: componentAuth.PlaceOwner}, "m": {Place: componentAuth.PlaceManager}, "t": {Place: componentAuth.PlaceMember}, "gone": {},
	}}
	componentAuth.SetStandingSource(source)
	call := func(person string, claims map[string]any) context.Context {
		all := map[string]any{"sub": "v1:identity:user:" + person}
		for name, value := range claims {
			all[name] = value
		}
		ac, err := componentAuth.NewIdentityResolver(componentAuth.QueryRunnerFunc(func(context.Context, string) (any, error) {
			return map[string]any{"role": "viewer", "active": true}, nil
		}), nil).LoadFromClaims(context.Background(), all)
		require.NoError(t, err)
		return componentAuth.ContextWithAccess(signedIn(all), ac)
	}
	badge := map[string]any{"class": componentAuth.ForwardedClassBadge, "role": "owner"}
	for name, c := range map[string]struct {
		ctx  context.Context
		role string // the one that is held
	}{
		"the Owner":                            {call("o", map[string]any{"role": "viewer"}), "owner"},
		"a Manager":                            {call("m", nil), "manager"},
		"a member whose token names the owner": {call("t", map[string]any{"role": "owner"}), "member"},
		"a member whose token names an admin":  {call("t", map[string]any{"role": "admin"}), "member"},
		"the Owner's badge":                    {call("o", badge), "member"},
		"somebody who is shut out":             {call("gone", map[string]any{"role": "owner"}), "none of them"},
		"a token and nobody resolved":          {signedIn(map[string]any{"sub": "o", "role": "owner"}), "none of them"},
	} {
		for _, asked := range []string{"owner", "manager", "member", "admin", "developer", "viewer"} {
			nodes, err := NewAuthIntegration().handleCheckPermission(c.ctx, map[string]any{"role": asked}, 0)
			_, payload := onePayload(t, nodes, err)
			require.Equal(t, asked == c.role, payload["hasRole"], "%s asks for %s", name, asked)
		}
	}
	asks := call("o", nil)
	source.fail = errors.New("the place is unread")
	componentAuth.SetStandingSource(source)
	_, err := NewAuthIntegration().handleCheckPermission(asks, map[string]any{"role": "owner"}, 0)
	require.ErrorContains(t, err, "the place is unread")
}
