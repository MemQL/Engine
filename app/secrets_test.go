package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSecretsReachOnlyTheNamesTheirAppDeclared(t *testing.T) {
	ctx := context.Background()
	var asked []string
	s := &Secrets{app: "notices", patterns: []string{"BULLETIN_*_TOKEN"}, resolve: func(_ context.Context, name string) (string, error) {
		asked = append(asked, name)
		return "plaintext of " + name, nil
	}}

	got, err := s.Resolve(ctx, "BULLETIN_MAIN_TOKEN")
	require.NoError(t, err)
	require.Equal(t, "plaintext of BULLETIN_MAIN_TOKEN", got)
	for _, name := range []string{"BULLETIN_MAIN_ADMIN", "INSTANCE_SIGNING_KEY", "bulletin_main_token", "BULLETIN_A/B_TOKEN", ""} {
		_, err := s.Resolve(ctx, name)
		require.ErrorIs(t, err, ErrSecretOutOfScope, "%q", name)
	}
	require.Equal(t, []string{"BULLETIN_MAIN_TOKEN"}, asked, "a name outside the scope is never looked up")
}

func TestAnAppNamesItsSecretsNarrowly(t *testing.T) {
	_, w := wiringOn(t, "notices")
	for _, patterns := range [][]string{nil, {""}, {"*"}, {"**"}, {"?*"}, {"[A-Z]*"}, {"BULLETIN_["}, {"BULLETIN_*", "*"}} {
		_, err := w.Secrets(patterns...)
		require.Error(t, err, "%q", patterns)
	}
	s, err := w.Secrets("BULLETIN_*_TOKEN", "BULLETIN_SIGNING_KEY")
	require.NoError(t, err)
	require.Equal(t, "notices", s.app)
	require.Equal(t, []string{"BULLETIN_*_TOKEN", "BULLETIN_SIGNING_KEY"}, s.patterns)
}
