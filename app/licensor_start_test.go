package app

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/license"
	"github.com/MemQL/Engine/component/memql"
)

// licensorSettings names a licensor for this test, and answers with the key that it signs by.
func licensorSettings(t *testing.T, url string) (license.Key, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	instance := strings.Repeat("a1", 16)
	t.Setenv(license.URLEnv, url)
	t.Setenv(license.InstanceEnv, instance)
	t.Setenv(license.KeysEnv, "test:"+base64.StdEncoding.EncodeToString(public))
	return license.Key{Name: "test", Private: private}, instance
}

// A node says why it does not start with half of a licensor, or with one where roles decide.
// Every type of node is built through newApp.
func TestANodeStartsWithAWholeLicensorOrNone(t *testing.T) {
	keepProcessState(t)
	started := func() (why, said string) {
		var log bytes.Buffer
		newApp(slog.New(slog.NewTextHandler(&log, nil)), "test", Overrides{FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
			why = msg + " " + fmt.Sprint(args...)
		}})
		return why, log.String()
	}
	defer auth.SetPlacesDecide(true)()
	why, said := started()
	require.Empty(t, why)
	require.NotContains(t, said, "licensor", "without one nothing is said")

	_, instance := licensorSettings(t, "https://licensor.example.test")
	why, said = started()
	require.Empty(t, why)
	require.Contains(t, said, "licensor")
	require.NotContains(t, said, instance)

	roles := auth.SetPlacesDecide(false)
	why, _ = started()
	roles()
	require.Contains(t, why, auth.PlacesEnv)
	require.Contains(t, why, license.URLEnv)

	t.Setenv(license.KeysEnv, "")
	why, _ = started()
	require.Contains(t, why, license.KeysEnv+" is empty")
}

// With a licensor a node does not start with an app that has not said how an instance comes by
// it. Without one that is no question.
func TestANodeWithALicensorAsksEveryAppHowAnInstanceComesByIt(t *testing.T) {
	var stopped string
	a := &App{Logger: slog.New(slog.DiscardHandler), overrides: Overrides{FatalWithLogger: func(_ *slog.Logger, msg string, args ...any) {
		stopped = msg + fmt.Sprint(args...)
	}}}
	auth.RegisterPermissions("stall", auth.Licensed, auth.Permission{ID: "see", Says: "See it", For: auth.ForEverybody, Money: auth.NotMoney,
		Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: "app:stall"}}})
	t.Cleanup(func() { auth.UnregisterPermissions("stall") })
	a.checkLicensedApps()
	require.Empty(t, stopped)

	t.Cleanup(auth.SetInstanceLicense(nil, false))
	t.Setenv(memql.AllowSkipsEnvVar, "true")
	a.checkLicensedApps()
	require.Contains(t, stopped, "stall is by license, and in no bundle")

	auth.RegisterBundle("trade", "stall")
	t.Cleanup(func() { auth.UnregisterBundle("trade") })
	stopped = ""
	a.checkLicensedApps()
	require.Empty(t, stopped, "the Engine's own have said it")
}
