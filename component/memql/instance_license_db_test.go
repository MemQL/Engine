package memql

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/license"
)

// aLicensor signs for one instance, with a key of the test's own.
type aLicensor struct {
	key      license.Key
	settings license.Settings
}

func newLicensor(t *testing.T) aLicensor {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	return aLicensor{license.Key{Name: "test", Private: private}, license.Settings{
		URL: "https://licensor.example.test", Instance: strings.Repeat("a1", 16), Keys: license.Keys{"test": public}}}
}

func (l aLicensor) sign(number int64, stages ...license.Stage) string {
	return license.Sign(l.key, license.License{Licensor: "licensor.example.test", Instance: l.settings.Instance, Number: number, Zone: "UTC", Stages: stages})
}

func from(day string, apps ...string) license.Stage { return license.Stage{From: day, Apps: apps} }

func TestEachNodeGoesByTheLicenseInTheRow(t *testing.T) {
	a := newLettersApp(t)
	byLicense(t, "letters", "post")
	l := newLicensor(t)
	ctx := context.Background()
	t.Cleanup(a.SetLicensor(l.settings))
	has := func() bool { return auth.InstanceHas("letters", time.Now()) }
	unattended := func() auth.AppAnswer { return auth.AppAt("letters", time.Now()) }
	now := time.Now().UTC().Truncate(time.Millisecond)

	require.NoError(t, a.ReloadInstanceLicense(ctx))
	assert.False(t, has(), "nothing is stored")
	assert.Equal(t, auth.AppUndecided, unattended())
	_, check, held := a.InstanceLicense()
	assert.False(t, held)
	assert.Zero(t, check)

	keeps(t, a, "", LicenseUnreachable, now.Add(-2*time.Hour))
	keeps(t, a, "", LicenseUnreachable, now)
	assert.Equal(t, auth.AppOff, unattended(), "asked for in vain since two hours")
	_, check, _ = a.InstanceLicense()
	assert.Equal(t, LicenseCheck{Outcome: LicenseUnreachable, At: now, WithoutSince: now.Add(-2 * time.Hour)}, check)

	keeps(t, a, l.sign(5, from("2020-01-01", "post", "a bundle that nobody knows")), LicenseFetched, now)
	assert.True(t, has())
	kept, check, held := a.InstanceLicense()
	assert.True(t, held)
	assert.EqualValues(t, 5, kept.Number)
	assert.Equal(t, LicenseCheck{Outcome: LicenseFetched, At: now, FetchedAt: now}, check)

	// What comes and is worth less leaves what is there.
	later := now.Add(time.Hour)
	for outcome, text := range map[string]string{
		LicenseOlder:      l.sign(4, from("2020-01-01")),
		LicenseUnreadable: newLicensor(t).sign(9, from("2020-01-01")),
		LicenseRefused:    "",
	} {
		said := LicenseFetched
		if text == "" {
			said = outcome
		}
		keeps(t, a, text, said, later)
		_, check, _ = a.InstanceLicense()
		assert.Equal(t, LicenseCheck{Outcome: outcome, At: later, FetchedAt: now}, check)
		assert.True(t, has(), outcome)
	}
	// Another node reads the same row, and checks it itself.
	require.NoError(t, a.ReloadInstanceLicense(ctx))
	fresh := auth.SetInstanceLicense(nil, false)
	assert.False(t, has())
	undo := a.SetLicensor(l.settings)
	require.NoError(t, a.ReloadInstanceLicense(ctx))
	assert.True(t, has())
	undo()
	undo = a.SetLicensor(newLicensor(t).settings)
	require.Error(t, a.ReloadInstanceLicense(ctx), "a row that nobody it knows has signed")
	assert.False(t, has())
	undo()
	fresh()

	// A stage that is over takes its apps, without anybody writing anything.
	yesterday := now.AddDate(0, 0, -1).Format("2006-01-02")
	keeps(t, a, l.sign(6, from("2020-01-01", "post"), from(yesterday)), LicenseFetched, now)
	assert.False(t, has())
	assert.Equal(t, auth.AppOff, unattended())
}

// Where the row is damaged, or a backup brings an older one, a node keeps what it has, and the
// next license that is good is stored.
func TestADamagedOrOlderRowBringsNothingBack(t *testing.T) {
	a := newLettersApp(t)
	byLicense(t, "letters", "post")
	l := newLicensor(t)
	ctx := context.Background()
	t.Cleanup(a.SetLicensor(l.settings))
	stored := func(text string) {
		_, err := a.Execute(auth.ContextWithInternalOrigin(systemActorContext(ctx)), keepCall(t, map[string]any{"text": text, "outcome": LicenseFetched, "checkedAt": time.Now().UTC().Format(time.RFC3339Nano)}))
		require.NoError(t, err)
	}
	now := time.Now()
	keeps(t, a, l.sign(5, from("2020-01-01", "post")), LicenseFetched, now)
	stored(l.sign(4, from("2020-01-01")))
	require.NoError(t, a.ReloadInstanceLicense(ctx))
	assert.True(t, auth.InstanceHas("letters", now), "an older one")
	stored("nothing that was signed")
	require.Error(t, a.ReloadInstanceLicense(ctx))
	assert.True(t, auth.InstanceHas("letters", now), "a damaged one")
	keeps(t, a, l.sign(5, from("2020-01-01", "post")), LicenseFetched, now)
	a.SetLicensor(l.settings)
	require.NoError(t, a.ReloadInstanceLicense(ctx))
	assert.True(t, auth.InstanceHas("letters", now), "and it is whole again")
}

// No person writes the row, and nobody reads it but the Owner.
func TestNobodyWritesTheLicense(t *testing.T) {
	a := newLettersApp(t)
	l := newLicensor(t)
	t.Cleanup(a.SetLicensor(l.settings))
	keeps(t, a, l.sign(1, from("2020-01-01")), LicenseFetched, time.Now())
	statement := keepCall(t, map[string]any{"text": l.sign(2, from("2020-01-01", "post")), "outcome": LicenseFetched, "checkedAt": time.Now().UTC().Format(time.RFC3339Nano)})
	for _, person := range []string{"primary-owner", "manager", "bare"} {
		require.Error(t, a.runs(a.as(t, person), "%s", statement), person)
		require.Error(t, a.runs(a.as(t, person), `insert(%q, id="held", payload={text: "x", outcome: "fetched"})`, conceptClusterLicense), person)
		res, err := a.Execute(a.as(t, person), rawRead(conceptClusterLicense))
		if person == "primary-owner" {
			require.NoError(t, err)
			assert.Len(t, MaterializeRows(res), 1)
			continue
		}
		assert.True(t, err != nil || len(MaterializeRows(res)) == 0, person)
	}
	kept, _, _ := a.InstanceLicense()
	assert.EqualValues(t, 1, kept.Number)
}

func keepCall(t *testing.T, args map[string]any) string {
	t.Helper()
	call, err := langparser.RenderCall("keepLicense", args)
	require.NoError(t, err)
	return "mutation " + call
}

func keeps(t *testing.T, a *lettersApp, text, outcome string, at time.Time) {
	t.Helper()
	_, err := a.KeepLicense(context.Background(), text, outcome, at)
	require.NoError(t, err)
}

// On the first day at an instance a node can tell what would close, and close nothing.
func TestANodeThatOnlyTellsClosesNothing(t *testing.T) {
	a, s := newPlacesApp(t)
	seedRowIn(t, a.MemQLEngine, actionLetter, "one", "ownerUserId", userRef("primary-owner"), "self", map[string]any{"text": "x"})
	byLicense(t, "letters", "post")
	l := newLicensor(t)
	l.settings.OnlyTell = true
	t.Cleanup(a.SetLicensor(l.settings))
	keeps(t, a, l.sign(1, from("2020-01-01")), LicenseFetched, time.Now())
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })

	signIn := signedInOn(t, a.MemQLEngine, "primary-owner")
	assertSees(t, "the Owner", waysToRead(t, a, s, signIn, actionLetter, "one"), "one")
	require.NoError(t, a.makes(a.as(t, "ticked"), "writeLetter", "told"))
	assert.Equal(t, auth.AppOn, auth.AppAt("letters", time.Now()), "nor does work that is in nobody's name")
	assert.Contains(t, log.String(), "the license does not name this app")
	assert.Contains(t, log.String(), "app=letters")
}
