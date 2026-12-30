package memql

import (
	"errors"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// had is a license that names nothing now, and named a bundle in an earlier stage.
type had string

func (had) Names(string) bool                { return false }
func (had) Settled() bool                    { return true }
func (h had) NamedBefore(bundle string) bool { return bundle == string(h) }

// Only an instance that has had the app is told that nothing of it was deleted.
func TestTheRefusalOfAnAppSaysWhetherItWasThere(t *testing.T) {
	for _, app := range []string{"attic", "barn"} {
		auth.RegisterPermissions(app, auth.Licensed, auth.Permission{ID: "see", Says: "See it", For: auth.ForEverybody, Money: auth.NotMoney,
			Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: "app:" + app}}})
		auth.RegisterBundle(app, app)
		t.Cleanup(func() { auth.UnregisterPermissions(app); auth.UnregisterBundle(app) })
	}
	t.Cleanup(auth.SetInstanceLicense(had("attic"), false))
	for app, ended := range map[string]bool{"attic": true, "barn": false} {
		err := NotLicensed(app)
		var refusal *BuiltinRefusal
		if !errors.Is(err, ErrNotLicensed) || !errors.As(err, &refusal) || refusal.Code != ErrNotLicensed.Code || refusal.Status != ErrNotLicensed.Status || err != NotLicensed(app) {
			t.Errorf("%s: %v", app, err)
		}
		if strings.Contains(err.Error(), "deleted") != ended {
			t.Errorf("%s: %v", app, err)
		}
	}
	if strings.Contains(ErrNotLicensed.Error(), "deleted") {
		t.Error("it says so of any app")
	}
}
