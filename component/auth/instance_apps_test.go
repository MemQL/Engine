package auth

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
)

// theseBundles is a license that names these. Only a settled no is a no.
type theseBundles struct {
	names   map[string]bool
	settled bool
}

func (b theseBundles) Names(bundle string) bool { return b.names[bundle] }
func (b theseBundles) Settled() bool            { return b.settled }

func named(bundles ...string) theseBundles {
	b := theseBundles{names: map[string]bool{}, settled: true}
	for _, bundle := range bundles {
		b.names[bundle] = true
	}
	return b
}

// licensedApps declares an app of each offer, and two that share a bundle.
func licensedApps(t *testing.T) {
	t.Helper()
	for app, offer := range map[string]Offer{"desk": Core, "mill": Own, "shop": Licensed, "till": Licensed, "yard": Licensed, "loose": Licensed} {
		RegisterPermissions(app, offer,
			Permission{ID: "see", Says: "See it", For: ForEverybody, Money: NotMoney, Opens: []VerbResource{{VerbRead, "app:" + app}}},
			Permission{ID: "send", Says: "Send", For: ForTeam, Money: NotMoney, Needs: "see", Opens: []VerbResource{{VerbExecute, "app:" + app + "/send"}}})
		t.Cleanup(func() { UnregisterPermissions(app) })
	}
	RegisterBundle("trade", "shop")
	RegisterBundle("trade", "till")
	RegisterBundle("yard", "yard")
	t.Cleanup(func() { UnregisterBundle("trade"); UnregisterBundle("yard") })
}

func withLicense(t *testing.T, l InstanceLicense, onlyTell bool) {
	t.Helper()
	t.Cleanup(SetInstanceLicense(l, onlyTell))
}

func TestWithoutALicensorEveryAppIsThere(t *testing.T) {
	licensedApps(t)
	for _, app := range []string{"desk", "mill", "shop", "loose", "nobodySaidThis"} {
		if !InstanceHas(app) || AppNow(app) != AppOn {
			t.Errorf("%s is not there", app)
		}
	}
	if LicensorNamed() || LicensedAppsNow() != "" {
		t.Error("something is asked without a licensor")
	}
}

func TestALicenseOpensTheAppsOfItsBundles(t *testing.T) {
	licensedApps(t)
	for name, c := range map[string]struct {
		license InstanceLicense
		there   []string
	}{
		"none yet":          {nil, []string{"desk", "mill"}},
		"nothing named":     {named(), []string{"desk", "mill"}},
		"a bundle":          {named("trade"), []string{"desk", "mill", "shop", "till"}},
		"every bundle":      {named("trade", "yard"), []string{"desk", "mill", "shop", "till", "yard"}},
		"an unknown bundle": {named("moon", "loose", "shop"), []string{"desk", "mill"}}, // the name of an app is no bundle
	} {
		withLicense(t, c.license, false)
		for _, app := range []string{"desk", "mill", "shop", "till", "yard", "loose", "nobodySaidThis"} {
			if got := InstanceHas(app); got != slices.Contains(c.there, app) {
				t.Errorf("%s: %s: %t", name, app, got)
			}
		}
	}
}

// Whoever asks about a right is asked for the app first: the Owner has none that the instance
// has not, and what is ticked waits. The rights of no app are nobody's to license.
func TestNobodyHoldsAPermissionOfAnAppThatIsNotThere(t *testing.T) {
	licensedApps(t)
	manager, owner := Standing{Place: PlaceManager}, Standing{Place: PlaceOwner}
	member := Standing{Place: PlaceMember, Ticks: []string{"shop/send"}}
	withPlaces(t, true, &standings{of: map[string]Standing{"owner": owner, "manager": manager, "member": member}})
	withLicense(t, named("yard"), false)
	ctx := context.Background()
	for person, standing := range map[string]Standing{"owner": owner, "manager": manager, "member": member} {
		subject := Subject{UserId: person}
		if standing.HoldsPermission("shop", "send") || standing.HoldsPermission("shop", "see") || standing.Holds(VerbExecute, "app:shop/send") ||
			CapableFor(ctx, subject, VerbExecute, "app:shop/send") || HasPermission(ctx, subject, "shop/see") {
			t.Errorf("%s holds something of an app that is not there", person)
		}
		if !standing.GivenPermission("shop", "send") {
			t.Errorf("%s has lost what was given", person)
		}
		if !CapableFor(ctx, subject, VerbRead, "app:desk") || !CapableFor(ctx, subject, VerbRead, "app:yard") || !CapableFor(ctx, subject, VerbRead, ResourceData) {
			t.Errorf("%s has lost something else", person)
		}
		for _, d := range EffectiveCapabilities(ctx, subject) {
			if d.Held && strings.HasPrefix(d.Resource, "app:shop") {
				t.Errorf("%s is told that they have %s", person, d.Resource)
			}
		}
	}
	// Work of the server that is in nobody's name goes by its role, as before.
	installFake(t, &fakeCatalog{ranks: map[string]int{"writer": 100}, grants: map[string]map[VerbResource]bool{"writer": {{VerbExecute, "app:shop/send"}: true}}})
	if !CapableFor(ctx, Subject{UserId: "system:shop", Role: RoleWriter}, VerbExecute, "app:shop/send") {
		t.Error("work without a person is asked for the license")
	}
	withLicense(t, named("trade"), false)
	if !member.HoldsPermission("shop", "send") {
		t.Error("the tick is gone after the app came back")
	}
}

// It is asked anew at each question, so a day that begins or ends counts at once.
func TestAnAppIsAskedForAtEachQuestion(t *testing.T) {
	licensedApps(t)
	license := named()
	withLicense(t, license, false)
	owner := Standing{Place: PlaceOwner}
	for _, open := range []bool{false, true, false} {
		license.names["trade"] = open
		if owner.HoldsPermission("shop", "see") != open || InstanceHas("shop") != open {
			t.Errorf("it is not %t", open)
		}
	}
}

// Work without a person hears whether it is decided yet. Before the first fetch had its chance
// it is not, and nothing is stopped for good.
func TestWorkHearsThatNothingIsDecidedYet(t *testing.T) {
	licensedApps(t)
	for name, c := range map[string]struct {
		license InstanceLicense
		shop    AppAnswer
	}{
		"nothing read yet": {nil, AppUndecided},
		"not settled":      {theseBundles{}, AppUndecided},
		"settled":          {named(), AppOff},
		"named":            {named("trade"), AppOn},
	} {
		withLicense(t, c.license, false)
		if got := AppNow("shop"); got != c.shop {
			t.Errorf("%s: %v", name, got)
		}
		if AppNow("desk") != AppOn || AppNow("mill") != AppOn || AppNow("nobodySaidThis") != AppOff {
			t.Errorf("%s: something else is not as it was declared", name)
		}
	}
}

func TestOnlyTellingClosesNothingAndSaysWhat(t *testing.T) {
	licensedApps(t)
	var said bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&said, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	withLicense(t, named(), true)
	owner := Standing{Place: PlaceOwner}
	for range 3 {
		if !owner.HoldsPermission("shop", "send") || !InstanceHas("yard") || AppNow("shop") != AppOn {
			t.Fatal("something is closed")
		}
	}
	if !owner.HoldsPermission("desk", "see") || (Standing{Place: PlaceMember}).HoldsPermission("shop", "send") {
		t.Error("a permission is not as it was")
	}
	if strings.Count(said.String(), "shop/send") != 1 || !strings.Contains(said.String(), "app=yard") || strings.Contains(said.String(), "desk") {
		t.Errorf("it says %s", said.String())
	}
}

// Two people share a kept answer only while the same apps are there.
func TestTheAppsThatAreThereHaveAName(t *testing.T) {
	licensedApps(t)
	withLicense(t, named("trade"), false)
	trade := LicensedAppsNow()
	withLicense(t, named("yard"), false)
	yard := LicensedAppsNow()
	if trade == yard || trade == "" || yard == "" {
		t.Errorf("%q and %q", trade, yard)
	}
}

func TestABundleIsSaidOnce(t *testing.T) {
	licensedApps(t)
	for name, say := range map[string]func(){
		"no bundle":        func() { RegisterBundle("", "loose") },
		"no app":           func() { RegisterBundle("moon") },
		"an app of two":    func() { RegisterBundle("moon", "shop") },
		"no app's name":    func() { RegisterBundle("moon", " ") },
		"a folder of none": func() { RegisterAppFolder("", "somewhere") },
		"a folder twice":   func() { RegisterAppFolder("shop", "twice"); RegisterAppFolder("till", "twice") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s is accepted", name)
				}
			}()
			say()
		}()
	}
	UnregisterAppFolder("twice")
	UnregisterBundle("moon")
}

func TestAnAppIsFoundByItsResourceAndItsFolder(t *testing.T) {
	licensedApps(t)
	RegisterAppFolder("shop", "shopfront")
	t.Cleanup(func() { UnregisterAppFolder("shopfront") })
	for resource, want := range map[string]string{"app:shop": "shop", "app:shop/send": "shop", "app:moon": "moon"} {
		if got := AppOfResource(resource); got != want {
			t.Errorf("%s is of %q", resource, got)
		}
	}
	for folder, want := range map[string]string{"shop": "shop", "shopfront": "shop", "moon": "moon"} {
		if got := AppOfFolder(folder); got != want {
			t.Errorf("%s is of %q", folder, got)
		}
	}
}

// remembers is a license that also says what an earlier stage of it named.
type remembers struct {
	theseBundles
	before string
}

func (r remembers) NamedBefore(bundle string) bool { return bundle == r.before }

func TestAnAppHasEndedOnlyWhereItWasThere(t *testing.T) {
	licensedApps(t)
	for name, c := range map[string]struct {
		license InstanceLicense
		ended   []string
	}{
		"none yet":                   {nil, nil},
		"one that remembers nothing": {named("yard"), nil},
		"one that named the bundle":  {remembers{named("yard"), "trade"}, []string{"shop", "till"}},
		"and names it now":           {remembers{named("trade"), "trade"}, nil},
	} {
		withLicense(t, c.license, false)
		for _, app := range []string{"desk", "mill", "shop", "till", "yard", "loose", "nobodySaidThis"} {
			if got := AppEnded(app); got != slices.Contains(c.ended, app) {
				t.Errorf("%s: %s: %t", name, app, got)
			}
		}
	}
}
