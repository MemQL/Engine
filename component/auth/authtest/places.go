package authtest

import (
	"context"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// RolesDecide runs a test the way of an instance where MEMQL_PLACES is "off": roles, grants
// and denials decide. A test that is about one of these says so with it.
func RolesDecide(t testing.TB) {
	t.Helper()
	t.Cleanup(auth.SetPlacesDecide(false))
}

// BothWays runs a test where places decide and where roles do. It is for one that says the
// same of both.
func BothWays(t *testing.T, test func(*testing.T)) {
	t.Helper()
	t.Run("where places decide", test)
	t.Run("where roles decide", func(t *testing.T) {
		RolesDecide(t)
		test(t)
	})
}

// at is a place that everybody has.
type at auth.Place

func (a at) StandingOf(context.Context, string) (auth.Standing, error) {
	return auth.Standing{Place: auth.Place(a)}, nil
}

// EverybodyIs lets places decide, with everybody at one place.
func EverybodyIs(t testing.TB, place auth.Place) {
	t.Helper()
	EverybodyStandsAt(t, place)
	t.Cleanup(auth.SetPlacesDecide(true))
}

// EverybodyStandsAt answers one place for everybody who is asked about. What decides stays.
func EverybodyStandsAt(t testing.TB, place auth.Place) {
	t.Helper()
	before := auth.InstalledStandingSource()
	auth.SetStandingSource(at(place))
	t.Cleanup(func() { auth.SetStandingSource(before) })
}

// FromBefore stores somebody whom an instance has had since before places decided: they have no
// role. The server's own code stores nobody like that where places decide.
func FromBefore(store func() error) error {
	defer auth.SetPlacesDecide(false)()
	return store()
}
