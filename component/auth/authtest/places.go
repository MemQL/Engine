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

// at is a place that everybody has.
type at auth.Place

func (a at) StandingOf(context.Context, string) (auth.Standing, error) {
	return auth.Standing{Place: auth.Place(a)}, nil
}

// EverybodyIs lets places decide, with everybody at one place.
func EverybodyIs(t testing.TB, place auth.Place) {
	t.Helper()
	before := auth.InstalledStandingSource()
	auth.SetStandingSource(at(place))
	t.Cleanup(func() { auth.SetStandingSource(before) })
	t.Cleanup(auth.SetPlacesDecide(true))
}
