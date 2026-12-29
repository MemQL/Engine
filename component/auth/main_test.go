package auth

import (
	"os"
	"testing"
)

// Most tests here are about roles, grants and denials, which decide where places do not. A test
// about places lets them decide itself (withPlaces).
func TestMain(m *testing.M) {
	SetPlacesDecide(false)
	os.Exit(m.Run())
}
