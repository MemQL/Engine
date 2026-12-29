package adminops

import (
	"os"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// Most tests here are about who may change whom by their roles, which decide where places do
// not. A test about places lets them decide itself (placesDecide).
func TestMain(m *testing.M) {
	auth.SetPlacesDecide(false)
	os.Exit(m.Run())
}
