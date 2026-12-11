package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// An app's wiring claims in the instance's one register: what it claims, the
// engine's guards and every other node see.
func TestAWiringClaimsInTheInstancesRegister(t *testing.T) {
	e, _ := testEngineAndDB(t)
	suffix := make([]byte, 4)
	_, err := rand.Read(suffix)
	require.NoError(t, err)
	host := "wired-" + hex.EncodeToString(suffix) + ".example.test"
	ctx := context.Background()

	w := &Wiring{app: &App{Logger: discardLogger(), engine: e}, name: "notices"}
	require.NoError(t, w.Hostnames().Claim(ctx, host, "v1:bulletin:notice:wired"))
	holder, held, err := e.Hostnames().Holder(ctx, host)
	require.NoError(t, err)
	require.True(t, held)
	require.Equal(t, "v1:bulletin:notice:wired", holder)
}
