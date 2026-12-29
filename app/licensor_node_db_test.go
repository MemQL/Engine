package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/license"
	"github.com/MemQL/Engine/component/memql"
)

// The API node of an instance with a licensor fetches the license from its start, tries again
// while the licensor has none, and goes by it.
func TestTheAPINodeFetchesItsLicense(t *testing.T) {
	keepProcessState(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var text atomic.Pointer[string]
	licensor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if signed := text.Load(); signed != nil {
			_, _ = io.WriteString(w, *signed)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer licensor.Close()
	key, instance := licensorSettings(t, licensor.URL)
	var node *App
	startAPINode(t, ctx, "an API node with a licensor", func(a *App) {
		node, a.licenseFetcher.Transport = a, licensor.Client().Transport
	})
	asked := func() string {
		_, check, _ := node.engine.InstanceLicense()
		return check.Outcome
	}
	require.Eventually(t, func() bool { return asked() == memql.LicenseRefused }, patient, 50*time.Millisecond)
	require.True(t, auth.LicensorNamed())

	signed := license.Sign(key, license.License{Licensor: "licensor.example.test", Instance: instance, Number: 1, Zone: "Europe/Zurich",
		Stages: []license.Stage{{From: "2020-01-01", Apps: []string{"trade"}}}})
	text.Store(&signed)
	require.Eventually(t, func() bool { return asked() == memql.LicenseFetched }, patient, 50*time.Millisecond)
	held, _, _ := node.engine.InstanceLicense()
	require.True(t, held.Names("trade", time.Now()))
}
