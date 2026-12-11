package memql

import (
	"testing"

	"github.com/stretchr/testify/assert"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

// TestIsServiceAccountPayload_Allowlist pins the surface-pinning contract for
// #691: a class="service_account" token may run the read/query surface and
// the control frames, but NEVER a credential change. A leaked synthetic
// credential therefore can't escalate.
func TestIsServiceAccountPayload_Allowlist(t *testing.T) {
	allowed := []any{
		&memqlv1.MemqlClientMessage_ClientHello{},
		&memqlv1.MemqlClientMessage_Ack{},
		&memqlv1.MemqlClientMessage_Unsubscribe{},
		&memqlv1.MemqlClientMessage_CancelRequest{},
		&memqlv1.MemqlClientMessage_ExecuteQuery{},
		&memqlv1.MemqlClientMessage_Subscribe{},
		&memqlv1.MemqlClientMessage_ConceptsList{},
		&memqlv1.MemqlClientMessage_ConceptsSubscribe{},
		&memqlv1.MemqlClientMessage_MyAccess{},
	}
	for _, p := range allowed {
		assert.Truef(t, isServiceAccountPayload(p), "%T must be admitted", p)
	}
	// Credential changes must be rejected -- this is the whole point.
	rejected := []any{
		&memqlv1.MemqlClientMessage_RotateAuth{},
		&memqlv1.MemqlClientMessage_RevokeAllSessions{},
	}
	for _, p := range rejected {
		assert.Falsef(t, isServiceAccountPayload(p), "%T must be rejected", p)
	}
}
