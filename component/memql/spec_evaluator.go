package memql

import (
	"context"
	"time"

	"github.com/MemQL/Engine/component/auth"
	busv1 "github.com/MemQL/Engine/component/bus/gen"
	"github.com/MemQL/Engine/component/config"
)

// AmbientEnvelope exposes the one canonical ambient envelope to the other
// evaluation surface: the LogicRunner, which evaluates MULTI-STEP logic
// bodies through its own evaluator rather than through arg expansion.
//
// It exists so that surface cannot build a second envelope. The runner binds
// the whole envelope, not just `actor`: otherwise `config.authEnabled == true`
// in a multi-step body would resolve against nothing and be a silent constant.
// One builder, or the same gate answers differently depending on which
// surface evaluated it.
//
// A NIL RECEIVER IS VALID and returns the same complete key set with the
// unset-snapshot values, because buildAmbientEnvelope guards the engine deref.
// Callers must be able to bind unconditionally: an envelope withheld leaves
// keys ABSENT, and an absent key is what makes a negated gate read true.
// "No engine" must therefore mean empty values, never missing ones.
func (e *MemQLEngine) AmbientEnvelope(ctx context.Context) map[string]any {
	return buildAmbientEnvelope(ctx, e)
}

// buildAmbientEnvelope assembles the ambient evaluation envelope: the
// resolved actor, the active partition, the engine timestamp, and the
// allow-listed config surface. Those are the reserved top-level names
// a DSL body may read besides `args`.
//
// ONE canonical envelope, shared by both surfaces that need
// it: context-specs (EvaluateSpec) and cond-predicate arg expansion.
// A second builder could drift from this one, and the same gate would
// answer differently depending on which surface evaluated it.
func buildAmbientEnvelope(ctx context.Context, engine *MemQLEngine) map[string]any {
	out := make(map[string]any, 6)
	// One canonical envelope, built UNCONDITIONALLY.
	//
	// Seeding an empty map when auth is absent would introduce a third
	// nil-representation -- absent keys -- alongside the envelope's two. An
	// absent key compares as nil, so a NEGATED actor predicate would diverge
	// from the envelope's deny answer: `isClusterOwner != false` would
	// evaluate TRUE on an absent context, a fail-open. AccessFromContext
	// already returns nil when !ok, so passing it straight through yields
	// the denying envelope with every key present.
	access, _ := auth.AccessFromContext(ctx)
	out["actor"] = auth.ActorEnvelopeMap(access)
	out["partition"] = currentPartitionFromContext(ctx)
	out["now"] = time.Now().UTC().Format(time.RFC3339Nano)
	var snapshot *busv1.ConfigSnapshot
	if engine != nil {
		if raw := engine.ConfigSnapshot(); raw != nil {
			snapshot, _ = raw.(*busv1.ConfigSnapshot)
		}
	}
	out["config"] = config.BuildPolicyConfigCtx(snapshot)
	return out
}
