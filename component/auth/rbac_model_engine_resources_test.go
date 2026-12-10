package auth

import "testing"

// TestTheMirrorHoldsOnlyTheEnginesOwnResources: the engine enforces and the
// apps hold the rules, so the compiled mirror of the predefined roles grants
// only the engine's own resources. An app's capabilities arrive as that app's
// own seeds, read through the catalog.
func TestTheMirrorHoldsOnlyTheEnginesOwnResources(t *testing.T) {
	engine := map[string]bool{
		ResourcePrincipal: true, ResourceConstruct: true, ResourceData: true,
		ResourceDeployment: true, ResourceAdmission: true, ResourceGroup: true,
		ResourceRole: true,
	}
	for role, set := range capabilitySets {
		for pair := range set {
			if !engine[pair.resource] {
				t.Errorf("%s holds %s on %q, which is not one of the engine's own resources", role, pair.verb, pair.resource)
			}
		}
	}
}
