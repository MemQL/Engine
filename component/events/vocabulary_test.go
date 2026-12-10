package events

import (
	"strings"
	"testing"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

// TestTheEventVocabularyHoldsNoAIWork: no event kind, subscription kind or
// kind name belongs to AI work -- completions, tool calls, model providers or
// an AI stream.
func TestTheEventVocabularyHoldsNoAIWork(t *testing.T) {
	ai := func(name string) bool {
		upper := strings.ToUpper(name)
		return strings.Contains(upper, "_AI_") || strings.HasPrefix(upper, "SI_") ||
			strings.Contains(upper, "TOOL") || strings.Contains(upper, "PROVIDER")
	}
	for _, name := range memqlv1.EventKind_name {
		if ai(name) {
			t.Errorf("the API's EventKind holds %s", name)
		}
	}
	for _, name := range memqlv1.SubscriptionKind_name {
		if ai(name) {
			t.Errorf("the API's SubscriptionKind holds %s", name)
		}
	}
	for k := KindUnspecified; k <= KindSessionAccountChanged+16; k++ {
		if ai(k.String()) {
			t.Errorf("event kind %d is named %q", k, k.String())
		}
	}
}
