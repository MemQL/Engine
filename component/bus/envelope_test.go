package bus

import (
	"sort"
	"strings"
	"testing"

	busv1 "github.com/MemQL/Engine/component/bus/gen"
)

// TestTheEnvelopeCarriesOnlyTheEnginesOwnTraffic: the in-process bus carries
// requests into the engine and events onto the event bus, and nothing else.
// AI invocations, tool calls, prompt rendering, agent delegation and
// integration dispatch are not the engine's.
func TestTheEnvelopeCarriesOnlyTheEnginesOwnTraffic(t *testing.T) {
	fields := (&busv1.InternalMessage{}).ProtoReflect().Descriptor().Oneofs().ByName("payload").Fields()
	var got []string
	for i := 0; i < fields.Len(); i++ {
		got = append(got, string(fields.Get(i).Name()))
	}
	sort.Strings(got)
	want := []string{"engine_execute", "engine_execute_response", "event_publish"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("the envelope's payloads are %v, want %v", got, want)
	}

	messages := busv1.File_bus_proto.Messages()
	for i := 0; i < messages.Len(); i++ {
		name := string(messages.Get(i).Name())
		for _, word := range []string{"AI", "Tool", "Prompt", "Delegation", "Integration"} {
			if strings.Contains(name, word) {
				t.Errorf("the bus defines %s, which is not the engine's", name)
			}
		}
	}
}
