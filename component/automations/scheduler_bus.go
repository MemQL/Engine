package automations

import (
	"github.com/MemQL/Engine/component/bus"
)

// SetWiring configures the bus wiring for channel-based communication.
// When set, the scheduler can route engine requests through the bus
// instead of calling engine methods directly.
func (s *Scheduler) SetWiring(w *bus.Wiring) {
	s.wiring = w
}
