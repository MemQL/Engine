package automations

import (
	"fmt"
)

// ModeRefusal describes a fire refused by the process-local concurrency mode.
type ModeRefusal struct {
	Automation, Mode, InFlightRunId string
	Max                             int
}

func (r *ModeRefusal) Error() string {
	return fmt.Sprintf("mode %s: automation %s has run %s in flight (max %d); this fire is refused [mode_refused]", r.Mode, r.Automation, r.InFlightRunId, r.Max)
}
