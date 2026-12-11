package automations

import (
	"context"
	"errors"
	"testing"
)

func TestRequiredJournalMissing(t *testing.T) {
	a := statementAutomation(t, "@template\n@journalRequired\nautomation guarded { builtin prepare() }")
	probe := newStmtProbe()
	_, err := NewExecutor(ExecutorOptions{StepRegistry: probe}).Execute(context.Background(), a, "test")
	if !errors.Is(err, ErrJournalRequired) || len(probe.callees()) != 0 {
		t.Fatalf("missing journal ran work: %v %v", err, probe.callees())
	}
}
