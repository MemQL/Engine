package memql

import (
	"testing"
)

func TestRuntimeEvaluator_DaysBetween(t *testing.T) {
	eval := NewRuntimeEvaluator(&RuntimeContext{})

	tests := []struct {
		name     string
		date1    string
		date2    string
		expected int
		hasError bool
	}{
		{"same day", "2025-01-15", "2025-01-15", 0, false},
		{"one day", "2025-01-15", "2025-01-16", 1, false},
		{"one week", "2025-01-15", "2025-01-22", 7, false},
		{"negative", "2025-01-22", "2025-01-15", -7, false},
		{"with timestamps", "2025-01-15T00:00:00Z", "2025-01-22T00:00:00Z", 7, false},
		{"invalid date1", "invalid", "2025-01-15", 0, true},
		{"invalid date2", "2025-01-15", "invalid", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := eval.EvaluateDaysBetween(tt.date1, tt.date2)
			if tt.hasError {
				if err == nil {
					t.Error("expected error, got none")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if result != tt.expected {
				t.Errorf("expected %d, got %d", tt.expected, result)
			}
		})
	}
}
