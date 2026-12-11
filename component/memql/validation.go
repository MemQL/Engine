package memql

// ValidationReport summarizes boot-time validation results for all MemQL components.
// This provides a structured view of system health at startup.
type ValidationReport struct {
	Concepts    ValidationSection
	Functions   ValidationSection
	Automations ValidationSection
	Specs       ValidationSection
	Shapes      ValidationSection
	Providers   ValidationSection
}

// ValidationSection tracks loading statistics for a single component type.
type ValidationSection struct {
	Loaded  int
	Skipped int
	Errors  []ValidationError
}

// ValidationError describes a specific validation failure.
type ValidationError struct {
	Name  string
	File  string
	Error string
}

// TotalErrors returns the total number of errors across all sections.
func (r *ValidationReport) TotalErrors() int {
	return len(r.Concepts.Errors) +
		len(r.Functions.Errors) +
		len(r.Automations.Errors) +
		len(r.Specs.Errors) +
		len(r.Shapes.Errors) +
		len(r.Providers.Errors)
}

// TotalSkipped returns the total number of skipped items across all sections.
func (r *ValidationReport) TotalSkipped() int {
	return r.Concepts.Skipped +
		r.Functions.Skipped +
		r.Automations.Skipped +
		r.Specs.Skipped +
		r.Shapes.Skipped +
		r.Providers.Skipped
}

// Status returns "healthy" if no errors, "degraded" if there are skipped items, "unhealthy" if there are errors.
func (r *ValidationReport) Status() string {
	if r.TotalErrors() > 0 {
		return "unhealthy"
	}
	if r.TotalSkipped() > 0 {
		return "degraded"
	}
	return "healthy"
}
