package memql

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// promotedLoggerGuardRe finds a Logger nil-check reached THROUGH an
// engine value (`e.Logger`, `m.engine.Logger`) -- the promoted-field
// form that dereferences a possibly-nil embedded *component.Component.
// Direct struct fields (`deps.Logger` on a deps struct) are not
// promoted and are excluded by construction.
var promotedLoggerGuardRe = regexp.MustCompile(`\b(?:e|m\.engine)\.Logger != nil`)

// componentGuardedRe matches the correct form: the Component checked
// before the promoted Logger, anywhere earlier on the line.
var componentGuardedRe = regexp.MustCompile(`\b(?:e|m\.engine)\.Component != nil`)

// TestNoUnguardedPromotedLoggerChecks keeps that panic out of the
// package: every `e.Logger != nil` guard must be preceded by an
// `e.Component != nil` check on the same line, or the guard itself
// panics on a Component-less engine.
func TestNoUnguardedPromotedLoggerChecks(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	var offenders []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, readErr := os.ReadFile(filepath.Join(".", name))
		if readErr != nil {
			t.Fatalf("read %s: %v", name, readErr)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if !promotedLoggerGuardRe.MatchString(line) {
				continue
			}
			if componentGuardedRe.MatchString(line) {
				continue
			}
			offenders = append(offenders, fmt.Sprintf("%s:%d: %s", name, i+1, strings.TrimSpace(line)))
		}
	}
	if len(offenders) > 0 {
		t.Errorf("%d unguarded promoted-Logger check(s) -- Logger is promoted through the embedded *component.Component, so this panics on a Component-less engine; guard with `e.Component != nil && e.Logger != nil`:\n  %s",
			len(offenders), strings.Join(offenders, "\n  "))
	}
}
