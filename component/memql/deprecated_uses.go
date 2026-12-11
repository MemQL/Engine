package memql

// deprecated_uses.go -- the load's account of the deprecated language forms the
// DSL it read still spells.
//
// A deprecated form keeps loading while its window runs, and a load that finds
// one says so four ways, all from one scan of the sources Init loaded:
//
//   - the load report carries a Warning per use (its code the form's rule, its
//     message the form's warning), which the offline passes hand to the author
//     -- memqllint prints it -- and which a strict boot ignores;
//   - one WARN log line per use names the file, line and column;
//   - memql_dsl_deprecated_uses_total{rule} rises by the uses found, so
//     refusing a form is a decision taken on evidence rather than on a guess
//     about who still writes it;
//   - MemQLEngine.DeprecatedUses lists them, for a surface that shows where the
//     cluster's DSL still spells one.
//
// Once the form's window is spent the same use is a strict-boot problem
// instead: a coded Skip carrying the refusal the parser makes of the spelling,
// so a load and a parse say one thing about it. The load records it here rather
// than trusting each construct's loader to: a concept's parse failure is a
// concept skip recorded before Init (ExtractConceptDecls) that
// names the parse error rather than the form, and `array(T)` is written in
// concepts.
//
// WHAT IS SCANNED is what Init reads its constructs from, the merged tree
// baseloader.ReadAll returns: the embedded core tree, every registered pack and
// every domain mounted from MEMQL_DSL_PATH or as a lint overlay, each file
// through its edition's front end. A durably promoted authored construct is not
// in that tree -- it is recompiled from its stored row after Init -- and is not
// scanned.
//
// # Which release the window is read at
//
// The whole decision is deprecation.Form.RefusesAt(release), and this is the
// component that knows which release the binary is: core/buildinfo's link-time
// stamp, which is EMPTY in every build that was not cut from a release. So a
// dev build, a test binary and the language server read "", which window.go
// cannot parse and therefore fails OPEN on -- they warn and never refuse --
// while a cluster cut from the release that closes a window refuses it with no
// flag for anyone to remember to flip. init() rather than a call inside Init:
// the parser consults the same answer, and a parse can happen before any engine
// is built.
//
// Setting it HERE, in the engine, is also what keeps the escape hatch open
// after the door shuts: a migration tool that does not import this package
// keeps Current() empty and still reads a form the engine has stopped
// loading. A migration tool that refused the spelling it exists to remove
// would leave a bundle with no way across.

import (
	"fmt"
	"log/slog"
	"sort"

	"github.com/MemQL/Engine/component/language/deprecation"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql/baseloader"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/core/buildinfo"
)

func init() { deprecation.SetCurrent(buildinfo.Release()) }

// deprecatedFormsComponent is the load-report scope of a deprecated-form
// finding.
const deprecatedFormsComponent = "memql.deprecatedForms"

// DeprecatedUseRecord is one use of a deprecated form in a source the last Init
// loaded.
type DeprecatedUseRecord struct {
	// Rule is the form's rule (deprecation.Form.Rule); File the source's path
	// in the DSL tree; Text the spelling as written.
	Rule, File, Text string
	// Line and Column are where the spelling starts in File, 1-based, the
	// column counting runes.
	Line, Column int
}

// DeprecatedUses returns every use of a deprecated form -- inside its window or
// past it -- in the sources the last Init loaded, sorted by file, then line,
// then column. Nil before Init and when nothing loaded spells one. The slice is
// the caller's.
func (e *MemQLEngine) DeprecatedUses() []DeprecatedUseRecord {
	r := e.loadReport
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.deprecatedUses) == 0 {
		return nil
	}
	return append([]DeprecatedUseRecord(nil), r.deprecatedUses...)
}

func recordDeprecatedUsesWithMetrics(report *LoadReport, files []baseloader.RawFile, logger *slog.Logger, release string, publish bool) {
	var records []DeprecatedUseRecord
	for _, f := range files {
		for _, u := range languageParser.ScanDeprecatedUses(f.Content) {
			records = append(records, DeprecatedUseRecord{Rule: u.Rule, File: f.Path, Text: u.Text, Line: u.Line, Column: u.Column})
		}
	}
	sort.SliceStable(records, func(i, j int) bool {
		a, b := records[i], records[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Column < b.Column
	})

	// One Tracker per registered form, each over its own window at release:
	// the counting and the decision then come from the same object, so a use
	// cannot be counted under one reading of the window and judged under
	// another (component/language/deprecation).
	trackers := deprecation.Trackers(release)
	refused := map[string]map[string]bool{} // file -> the rules refused in it
	for _, rec := range records {
		form, ok := deprecation.Lookup(rec.Rule)
		if !ok {
			continue // unreachable while every rule the scanner reports is registered (parser tests hold it)
		}
		tracker := trackers[rec.Rule]
		tracker.Record(rec.Rule)
		at := fmt.Sprintf("%s:%d:%d", rec.File, rec.Line, rec.Column)
		if tracker.Refuses(rec.Rule) {
			use := languageParser.DeprecatedUse{Rule: rec.Rule, Line: rec.Line, Column: rec.Column, Text: rec.Text}
			report.AddSkip(baseloader.SkipFor(deprecatedFormsComponent, "deprecated form", rec.Text, rec.File, "parse",
				languageParser.DeprecatedUseRefusal(use, form)))
			if refused[rec.File] == nil {
				refused[rec.File] = map[string]bool{}
			}
			refused[rec.File][rec.Rule] = true
			if logger != nil {
				logger.Error("DSL uses a deprecated form whose window has closed: refused",
					"component", deprecatedFormsComponent, "rule", form.Rule, "at", at, "detail", form.Refusal())
			}
			continue
		}
		report.AddWarning(baseloader.Warning{
			Component: deprecatedFormsComponent,
			File:      rec.File,
			Line:      rec.Line,
			Column:    rec.Column,
			Code:      form.Rule,
			Message:   form.Warning(),
		})
		if logger != nil {
			logger.Warn("DSL uses a deprecated form",
				"component", deprecatedFormsComponent, "rule", form.Rule, "at", at, "detail", form.Warning())
		}
	}
	if publish {
		for rule, tracker := range trackers {
			metrics.DSLDeprecatedUse(rule, tracker.Counts()[rule])
		}
	}

	report.mu.Lock()
	report.deprecatedUses = records
	// ONE USE, ONE PROBLEM. The construct that spells a refused form does not
	// parse either, and its loader -- which runs before this pass -- records
	// that as a skip carrying the SAME rule: the parser's refusal of the same
	// spelling, but positioned in the declaration the loader parsed rather
	// than in the file, so a use at line 19 of a file reads "line 3" there.
	// This pass's refusal is the one with the author's position,
	// so a loader's coded echo of it is dropped. The construct stays unloaded
	// -- a skip is a report, not the decision -- and a loader skip saying
	// something else (a concept DROPPED, which names what fails with it)
	// carries no rule and is kept.
	if len(refused) > 0 {
		kept := report.Skipped[:0]
		for _, sk := range report.Skipped {
			if sk.Component != deprecatedFormsComponent && refused[sk.File][sk.Code] {
				continue
			}
			kept = append(kept, sk)
		}
		report.Skipped = kept
	}
	report.mu.Unlock()
}
