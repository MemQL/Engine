package memql

import (
	"strings"
	"testing"
)

// keyword_slices_comments_test.go -- ExtractKeywordSlices and comments.
//
// ExtractKeywordSlices must not run its header regex and brace walk over RAW
// source, or a commented-out declaration is extracted and LOADED. It is the
// extractor behind `extractAdapter` in unified_kinds_loader.go, i.e. behind
// concepts, shapes, specs and builtins, and these are not all inert schema:
//
//   - concept -- a commented-out schema would be live: it validates writes and
//     appears in the concepts API.
//   - builtin -- an author disabling a capability by commenting it out would
//     not have disabled it.
//   - shape / spec -- same shape, lower stakes.
//
// The tree HAS a documented way to disable a construct -- `@disabled` -- and
// nothing would warn that the comment form silently does not work.
//
// # The pattern
//
// ExtractFunctionSlices and ExtractAutomationSlices are comment-aware the same
// way: detect headers and match braces on
// `languageParser.BlankComments(source)` (which preserves byte offsets), keep
// cutting the emitted slice from the ORIGINAL source so authored comments
// survive in the slice text, and keep the `@`-attribute preamble walk on the
// ORIGINAL source.
//
// That last part is the trap, and it is why the walk is NOT moved to the
// blanked view: BlankComments blanks `//` lines too, and the preamble walk
// treats a `//` line as part of the preamble. Walking the blanked view makes it
// stop at such a line and strip the `@`-attributes above it -- silently
// dropping a construct's annotations. TestPreambleSurvivesALineComment
// below pins that.

func TestExtractKeywordSlicesSkipsBlockCommentedDeclarations(t *testing.T) {
	for _, tc := range []struct {
		keyword string
		src     string
		want    []string
	}{
		{
			"concept",
			"/*\nconcept commentedConcept {\n  a string\n}\n*/\nconcept liveConcept {\n  b string\n}\n",
			[]string{"liveConcept"},
		},
		{
			"builtin",
			"/*\nbuiltin commentedBuiltin {\n  a string\n}\n*/\nbuiltin liveBuiltin {\n  b string\n}\n",
			[]string{"liveBuiltin"},
		},
		{
			"seed",
			"/*\nseed commentedSeed {\n  meta { key env(\"X\") }\n}\n*/\nseed liveSeed {\n  params { x 1 }\n}\n",
			[]string{"liveSeed"},
		},
		{
			"shape",
			"/*\nshape user commentedShape {\n  row.id\n}\n*/\nshape user liveShape {\n  row.id\n}\n",
			[]string{"liveShape"},
		},
		// A LINE-commented declaration is the same defect in the cheaper
		// spelling, and the one an author is most likely to reach for.
		{
			"concept",
			"// concept lineCommentedConcept {\n//   a string\n// }\nconcept liveAfterLineComment {\n  b string\n}\n",
			[]string{"liveAfterLineComment"},
		},
		// Only the commented one exists -> nothing is extracted. Pinned
		// separately because a fix that merely reorders the slice would still
		// pass the cases above.
		{
			"builtin",
			"/*\nbuiltin onlyCommented {\n  a string\n}\n*/\n",
			nil,
		},
	} {
		t.Run(tc.keyword+"/"+strings.Join(tc.want, ","), func(t *testing.T) {
			got := sliceNames(ExtractKeywordSlices(tc.src, tc.keyword))
			if len(got) != len(tc.want) {
				t.Fatalf("extracted %v, want %v -- a commented-out %s must not be loaded",
					got, tc.want, tc.keyword)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("slice %d = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// TestPreambleSurvivesALineComment is the guard on the pattern's one trap.
//
// BlankComments blanks `//` lines, and the preamble walk treats a `//` line as
// part of the preamble. If the walk runs on the BLANKED view it stops at the
// blanked line and silently strips every `@`-attribute above it -- so a
// construct's annotations vanish, which is a worse failure than loading a
// commented-out one (an author's `@disabled` would stop reaching the parser).
//
// function_slices.go makes the same split; this pins it here.
func TestPreambleSurvivesALineComment(t *testing.T) {
	src := "@description(\"live\")\n// why this exists\nbuiltin annotated {\n  a string\n}\n"

	slices := ExtractKeywordSlices(src, "builtin")
	if len(slices) != 1 {
		t.Fatalf("extracted %d slices, want 1: %v", len(slices), sliceNames(slices))
	}
	got := slices[0].Source

	for _, want := range []string{`@description("live")`, "// why this exists"} {
		if !strings.Contains(got, want) {
			t.Errorf("emitted slice lost %q -- the preamble walk must run on the ORIGINAL source, "+
				"not the comment-blanked view, or annotations above a `//` line are dropped. "+
				"Got:\n%s", want, got)
		}
	}
}

// TestExtractKeywordSlicesKeepsAuthoredCommentsInTheSliceText pins the other
// half of the offset-preserving design: the slice is cut from the ORIGINAL, so
// a comment INSIDE a live construct survives into the emitted text rather than
// arriving blanked.
func TestExtractKeywordSlicesKeepsAuthoredCommentsInTheSliceText(t *testing.T) {
	src := "concept live {\n  // the field's reason\n  a string\n}\n"

	slices := ExtractKeywordSlices(src, "concept")
	if len(slices) != 1 {
		t.Fatalf("extracted %d slices, want 1", len(slices))
	}
	if !strings.Contains(slices[0].Source, "// the field's reason") {
		t.Errorf("the emitted slice was cut from the blanked view -- authored comments must "+
			"survive in the slice text. Got:\n%s", slices[0].Source)
	}
}

// TestExtractKeywordSlicesStillFindsCommentAdjacentDeclarations guards against
// over-correcting: a declaration that merely SITS NEXT TO a comment, or has a
// brace-bearing comment inside it, must still be found.
func TestExtractKeywordSlicesStillFindsCommentAdjacentDeclarations(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{
			"brace inside a comment does not unbalance the walk",
			"concept live {\n  /* } not a real close */\n  a string\n}\nconcept second {\n  b string\n}\n",
			[]string{"live", "second"},
		},
		{
			"doc comment above",
			"/// docs\nconcept live {\n  a string\n}\n",
			[]string{"live"},
		},
		{
			"block comment above, live declaration below",
			"/* parked note, see below */\nconcept live {\n  a string\n}\n",
			[]string{"live"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := sliceNames(ExtractKeywordSlices(tc.src, "concept"))
			if len(got) != len(tc.want) {
				t.Fatalf("extracted %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("slice %d = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}
