package publicerror

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"regexp"
	"strings"
	"testing"
)

var refPattern = regexp.MustCompile(`^ERR-[0-9a-f]{32}$`)

// TestTheMessageIsTheOneEveryInterfaceShows pins the text the platform's
// interface boundary sends, word for word: an interface shows one message
// whichever side of the platform failed.
func TestTheMessageIsTheOneEveryInterfaceShows(t *testing.T) {
	if Message != "Something went wrong. Contact an administrator with this reference." {
		t.Fatalf("Message = %q", Message)
	}
}

// TestNewRefIs128RandomBitsInHex: "ERR-" and 32 lowercase hex digits, a fresh
// one every time.
func TestNewRefIs128RandomBitsInHex(t *testing.T) {
	seen := make(map[string]bool)
	for range 1000 {
		ref := NewRef()
		if !refPattern.MatchString(ref) {
			t.Fatalf("NewRef() = %q, want ^ERR-[0-9a-f]{32}$", ref)
		}
		if seen[ref] {
			t.Fatalf("NewRef() repeated %q", ref)
		}
		seen[ref] = true
	}
}

// TestIsRefAcceptsOnlyWhatNewRefMakes: the old six-digit form, upper-case hex,
// a prefix alone and text around a reference are not references.
func TestIsRefAcceptsOnlyWhatNewRefMakes(t *testing.T) {
	if !IsRef(NewRef()) {
		t.Fatal("IsRef refused a reference NewRef made")
	}
	for _, s := range []string{
		"",
		"ERR-",
		"ERR-a1b2c3",
		"ERR-000000",
		"ERR-ABCDEF0123456789ABCDEF0123456789",
		"err-abcdef0123456789abcdef0123456789",
		"ERR-abcdef0123456789abcdef012345678",
		"ERR-abcdef0123456789abcdef01234567890",
		"ERR-abcdef0123456789abcdef012345678g",
		" ERR-abcdef0123456789abcdef0123456789",
		"ERR-abcdef0123456789abcdef0123456789\n",
		"x ERR-abcdef0123456789abcdef0123456789",
	} {
		if IsRef(s) {
			t.Errorf("IsRef(%q) = true", s)
		}
	}
}

// TestWithRefCarriesAReferenceTheServerMinted: what server code put on a
// context comes back; a context nothing put one on answers "", and so does one
// handed text that is not a reference.
func TestWithRefCarriesAReferenceTheServerMinted(t *testing.T) {
	ref := NewRef()
	if got := RefFrom(WithRef(context.Background(), ref)); got != ref {
		t.Fatalf("RefFrom(WithRef(ref)) = %q, want %q", got, ref)
	}
	if got := RefFrom(context.Background()); got != "" {
		t.Fatalf("RefFrom(empty context) = %q, want \"\"", got)
	}
	if got := RefFrom(nil); got != "" {
		t.Fatalf("RefFrom(nil) = %q, want \"\"", got)
	}
	for _, s := range []string{"", "ERR-123456", "a caller's id", "ERR-ABCDEF0123456789ABCDEF0123456789"} {
		if got := RefFrom(WithRef(context.Background(), s)); got != "" {
			t.Errorf("RefFrom(WithRef(%q)) = %q, want \"\"", s, got)
		}
	}
	// A value under some other key is not a reference, whatever it holds.
	type otherKey struct{}
	ctx := context.WithValue(context.Background(), otherKey{}, ref)
	if got := RefFrom(ctx); got != "" {
		t.Fatalf("RefFrom read a value it did not put there: %q", got)
	}
}

// TestRecordWritesOneLineUnderTheReference: the line names the reference, the
// kind and the attributes the caller approved, at the level the kind says.
func TestRecordWritesOneLineUnderTheReference(t *testing.T) {
	for _, tc := range []struct {
		kind  Kind
		level string
	}{
		{Failure, "ERROR"},
		{Panic, "ERROR"},
		{Refusal, "INFO"},
		{NotReady, "WARN"},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			ref := NewRef()
			Record(context.Background(), logger, ref, tc.kind, "status", 500, slog.String("error", "disk full"))

			lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
			if len(lines) != 1 {
				t.Fatalf("Record wrote %d lines, want 1:\n%s", len(lines), buf.String())
			}
			var line map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"msg":          "public error",
				"level":        tc.level,
				"error_id":     ref,
				"failure_kind": string(tc.kind),
				"status":       float64(500),
				"error":        "disk full",
			}
			for key, value := range want {
				if line[key] != value {
					t.Errorf("%s = %v, want %v (line %s)", key, line[key], value, lines[0])
				}
			}
		})
	}
}

// TestRecordWithoutALoggerStillWrites: a nil logger is the process default,
// never a dropped line.
func TestRecordWithoutALoggerStillWrites(t *testing.T) {
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	ref := NewRef()
	Record(nil, nil, ref, Failure, "error", "the reason")
	if !strings.Contains(buf.String(), `"error_id":"`+ref+`"`) || !strings.Contains(buf.String(), "the reason") {
		t.Fatalf("the default logger did not get the line: %q", buf.String())
	}
}

func TestAFilteredLoggerKeepsTheRefusalReference(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))
	ref := NewRef()
	Record(context.Background(), logger, ref, Refusal, "code", "capability_not_held")
	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil || record["error_id"] != ref || record["level"] != "INFO" {
		t.Fatal("the refusal reference is missing from the private log")
	}
}
