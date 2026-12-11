package logger

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/MemQL/Engine/core/publicerror"
)

func TestPublicReferencesStayInThePrivateLogAtEveryLevel(t *testing.T) {
	for _, floor := range []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError} {
		t.Run(floor.String(), func(t *testing.T) {
			var out bytes.Buffer
			log := New("service", &out, floor)
			log.Info("ordinary message")
			if floor > slog.LevelInfo && out.Len() != 0 {
				t.Fatal("ordinary message bypassed the filter")
			}
			for kind, severity := range map[publicerror.Kind]string{publicerror.Refusal: "INFO", publicerror.NotReady: "WARN", publicerror.Failure: "ERROR"} {
				out.Reset()
				ref := publicerror.NewRef()
				publicerror.Record(context.Background(), log, ref, kind, "code", "reason", "token", "private-value")
				var line map[string]any
				if err := json.Unmarshal(out.Bytes(), &line); err != nil {
					t.Fatalf("%s: expected one JSON record: %v", kind, err)
				}
				if line["error_id"] != ref || line["level"] != severity || line["code"] != "reason" || line["token"] != RedactedPlaceholder || strings.Contains(out.String(), "private-value") {
					t.Fatalf("%s: record lost its reference, level, diagnosis or redaction", kind)
				}
			}
		})
	}
}
