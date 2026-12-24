package events

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// Nobody is told of a row whose event does not name the row's concept, because nothing
// says who reads it. Whoever published the event left something out, so the log of the
// node it is published on says where: once, however many listen, and also where nobody
// does. It does not say what the row holds. A copy that came from another node was told
// there.
func TestARowsEventWithoutAConceptIsLoggedOnceWhereItIsPublished(t *testing.T) {
	const row = "about it"
	topic := TopicNodeUpdated("v1:notes:note")
	about := func(topic string, payload map[string]any) Event { return NewEvent(topic, KindNodeUpdated, payload) }
	carried := about(topic, map[string]any{"id": "one", "text": row})
	carried.OriginNodeId = "node-1"
	for name, tc := range map[string]struct {
		event  Event
		logged bool
	}{
		"none":                     {about(topic, map[string]any{"id": "one", "text": row, "payload": map[string]any{"text": row}}), true},
		"an empty one":             {about(topic, map[string]any{"concept": " ", "text": row}), true},
		"one that is not a name":   {about(topic, map[string]any{"concept": map[string]any{"name": "v1:notes:note"}, "text": row}), true},
		"nothing at all":           {about(topic, nil), true},
		"none in the topic either": {about(TopicNodeUpdated(""), map[string]any{"text": row}), true},
		"its concept":              {about(topic, map[string]any{"concept": "v1:notes:note", "text": row}), false},
		"none, about no row":       {about(TopicSessionOpened, map[string]any{"text": row}), false},
		"none, from another node":  {carried, false},
	} {
		for way, publish := range map[string]func(*Bus, Event){"at once": (*Bus).Publish, "and waits": (*Bus).PublishSync} {
			for _, listeners := range []int{0, 1, 3} {
				t.Run(fmt.Sprintf("%s, %s, %d listen", name, way, listeners), func(t *testing.T) {
					var log bytes.Buffer
					b := NewBus(WithLogger(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))))
					for range listeners {
						b.Subscribe("#", func(Event) {})
					}
					publish(b, tc.event)

					lines := strings.Split(strings.TrimSpace(log.String()), "\n")
					if !tc.logged {
						if log.Len() != 0 {
							t.Fatalf("logged %q", log.String())
						}
						return
					}
					if len(lines) != 1 || !strings.Contains(lines[0], "names no concept") || !strings.Contains(lines[0], "topic="+tc.event.Topic) {
						t.Fatalf("logged %q, and not one line with the topic", log.String())
					}
					if strings.Contains(log.String(), row) {
						t.Fatalf("a row was written into the log: %q", log.String())
					}
				})
			}
		}
	}
}
