package events

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPublishAndWaitForMatchingHandlers(t *testing.T) {
	b := NewBus()
	defer b.Close()
	release := make(chan struct{})
	defer close(release)
	entered := make(chan struct{})
	b.Subscribe("system.#", func(Event) {
		close(entered)
		<-release
	})
	b.Subscribe("other", func(Event) { t.Error("unexpected delivery") })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- b.PublishAndWait(ctx, NewEvent(TopicSystemShutdown, KindSystemShutdown, nil)) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown listener never entered")
	}
	select {
	case err := <-result:
		t.Fatalf("returned while a handler was still running: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a blocked handler held the caller past cancellation")
	}
}

func TestPublishAndWaitCompletesEachDeliveryWithOwnPayload(t *testing.T) {
	b := NewBus()
	defer b.Close()
	changed := make(chan struct{})
	b.Subscribe("test", func(e Event) { e.Payload["state"] = "changed"; close(changed) })
	var got any
	b.Subscribe("test", func(e Event) { <-changed; got = e.Payload["state"] })
	original := NewEvent("test", KindMessage, map[string]any{"state": "original"})
	if err := b.PublishAndWait(t.Context(), original); err != nil {
		t.Fatal(err)
	}
	if got != "original" || original.Payload["state"] != "original" {
		t.Fatal("a subscriber's payload change escaped its own delivery")
	}
}
