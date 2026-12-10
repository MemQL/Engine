package bus

import (
	"context"
	"testing"
	"time"

	busv1 "github.com/MemQL/Engine/component/bus/gen"
)

func TestNewWiring(t *testing.T) {
	cfg := DefaultChannelConfig()
	w := NewWiring(cfg)

	if w.EngineRequests == nil {
		t.Error("expected EngineRequests channel")
	}
	if w.EventPublishCh == nil {
		t.Error("expected EventPublishCh channel")
	}
}

func TestWiringChannelCapacities(t *testing.T) {
	cfg := ChannelConfig{
		Default: 32,
		Overrides: map[string]int{
			ChanEngineRequests: 128,
		},
	}
	w := NewWiring(cfg)

	if w.EngineRequests.Cap() != 128 {
		t.Errorf("expected EngineRequests cap=128, got %d", w.EngineRequests.Cap())
	}
	if w.EventPublishCh.Cap() != 32 {
		t.Errorf("expected EventPublishCh cap=32, got %d", w.EventPublishCh.Cap())
	}
}

func TestWiringChannelsSnapshot(t *testing.T) {
	cfg := DefaultChannelConfig()
	w := NewWiring(cfg)

	infos := w.Channels()
	if len(infos) != 2 {
		t.Errorf("expected 2 channel infos, got %d", len(infos))
	}

	names := make(map[string]bool)
	for _, info := range infos {
		names[info.Name] = true
	}

	expected := []string{ChanEngineRequests, ChanEventPublish}
	for _, name := range expected {
		if !names[name] {
			t.Errorf("expected channel %q in snapshot", name)
		}
	}
}

func TestWiringEndToEndRequestResponse(t *testing.T) {
	cfg := DefaultChannelConfig()
	w := NewWiring(cfg)

	// Simulate the engine's handler
	go func() {
		req := <-w.EngineRequests.C
		execute := req.Msg.GetEngineExecute()
		if execute == nil {
			return
		}

		resp := NewCorrelatedMessage(req.Msg)
		resp.Payload = &busv1.InternalMessage_EngineExecuteResponse{
			EngineExecuteResponse: &busv1.EngineExecuteResponse{
				Success: true,
				TookMs:  5,
			},
		}
		req.Reply(resp)
	}()

	// Send a request
	msg := NewMessage()
	msg.Payload = &busv1.InternalMessage_EngineExecute{
		EngineExecute: &busv1.EngineExecuteRequest{
			Query: "query:people",
		},
	}
	req := NewRequest(msg)

	ctx := context.Background()
	if err := w.EngineRequests.SendBlocking(ctx, req); err != nil {
		t.Fatalf("send failed: %v", err)
	}

	resp, err := req.Await(ctx, 1*time.Second)
	if err != nil {
		t.Fatalf("await failed: %v", err)
	}

	executeResp := resp.GetEngineExecuteResponse()
	if executeResp == nil {
		t.Fatal("expected EngineExecuteResponse")
	}
	if !executeResp.Success {
		t.Error("expected success=true")
	}
	if resp.CorrelationId != msg.CorrelationId {
		t.Errorf("expected the reply to carry the request's correlation id %q, got %q", msg.CorrelationId, resp.CorrelationId)
	}
}
