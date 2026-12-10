package bus

import (
	busv1 "github.com/MemQL/Engine/component/bus/gen"
)

// Channel name constants used for config overrides and channel identification.
const (
	ChanEngineRequests = "engine.requests"
	ChanEventPublish   = "event.publish"
)

// Wiring holds all the typed channels that connect components.
// Created once when a node starts and passed to components during
// construction.
//
// Channel directions:
//
//	EngineRequests: gRPC/HTTP -> Engine
//	EventPublishCh: Any component -> Event Bus
type Wiring struct {
	Config ChannelConfig

	// Point-to-point channel (hot path)
	EngineRequests *Channel[Request]

	// Bus channel (fanout)
	EventPublishCh *Channel[*busv1.InternalMessage]
}

// NewWiring creates all channels with the given config.
func NewWiring(cfg ChannelConfig) *Wiring {
	return &Wiring{
		Config:         cfg,
		EngineRequests: NewChannel[Request](ChanEngineRequests, cfg),
		EventPublishCh: NewChannel[*busv1.InternalMessage](ChanEventPublish, cfg),
	}
}

// Channels returns all channels as a slice, with their fill and counters.
func (w *Wiring) Channels() []ChannelInfo {
	return []ChannelInfo{
		{Name: w.EngineRequests.Name, Fill: w.EngineRequests.Fill(), Cap: w.EngineRequests.Cap(), Sent: w.EngineRequests.Sent(), Dropped: w.EngineRequests.Dropped()},
		{Name: w.EventPublishCh.Name, Fill: w.EventPublishCh.Fill(), Cap: w.EventPublishCh.Cap(), Sent: w.EventPublishCh.Sent(), Dropped: w.EventPublishCh.Dropped()},
	}
}

// ChannelInfo holds snapshot metrics for a single channel.
type ChannelInfo struct {
	Name    string
	Fill    int
	Cap     int
	Sent    int64
	Dropped int64
}
