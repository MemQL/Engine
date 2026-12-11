package memql

import (
	"context"
	"io"
	"log/slog"
	"sync"

	"google.golang.org/grpc/metadata"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

// recordingClientStream is a fake MemqlService_StreamServer capturing the
// messages a session sends back to its client, in order.
type recordingClientStream struct {
	ctx context.Context
	mu  sync.Mutex
	got []*memqlv1.MemqlServerMessage
}

func newRecordingClientStream(ctx context.Context) *recordingClientStream {
	return &recordingClientStream{ctx: ctx}
}

func (r *recordingClientStream) Send(m *memqlv1.MemqlServerMessage) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, m)
	return nil
}
func (r *recordingClientStream) Recv() (*memqlv1.MemqlClientMessage, error) { return nil, io.EOF }
func (r *recordingClientStream) Context() context.Context                   { return r.ctx }
func (r *recordingClientStream) SetHeader(metadata.MD) error                { return nil }
func (r *recordingClientStream) SendHeader(metadata.MD) error               { return nil }
func (r *recordingClientStream) SetTrailer(metadata.MD)                     {}
func (r *recordingClientStream) SendMsg(any) error                          { return nil }
func (r *recordingClientStream) RecvMsg(any) error                          { return io.EOF }

func (r *recordingClientStream) snapshot() []*memqlv1.MemqlServerMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*memqlv1.MemqlServerMessage, len(r.got))
	copy(out, r.got)
	return out
}

func newTestStreamSession(svc *service, stream memqlv1.MemqlService_StreamServer) *streamSession {
	return &streamSession{service: svc, stream: stream, logger: svc.logger}
}

// myAccessUserLookup answers the identity resolver's user read with whatever
// the test hands it.
type myAccessUserLookup func(context.Context, string) (any, error)

func (lookup myAccessUserLookup) ExecuteShaped(ctx context.Context, query string) (any, error) {
	return lookup(ctx, query)
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
