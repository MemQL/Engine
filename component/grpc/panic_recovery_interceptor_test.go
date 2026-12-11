package memql

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MemQL/Engine/core/publicerror"
)

// The panic net is the outermost layer of this server's chain (withPublicErrors,
// public_error.go); it took over from the interceptor these tests were written
// for, which app/transport.go wrapped around two of the three chains.

// TestPanicRecoveryStreamInterceptor_CatchesPanic asserts the central
// invariant: a panic in the downstream handler is caught, never reaches
// the client raw, and produces a codes.Internal and a reference.
func TestPanicRecoveryStreamInterceptor_CatchesPanic(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := withPublicErrors(nil, logger)

	handler := func(_ interface{}, _ grpc.ServerStream) error {
		panic("SECRET-CANARY-do-not-leak")
	}

	err := interceptor(nil, &fakeServerStream{}, &grpc.StreamServerInfo{FullMethod: "/test/Boom"}, handler)

	if err == nil {
		t.Fatalf("expected an error from the recovered panic")
	}
	st, ok := status.FromError(err)
	if !ok {
		t.Fatalf("err is not a status: %v", err)
	}
	if st.Code() != codes.Internal {
		t.Fatalf("code = %v, want Internal", st.Code())
	}
	if strings.Contains(st.Message(), "SECRET-CANARY") {
		t.Fatalf("message leaks panic value: %q", st.Message())
	}
	// The reference was in the message as ERR- and six hex digits; it is the
	// ErrorInfo detail's error_id now, 32 hex digits, beside the fixed message.
	if st.Message() != publicerror.Message {
		t.Errorf("message = %q, want the fixed message", st.Message())
	}
	var ref string
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok {
			ref = info.GetMetadata()["error_id"]
		}
	}
	if !publicRef.MatchString(ref) {
		t.Errorf("error_id = %q, want ^ERR-[0-9a-f]{32}$", ref)
	}
}

// TestPanicRecoveryStreamInterceptor_PassesThroughNonPanic asserts the
// interceptor doesn't disturb normal handler returns: nil stays nil, and an
// error keeps its code. Its message is the fixed message, with the
// handler's words on the log.
func TestPanicRecoveryStreamInterceptor_PassesThroughNonPanic(t *testing.T) {
	interceptor := withPublicErrors(nil, nil)

	t.Run("nil err", func(t *testing.T) {
		handler := func(_ interface{}, _ grpc.ServerStream) error { return nil }
		if err := interceptor(nil, &fakeServerStream{}, &grpc.StreamServerInfo{}, handler); err != nil {
			t.Fatalf("expected nil err, got %v", err)
		}
	})

	t.Run("real err propagates", func(t *testing.T) {
		sentinel := status.Error(codes.NotFound, "not found")
		handler := func(_ interface{}, _ grpc.ServerStream) error { return sentinel }
		got := interceptor(nil, &fakeServerStream{}, &grpc.StreamServerInfo{}, handler)
		st, _ := status.FromError(got)
		if st.Code() != codes.NotFound || st.Message() != publicerror.Message {
			t.Fatalf("expected NotFound with the fixed message, got %v", got)
		}
	})
}

// TestPanicRecoveryStreamInterceptor_WrapsBaseInterceptor confirms that
// when a `base` interceptor is supplied, the panic recovery sits AROUND
// it -- a panic in the base interceptor itself is still caught.
func TestPanicRecoveryStreamInterceptor_WrapsBaseInterceptor(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// A "base" interceptor that itself panics before reaching the handler.
	base := func(_ interface{}, _ grpc.ServerStream, _ *grpc.StreamServerInfo, _ grpc.StreamHandler) error {
		panic("base-layer panic")
	}

	wrapped := withPublicErrors(base, logger)

	handler := func(_ interface{}, _ grpc.ServerStream) error { return nil }
	err := wrapped(nil, &fakeServerStream{}, &grpc.StreamServerInfo{FullMethod: "/test/BasePanic"}, handler)

	st, _ := status.FromError(err)
	if st.Code() != codes.Internal {
		t.Fatalf("code = %v, want Internal", st.Code())
	}
	if strings.Contains(st.Message(), "base-layer panic") {
		t.Fatalf("message leaks panic value: %q", st.Message())
	}
}
