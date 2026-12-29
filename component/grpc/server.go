package memql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/MemQL/Engine/component/auth"
	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/events"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	identitycomp "github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/adminops"
	"github.com/MemQL/Engine/component/identity/verifier"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	nodeMetadata "github.com/MemQL/Engine/component/metadata"
	"github.com/MemQL/Engine/component/metrics"
	"github.com/MemQL/Engine/component/provenance"
	healthsrv "github.com/MemQL/Engine/component/server"
	"github.com/MemQL/Engine/core/buildinfo"
	"github.com/MemQL/Engine/core/common"
	"github.com/MemQL/Engine/core/grpclimits"
	"github.com/MemQL/Engine/core/grpctls"
	"github.com/MemQL/Engine/core/id"
	"github.com/MemQL/Engine/core/num"
	"github.com/MemQL/Engine/core/publicerror"
)

// contextWithEnvelopeProvenance attaches the origin that a message states
// (MemqlClientMessage.provenance) onto ctx, for the engine to store with the
// rows that the message writes. A node states one with a call that it passes
// on, so it is taken where vc, the stream's verified credential, is a node's.
// From anybody else, and where it is not a valid one, ctx stays as it is: the
// engine then stores what it knows itself.
func contextWithEnvelopeProvenance(ctx context.Context, vc *verifier.VerifiedClaims, envelope *memqlv1.MemqlClientMessage) context.Context {
	if envelope == nil || vc == nil || vc.Class != verifier.ClassNode {
		return ctx
	}
	pb := envelope.GetProvenance()
	if pb == nil {
		return ctx
	}
	p := provenance.Provenance{
		Kind:    provenance.Kind(pb.GetKind()),
		Name:    pb.GetName(),
		Trigger: pb.GetTrigger(),
		Via:     pb.GetVia(),
	}
	if p.IsZero() {
		return ctx
	}
	if err := p.Validate(); err != nil {
		return ctx
	}
	return provenance.ContextWithProvenance(ctx, p)
}

const (
	ComponentName  = common.ComponentName("memqlGRPCServer")
	lifecycleOrder = 50
	defaultAddress = ":50051"
)

// grpcServerGracefulStopTimeout bounds how long shutdown waits for
// grpcServer.GracefulStop before forcing grpcServer.Stop -- the bound
// memql#1119 put on NodeServer, which this server never got. GracefulStop
// returns only when every in-flight RPC has, and the streams this server holds
// (a browser over /memql/ws, an SDK client's held stream) are long-lived
// and do not end on their own. By the time the Stop sweep reaches this server
// Run has already waited out the in-flight grace for user streams, so what is
// still open is held, not mid-turn. A var so a test can shorten it.
var grpcServerGracefulStopTimeout = 5 * time.Second

// Server implements the MemQL gRPC surface as a common.Dependency.
type Server struct {
	address           string
	logger            *slog.Logger
	lifecycle         common.Lifecycle
	listener          net.Listener
	grpcServer        *grpc.Server
	shutdownMu        sync.Mutex
	forceStop         func()
	engine            *memqlengine.MemQLEngine
	eventBus          *events.Bus
	streamInterceptor grpc.StreamServerInterceptor
	// installedInterceptor is what prepareForRun actually handed to
	// grpc.NewServer. Recorded for the wiring assertion in
	// TestPrepareForRunInstallsTheClientOriginWrapper (memql#2889): a test
	// on the helper alone cannot tell a wrapped install from an unwrapped
	// one, which is how the wrapper could have shipped as dead code.
	installedInterceptor grpc.StreamServerInterceptor
	readyCh              chan struct{}
	serviceRef           *serviceRef
	extraRegistrars      []func(*grpc.Server)
	// tokenVerifier honors RotateAuthMsg on open streams. Set by
	// SetVerifier during app bootstrap; nil on nodes that don't run
	// an identity verifier (rotation responds with
	// error="verifier_unconfigured" instead of crashing).
	tokenVerifier *verifier.Verifier
	// standingInterval: see SetStandingRecheckInterval and stream_standing.go.
	standingInterval time.Duration
	// identityAdminHandler is the gated identity-admin write surface the
	// IdentityAdminMsg handler dispatches to (memql#3324). Set by app
	// bootstrap on every node that carries an engine + an audit sink, because
	// the writes are ordinary engine mutations and the gate is Go. Nil
	// elsewhere; the handler answers Unimplemented.
	identityAdminHandler *adminops.Service
	// conceptRegistry answers the concept metadata reads (ConceptsListMsg,
	// ConceptsSubscribeMsg). Set by SetConceptRegistry; nil answers
	// Unavailable.
	conceptRegistry memoryNodes.Registry
	// nodeMaintenanceHandler drives THIS node's lifecycle for the operator
	// maintenance trigger (memql#1270). The node's wiring sets it on mesh
	// binaries through a narrow port, as component/grpc can't import the
	// node's lifecycle. Nil on non-mesh binaries; the NodeMaintenance
	// handler answers "unavailable".
	nodeMaintenanceHandler NodeMaintenanceHandler
	// door is the listener inside the process (inprocess.go); nil while the
	// server is not running.
	door atomic.Pointer[doorLine]
}

// serviceRef holds the service instance constructed during Run() so
// other components can delegate to it. Populated atomically in
// prepareForRun; read-only afterwards.
type serviceRef struct {
	svc *service
}

// NewServer constructs a gRPC server bound to the provided address.
func NewServer(address string, logger *slog.Logger) *Server {
	addr := strings.TrimSpace(address)
	if addr == "" {
		addr = defaultAddress
	}
	return &Server{
		address: addr,
		logger:  logger,
		readyCh: make(chan struct{}),
	}
}

// Start boots the gRPC server.
func (s *Server) Start(ctx context.Context) {
	_ = s.lifecycle.Start(ctx, s.logger, common.LifecycleHooks{
		Prepare: s.prepareForRun,
		Run:     s.run,
		OnStarted: func() {
			select {
			case <-s.readyCh:
			default:
				close(s.readyCh)
			}
		},
		OnStop: s.cleanup,
	})
}

// Stop gracefully shuts down the gRPC server. Even when the caller's deadline
// expires first, it closes the transport before returning: dependencies such
// as the database can then be torn down without admitting another request.
func (s *Server) Stop(ctx context.Context) {
	// Capture this generation before cancellation lets cleanup clear it.
	// grpc.Server.Stop is safe to repeat, including concurrently with its
	// graceful stop and the dependency sweep's second Stop.
	s.shutdownMu.Lock()
	forceStop := s.forceStop
	s.shutdownMu.Unlock()
	if err := s.lifecycle.Stop(ctx, s.logger); err != nil && forceStop != nil {
		forceStop()
	}
}

// IsRunning reports whether the gRPC server lifecycle is active.
func (s *Server) IsRunning() bool {
	return s.lifecycle.IsRunning()
}

// Ready returns a channel that is closed when the server is ready.
func (s *Server) Ready() <-chan struct{} {
	return s.readyCh
}

// ComponentName identifies the dependency.
func (*Server) ComponentName() common.ComponentName {
	return ComponentName
}

// Order is the gRPC server's place in the node's stop, highest first. A node
// with a database has stopped it before that, ahead of closing the pool
// (releaseDatabasePools in app/run.go).
func (*Server) Order() int {
	return lifecycleOrder
}

// Address returns the configured listen address for the gRPC server.
func (s *Server) Address() string {
	if s == nil {
		return ""
	}
	return s.address
}

func (s *Server) prepareForRun(ctx context.Context) (context.Context, context.CancelFunc, error) {
	listener, err := net.Listen("tcp", s.address)
	if err != nil {
		return ctx, nil, fmt.Errorf("listen on %q: %w", s.address, err)
	}

	s.listener = listener

	if s.streamInterceptor == nil {
		return ctx, nil, fmt.Errorf("authentication interceptor not configured")
	}
	// Message-size limits: gRPC's default cap is 4 MiB; this server
	// allows 32 MiB in both directions.
	//
	// The number lives in core/grpclimits because the browser bridge
	// receives these messages for every browser tab and must be willing
	// to receive whatever this server is willing to send.
	// MemqlService.Stream measures a query answer against it before
	// writing (sendServerMessage), so an answer over the limit fails its
	// own request instead of ending the stream.
	const maxMessageSize = grpclimits.MaxMessageBytes
	// Recorded so a test can assert what was ACTUALLY installed rather than
	// what a helper would have returned if called. See
	// TestPrepareForRunInstallsTheClientOriginWrapper.
	s.installedInterceptor = s.installedStreamInterceptor()
	// gRPC keepalive. Time ≪ 60s so L7 proxies that idle-cut at a minute
	// see activity on a held stream. EnforcementPolicy.MinTime is half the
	// client Time so a well-behaved client is never punished;
	// PermitWithoutStream matches the client so quiet held streams still
	// ping.
	const (
		serverKeepaliveTime    = 30 * time.Second
		serverKeepaliveTimeout = 10 * time.Second
		serverKeepaliveMinTime = 15 * time.Second
	)
	serverOpts := []grpc.ServerOption{
		grpc.StreamInterceptor(s.installedInterceptor),
		grpc.MaxRecvMsgSize(maxMessageSize),
		grpc.MaxSendMsgSize(maxMessageSize),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    serverKeepaliveTime,
			Timeout: serverKeepaliveTimeout,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             serverKeepaliveMinTime,
			PermitWithoutStream: true,
		}),
	}
	// TLS opt-in via MEMQL_GRPC_TLS_CERT_FILE + KEY_FILE. When
	// unset, the server stays insecure (the legacy default suitable
	// for deployments behind a TLS-terminating proxy). See core/grpctls.
	if tlsCfg, err := grpctls.LoadServerTLSConfig(s.logger); err != nil {
		return ctx, nil, fmt.Errorf("grpc server: tls config: %w", err)
	} else if tlsCfg != nil {
		serverOpts = append(serverOpts, grpc.Creds(doorCredentials{credentials.NewTLS(tlsCfg)}))
	}
	s.grpcServer = grpc.NewServer(serverOpts...)
	s.shutdownMu.Lock()
	s.forceStop = s.grpcServer.Stop
	s.shutdownMu.Unlock()
	identityResolver := auth.NewIdentityResolver(&engineQueryRunner{engine: s.engine}, s.logger)
	svc := &service{
		logger:                 s.logger,
		engine:                 s.engine,
		eventBus:               s.eventBus,
		identityResolver:       identityResolver,
		verifier:               s.tokenVerifier,
		standingInterval:       s.standingInterval,
		identityAdminHandler:   s.identityAdminHandler,
		conceptRegistry:        s.conceptRegistry,
		nodeMaintenanceHandler: s.nodeMaintenanceHandler,
	}
	memqlv1.RegisterMemqlServiceServer(s.grpcServer, svc)
	// A switch announced anywhere closes the session's streams held here.
	svc.startSessionAccountAnnouncements(ctx)
	if s.serviceRef != nil {
		s.serviceRef.svc = svc
	}

	// Run any caller-supplied registrars. These attach additional gRPC
	// service handlers to the same listener / server.
	for _, reg := range s.extraRegistrars {
		if reg != nil {
			reg(s.grpcServer)
		}
	}
	s.door.Store(newDoorLine())

	return ctx, nil, nil
}

// RegisterService queues a registrar function that runs once the
// internal *grpc.Server is constructed in prepareForRun. Used by
// services that mount onto the same gRPC server but are not
// constructed inside this package.
func (s *Server) RegisterService(register func(*grpc.Server)) {
	if s == nil || register == nil {
		return
	}
	s.extraRegistrars = append(s.extraRegistrars, register)
}

func (s *Server) run(ctx context.Context, markStarted func()) error {
	// Locals, not the fields: the OnStop hook (cleanup) nils them, and the
	// Serve goroutine below reads at execution time, which can race a fast
	// Start/Stop.
	srv := s.grpcServer
	lis := s.listener
	door := s.door.Load()
	if srv == nil || lis == nil || door == nil {
		return fmt.Errorf("gRPC server not initialized")
	}

	// Serve ignores ctx, so it runs on its own goroutine and this loop owns
	// the ctx-driven shutdown -- memql#1119's NodeServer fix, applied to the
	// server it missed. Serving inline left the only GracefulStop in the
	// OnStop hook, which runs after run returns, which Serve never did: Stop
	// then waited out the whole 30s shared budget and handed every later
	// dependency in the sweep an expired context.
	serveErr := make(chan error, 2)
	go func() { serveErr <- srv.Serve(lis) }()
	go func() { serveErr <- srv.Serve(door) }()

	markStarted()

	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
		s.stopGRPC(srv)
		return nil
	}
}

// stopGRPC bounds GracefulStop with a forceful Stop fallback, so a held
// stream cannot wedge shutdown. Takes the server explicitly so it cannot race
// the cleanup hook's nil-out.
func (s *Server) stopGRPC(srv *grpc.Server) {
	stopped := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(stopped)
	}()

	select {
	case <-stopped:
	case <-time.After(grpcServerGracefulStopTimeout):
		s.logger.Warn("gRPC server: graceful stop timed out; forcing stop",
			"timeout", grpcServerGracefulStopTimeout.String())
		srv.Stop()
		<-stopped
	}
}

func (s *Server) cleanup() {
	// run already stopped the server (which closes the listener) on ctx
	// cancellation; this hook clears references. The Close stays for the path
	// where Serve returned on its own.
	if s.listener != nil {
		_ = s.listener.Close()
	}
	if door := s.door.Swap(nil); door != nil {
		_ = door.Close()
	}
	s.grpcServer = nil
	s.listener = nil
	s.shutdownMu.Lock()
	s.forceStop = nil
	s.shutdownMu.Unlock()
}

// SetEngine wires the MemQL engine used by the gRPC surface.
func (s *Server) SetEngine(engine *memqlengine.MemQLEngine) {
	if s == nil {
		return
	}
	s.engine = engine
}

// SetEventBus wires the event bus used for publishing and subscribing to events.
func (s *Server) SetEventBus(bus *events.Bus) {
	if s == nil {
		return
	}
	s.eventBus = bus
}

// SetVerifier wires the per-node JWT verifier used by the in-stream
// auth-rotation path (RotateAuthMsg) and by the periodic re-check of every
// open stream (stream_standing.go). Set during app bootstrap from the same
// *verifier.Verifier the stream interceptor uses, so a token is judged at a
// mid-stream rotate exactly as it would be at stream open: its signature by
// VerifyBearer, and whether it still stands by the checker installed on that
// same verifier (verifier.Verifier.SetStanding). Nodes that don't run an
// identity verifier leave this nil; RotateAuthMsg comes back with
// error="verifier_unconfigured" instead of crashing the stream.
func (s *Server) SetVerifier(v *verifier.Verifier) {
	if s == nil {
		return
	}
	s.tokenVerifier = v
}

// SetConceptRegistry sets the concept registry for metadata queries.
func (s *Server) SetConceptRegistry(reg memoryNodes.Registry) {
	if s == nil {
		return
	}
	s.conceptRegistry = reg
}

// SetStandingRecheckInterval overrides how often an open stream re-checks its
// credential (DefaultStandingRecheckInterval). For tests; no node sets it.
func (s *Server) SetStandingRecheckInterval(d time.Duration) {
	if s == nil {
		return
	}
	s.standingInterval = d
}

// installedStreamInterceptor returns the interceptor this server actually
// installs: the configured auth chain, wrapped so every handler beneath it is
// stamped client-origin, inside the layer that recovers panics and says the
// fixed message for every failure.
//
// This exists as a named seam rather than being inlined into the ServerOption
// list so that a test can assert the WIRING, not just the wrapper. Without it,
// deleting the wrap from prepareForRun left every test in the repo green --
// which is precisely the defect memql#2889 was filed about, one level up:
// withClientOrigin would have been thoroughly tested and never installed.
func (s *Server) installedStreamInterceptor() grpc.StreamServerInterceptor {
	// Outermost, around whichever chain is set and around none: what any
	// failure or panic says to the caller (withPublicErrors).
	return withPublicErrors(withClientOrigin(s.streamInterceptor), s.logger)
}

// withClientOrigin wraps a stream interceptor so every handler beneath it sees
// a context explicitly marked as having come off the wire (memql#2889).
//
// WHY HERE AND NOT IN A HANDLER. The MemqlService surface is ONE
// bidirectional RPC (memql.proto `rpc Stream`) behind ONE interceptor, so its
// wire boundary is a single frame. Stamping it here covers every
// request-derived handler on this listener in one place, cannot be forgotten
// by the next handler someone adds, and holds whichever auth chain the wiring
// installed.
//
// WHAT THIS DOES NOT COVER, stated precisely because a half-true invariant is
// worse than none: another gRPC server with its own interceptor is not
// wrapped, and handlers that run on context.Background() rather than the
// stream context are not request-derived, so there is no wire boundary to
// mark and no interceptor can reach them.
//
// WHAT IT IS FOR, HONESTLY. OriginClient is the zero value, so an unstamped
// context is ALREADY untrusted; this is not what makes the wire untrusted.
// What it provides is OVERRIDE: an inherited internal mark does not survive
// the boundary. Nothing in this package calls ContextWithInternalOrigin, so
// the stamp changes no behaviour today. It is here so that a future
// interceptor, a shared helper, or a change to how ensureAccess builds its
// context cannot silently open every entry point at once.
func withClientOrigin(next grpc.StreamServerInterceptor) grpc.StreamServerInterceptor {
	if next == nil {
		return nil
	}
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		// The stamp is applied to the handler's stream, INSIDE next, so it
		// lands after the auth chain has built its context rather than being
		// discarded by it. Wrapping the other way round would put it on a
		// context the interceptor then replaces.
		return next(srv, ss, info, func(inner any, innerStream grpc.ServerStream) error {
			return handler(inner, &clientOriginStream{
				ServerStream: innerStream,
				ctx:          auth.ContextWithClientOrigin(innerStream.Context()),
			})
		})
	}
}

// clientOriginStream overrides Context() so the handler sees the stamped one.
// Mirrors the authenticatedStream pattern in component/identity/verifier.
type clientOriginStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *clientOriginStream) Context() context.Context { return s.ctx }

// SetStreamInterceptor sets a custom stream interceptor for authentication.
// When set, this interceptor will be used instead of the default Authorizer interceptor.
func (s *Server) SetStreamInterceptor(interceptor grpc.StreamServerInterceptor) {
	if s == nil {
		return
	}
	s.streamInterceptor = interceptor
}

// StreamInterceptor returns the currently-configured stream interceptor.
// Used by wiring that wraps the existing chain with additional layers
// without losing the base auth interceptor.
func (s *Server) StreamInterceptor() grpc.StreamServerInterceptor {
	if s == nil {
		return nil
	}
	return s.streamInterceptor
}

// EventBus returns the event bus used by the gRPC server.
func (s *Server) EventBus() *events.Bus {
	if s == nil {
		return nil
	}
	return s.eventBus
}

type service struct {
	memqlv1.UnimplementedMemqlServiceServer
	logger           *slog.Logger
	engine           *memqlengine.MemQLEngine
	eventBus         *events.Bus
	identityResolver *auth.IdentityResolver
	verifier         *verifier.Verifier // re-verifies presented tokens for in-stream rotation; nil on no-auth nodes

	// sessionAccountSource answers the session's account and the live front
	// doors; nil means the engine does (session_account_stream.go). A test sets
	// one to answer without a database.
	sessionAccountSource sessionAccountSource

	// sessionStreams holds this node's open streams by session id, so an
	// announced switch can close them (session_account_close.go).
	sessionStreams sessionStreamRegistry

	// standingInterval is how often an open stream re-checks that its
	// credential still stands (stream_standing.go); zero means
	// DefaultStandingRecheckInterval. The check itself is the verifier's.
	standingInterval time.Duration

	// identityAdminHandler is the gated identity-admin write surface the
	// IdentityAdminMsg handler dispatches to (memql#3324). Non-nil wherever
	// app bootstrap wired an engine + audit sink; nil elsewhere, where the
	// handler answers Unimplemented.
	identityAdminHandler *adminops.Service

	// conceptRegistry: see the Server field of the same name.
	conceptRegistry memoryNodes.Registry

	// nodeMaintenanceHandler drives THIS node's lifecycle for the operator
	// maintenance trigger (memql#1270). Non-nil on mesh binaries, where the
	// node's wiring sets it; nil elsewhere, where the NodeMaintenance handler
	// answers "unavailable".
	nodeMaintenanceHandler NodeMaintenanceHandler
}

// engineQueryRunner adapts *memqlengine.MemQLEngine to
// auth.QueryRunner by returning the shaped output payload of each
// query.
type engineQueryRunner struct {
	engine *memqlengine.MemQLEngine
}

func (r *engineQueryRunner) ExecuteShaped(ctx context.Context, query string) (any, error) {
	if r == nil || r.engine == nil {
		return nil, fmt.Errorf("identity resolver: engine unavailable")
	}
	result, err := r.engine.Execute(ctx, query)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, nil
	}
	return result.OutputPayload(), nil
}

func (s *service) Stream(stream memqlv1.MemqlService_StreamServer) error {
	if stream == nil {
		return status.Error(codes.Internal, "stream cannot be nil")
	}

	identity, err := auth.UserIdentityFromContext(stream.Context())
	if err != nil {
		return status.Error(codes.Unauthenticated, "authentication required")
	}

	if s.logger != nil {
		s.logger.Debug("gRPC stream opened", "subject", identity.Subject, "hasEventBus", s.eventBus != nil)
	}

	// Extract transport metadata for the metadata collector.
	requestMeta := extractRequestMeta(stream.Context())

	session := newStreamSession(s, stream, identity)
	session.requestMeta = requestMeta

	// Blue/green drain accounting (#616): count this open MemqlService.Stream
	// so /healthz reports it and the cutover script can keep an OLD-color pod
	// alive until its existing connections drain to 0. Paired decrement in the
	// defer below.
	healthsrv.StreamOpened()

	// Emit the session-opened event with full identity, for user provisioning.
	s.publishSessionEvent(events.TopicSessionOpened, events.KindSessionOpened, identity)

	defer func() {
		healthsrv.StreamClosed()
		session.leaveSessionStreams()
		session.shutdown()
		// Emit session closed event
		s.publishSessionEvent(events.TopicSessionClosed, events.KindSessionClosed, identity)
	}()

	// A person's stream outlives the token it was opened with, and a program's
	// ends with it. So its credential is re-checked for as long as it stays
	// open (stream_standing.go).
	go session.watchStanding()

	// RECEIVE ON ITS OWN GOROUTINE, so this loop can also end the stream.
	//
	// It used to be `for { stream.Recv(); handleMessage }`, which can only
	// return when the CLIENT sends something or hangs up. A client that
	// subscribes and then sits listening never does either, so nothing the
	// server learned could end its stream: not a revoked session, not a role
	// change. Returning from this function is the one way a server ends an
	// RPC, and that needs something to select on besides Recv.
	//
	// Messages are still handled one at a time and in arrival order: the
	// channel is unbuffered and the reader waits for this loop to take each
	// message before it reads the next, so at most one message is read ahead
	// of the handler and flow control still pushes back on a fast client.
	//
	// The reader cannot outlive the RPC. Once this function returns, gRPC
	// cancels the stream and Recv returns an error; the reader then finds
	// `done` closed and stops instead of blocking on a loop that is gone.
	inbox := make(chan received)
	session.inbox = inbox
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			msg, err := stream.Recv()
			select {
			case inbox <- received{msg: msg, err: err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	for {
		select {
		case in := <-inbox:
			if errors.Is(in.err, io.EOF) {
				return nil
			}
			if in.err != nil {
				return in.err
			}
			if err := session.handleMessage(in.msg); err != nil {
				if isAccountSwitched(err) {
					// A backstop discovered while dispatching an inbox message is
					// the same close as one selected from standingLost: drain
					// in-flight replies and attach the reason before ending.
					return session.finishWithVerdict(err)
				}
				return err
			}
		case err := <-session.standingLost:
			// The credential this stream runs on no longer stands. The status
			// is what the client is told; it answers Unauthenticated by
			// refreshing its token and dialing again. An account switch ends
			// it too, as Aborted `account_switched` (session_account_close.go).
			return session.finishWithVerdict(err)
		}
	}
}

// publishSessionEvent emits a session lifecycle event with full identity information,
// as the claims of the stream have it. Those of a program name no role, and those of an
// app's run say who its person is by their id alone: the row is read for the stream's
// first request (ensureAccess).
func (s *service) publishSessionEvent(topic string, kind events.Kind, identity auth.UserIdentity) {
	if s == nil || s.eventBus == nil {
		return
	}
	event := events.NewEvent(topic, kind, map[string]any{
		"subject":     identity.Subject,
		"email":       identity.Email,
		"firstName":   identity.FirstName,
		"lastName":    identity.LastName,
		"role":        identity.Role,
		"phoneNumber": identity.PhoneNumber,
	})
	s.eventBus.Publish(event)
}

// structuredQueryError wraps a gRPC status error with structured error metadata.
// message and metadata are what the caller used to be sent; they and cause, the
// engine's own error, are now the log line's content (answerQueryError).
type structuredQueryError struct {
	code     codes.Code
	message  string
	metadata map[string]string
	cause    error
}

func (e *structuredQueryError) Error() string {
	return e.message
}

func (e *structuredQueryError) Unwrap() error {
	return e.cause
}

func (e *structuredQueryError) GRPCStatus() *status.Status {
	return status.New(e.code, e.message)
}

// queryFailure is what a query the engine refused or failed answers with: its
// code, and the sentence and metadata answerQueryError logs.
func (s *service) queryFailure(ctx context.Context, err error) error {
	if _, ok := auth.AssistantSession(ctx); ok {
		return assistantFailure(ctx, err)
	}

	// A capability refusal is PermissionDenied with its stable code. The
	// sentence names the requirement and the caller's role, so it is the log
	// line's (requires_capability.go), matched here by identity, not words.
	if errors.Is(err, memqlengine.ErrCapabilityNotHeld) {
		return &structuredQueryError{
			code:     codes.PermissionDenied,
			message:  err.Error(),
			metadata: map[string]string{"code": memqlengine.CodeCapabilityNotHeld},
			cause:    err,
		}
	}

	// What asks for a person's own session is refused with the code for that, so
	// that whoever came in with a badge is told to sign in as themselves.
	if auth.IsPersonSessionRequired(err) {
		return &structuredQueryError{
			code:     codes.PermissionDenied,
			message:  err.Error(),
			metadata: map[string]string{"code": auth.PersonSessionRequired},
			cause:    err,
		}
	}

	// A change of who may do what asks whether the caller's credential still
	// stands. The answer is the one that a new stream would get. Where nobody
	// could ask because the caller has left, it is theirs, below.
	if _, gone := callerGoneCode(ctx); !gone && verifier.StandingFailed(err) {
		return &structuredQueryError{
			code:     status.Code(verifier.StandingStatus(err)),
			message:  err.Error(),
			metadata: map[string]string{"code": verifier.StandingCode(err)},
			cause:    err,
		}
	}

	// A builtin's own refusal is answered with the two codes it names. Its
	// sentence may say whom the call was about, so it is the log line's too.
	var refusal *memqlengine.BuiltinRefusal
	if errors.As(err, &refusal) {
		return &structuredQueryError{
			code:     codes.Code(refusal.Status),
			message:  err.Error(),
			metadata: map[string]string{"code": refusal.Code},
			cause:    err,
		}
	}

	code, diagnostic := classifyEngineError(err)
	if gone, ok := callerGoneCode(ctx); ok {
		// The caller went away first -- a closed tab, a client timeout --
		// and the engine stopped because of it. Nobody is waiting for
		// this answer and nothing failed on the engine's side, so it is
		// not an ERROR: the code says what happened, and the line is a
		// refusal's (kindOf).
		code = gone
	}
	msg := strings.TrimSpace(diagnostic.Error())
	if msg == "" {
		msg = "MemQL query failed."
	}
	if code == codes.Internal {
		msg = buildEngineErrorMessage(err)
	}

	// Extract structured metadata if available
	var metadata map[string]string
	if se, ok := diagnostic.(*memqlengine.StructuredError); ok {
		metadata = se.ToMetadata()
		// Use the structured error code for the gRPC code field
		metadata["code"] = string(se.Code)
	}

	return &structuredQueryError{
		code:     code,
		message:  msg,
		metadata: metadata,
		cause:    err,
	}
}

// executeQuery executes a query and returns the result with metadata.
// The clientId parameter is used for optimistic update reconciliation.
func (s *service) executeQuery(ctx context.Context, query string, clientId string, cursor string) (*memqlv1.Result, error) {
	if s.engine == nil {
		return nil, status.Error(codes.Unavailable, "MemQL engine unavailable")
	}

	// Keyset cursor: thread an opaque inbound continuation cursor onto
	// the context so the engine lifts it onto plan.After and continues via a
	// SQL keyset predicate. Empty cursor is a no-op (offset / first-page path).
	ctx = memqlengine.ContextWithCursor(ctx, cursor)

	execResult, err := s.engine.Execute(ctx, query)
	if err != nil {
		return nil, s.queryFailure(ctx, err)
	}

	var bundle *memqlv1.GraphBundle
	var data []*structpb.Value
	var protoMeta *memqlv1.ResultMeta
	if execResult != nil {
		// Finalize metadata (calculates took_ms, count, etc.)
		execResult.FinalizeMeta()

		bundle, data, err = execResult.ToAPIResult()
		if err != nil {
			if s.logger != nil {
				s.logger.Error("memql result serialization failed", "error", err)
			}
			return nil, status.Error(codes.Internal, "MemQL engine failed to serialize response")
		}

		// Bare-ify at the wire seam (#2441). ToAPIResult stays canonical
		// because it is also consumed IN-PROCESS (the identity stores, cached
		// results). WireBareifyBundle clones before
		// rewriting so the engine's internal/cached bundle is never mutated;
		// WireBareifyData returns fresh values. Clients and SDKs see BARE
		// shortIds; inbound bare args resolve server-side.
		bundle = memqlengine.WireBareifyBundle(bundle)
		data = memqlengine.WireBareifyData(data)

		// Convert engine metadata to protobuf metadata
		if meta := execResult.GetMeta(); meta != nil {
			protoMeta = &memqlv1.ResultMeta{
				HasMore:  meta.HasMore,
				Cursor:   meta.Cursor,
				TookMs:   meta.TookMs,
				ClientId: clientId,
				ServerId: meta.ServerId,
				Version:  meta.Version,
			}
			// Only set count if it's known (>= 0)
			if meta.Count >= 0 {
				protoMeta.Count = &meta.Count
			}
		}
	}

	return &memqlv1.Result{
		Bundle: bundle,
		Data:   data,
		Meta:   protoMeta,
	}, nil
}

// subscriptionInfo holds subscription metadata. patterns are the bus
// topic patterns this subscription matches, composed ONCE at subscribe
// time (server-side, #2460): for graph subscriptions from the structured
// concept+actions fields, for the other kinds from the legacy free-text
// filter. handleBusEvent matches an incoming event's topic against these
// stored patterns rather than re-deriving them per event.
type subscriptionInfo struct {
	kind     memqlv1.SubscriptionKind
	patterns []string
	idOnly   bool
}

type streamSession struct {
	service        *service
	stream         memqlv1.MemqlService_StreamServer
	logger         *slog.Logger
	identity       auth.UserIdentity
	requestMeta    *nodeMetadata.RequestMeta
	sendMu         sync.Mutex
	activeRequests sync.Map
	subscriptions  sync.Map // subscription_id → *subscriptionInfo
	unsubscribers  sync.Map // subscription_id → unsubscribe func()
	eventChan      chan events.Event
	closeChan      chan struct{}

	// eventSeq / eventGapped carry the per-stream live-data continuity
	// contract (memql#4536).
	//
	// eventSeq numbers every EventNotification written on this stream. It is
	// incremented inside sendServerMessage, under sendMu, so seq order IS
	// wire order: assigning it at the CALL SITE would let two goroutines take
	// 5 and 6 and then send 6 first, which a client cannot tell apart from a
	// dropped delivery.
	//
	// eventGapped is set by the bus forwarder when it cannot enqueue and must
	// drop, for an event over the message limit, for one that was being decided
	// when the badge ended or the reader changed (handleBusEvent), and when the
	// stream goes on for somebody else, with other rights or after a badge that
	// had ended (handleRotateAuth). It is CONSUMED (swapped back to false) by
	// the next notification that actually reaches the wire -- which is why it is
	// consumed at the send site and not at the top of handleBusEvent: that
	// function returns early for a denied row, an unencodable payload, or a
	// topic no subscription matched, and consuming the flag on any of those
	// paths would swallow the only signal the client gets.
	eventSeq    atomic.Uint64
	eventGapped atomic.Bool

	// access holds the resolved user identity (userId / role /
	// email) for this stream. Loaded lazily on the first message that
	// needs it (ensureAccess). Cached until RotateAuth swaps it or, where the
	// person's row could not be read, until a later request reads it; clients
	// reconnect to pick up role changes.
	accessMu     sync.Mutex
	access       *auth.AccessContext
	accessLoaded bool
	// accessUnread is why the person's row could not be read, while access is what
	// their token says and not what the row does. A later request reads the row
	// again, no sooner than accessRetryAt (ensureAccess).
	accessUnread  error
	accessRetryAt time.Time

	// sessionAcct is the account this stream's sign-in session acts in
	// (session_account_stream.go), resolved with `access` and swapped with it
	// by a rotation, under the same lock.
	sessionAcct streamSessionAccount
	// sessionAcctClosed is set at the stream's end, so a late rebinding
	// registers nowhere (session_account_close.go). Guarded by accessMu.
	sessionAcctClosed bool

	// rankCtx is the context that this stream's events are admitted on (epic
	// memql#4832). It carries the memo they share, whose answers (whom the
	// stream's person outranks, and where that person is) are read again every
	// two seconds rather than kept (memqlengine.AdmitSubscriptionRow), and the
	// stream's own session when a person's own sign-in opened it
	// (rankScopeContext). Built for the `access` it was resolved with, and
	// cleared when that one is replaced: by RotateAuth, or by ensureAccess once
	// it reads a row that could not be read before. Guarded by accessMu, with
	// `access`.
	rankCtx context.Context

	// Badge expiry gate (memql#2513). For class="badge" shared-
	// terminal operator grants, badgeExpiresAt carries the current
	// credential's exp. After that instant the per-envelope gate in
	// handleMessage rejects work and handleBusEvent sends no event, so an
	// expired grant can neither act nor listen as the operator mid-stream
	// (badgeEnded). Nothing else would stop it: rotation is
	// durable, and a grant has no session and no counter that an open
	// stream could be asked about again (stream_standing.go). The stream
	// itself goes on, for the terminal to rotate back to its own bearer. A
	// role test's exp is kept and judged like a badge's. Zero for every
	// other credential class. Guarded by accessMu; stamped lazily from
	// the stream claims on first use and re-stamped by every successful
	// RotateAuth.
	badgeExpiresAt time.Time
	badgeStamped   bool

	// credentialClass / credentialCeiling record the REST of the
	// credential's authorization envelope, stamped by the same two paths
	// and under the same lock as badgeExpiresAt above (memql#3205).
	//
	// They exist because the MESH forward needs them and the stream
	// context cannot supply them: a gRPC stream context is fixed at
	// stream-open, while badge grants arrive MID-STREAM via RotateAuth,
	// which swaps s.access / s.identity / the expiry stamp without ever
	// touching the context, because it cannot. Read from there, a
	// mid-stream badge session forwards no class and no ceiling, the
	// receiver cannot tell that from "not a badge session", and it
	// resolves the operator's UNCLAMPED stored role. The SESSION is the
	// reliable source; these two fields are it.
	//
	// credentialClass carries the verifier's ""->"user" fallback already
	// applied, so it is never empty once stamped.
	credentialClass   string
	credentialClaims  map[string]any
	credentialCeiling string

	// credential is the credential this stream CURRENTLY runs on, as the
	// verifier admitted it: the stream-open one until an in-stream rotation
	// replaces it. Guarded by accessMu, like every other fact about who the
	// stream is. It is what the standing re-check asks about and what each
	// request is made with (bindCaller). The stream context cannot answer,
	// because rotation never touches it.
	credential       *verifier.VerifiedClaims
	credentialLoaded bool

	// standingLost carries the status the stream ends with once its
	// credential no longer stands (stream_standing.go). Buffered so the
	// re-check never blocks on a stream that is already closing.
	standingLost chan error

	// inbox is what the client sends, as Stream's reader hands it on. Stream's
	// loop alone takes from it, also while the stream closes
	// (drainBeforeAccountSwitch).
	inbox chan received
}

// received is what one Recv on the stream returned.
type received struct {
	msg *memqlv1.MemqlClientMessage
	err error
}

func newStreamSession(svc *service, stream memqlv1.MemqlService_StreamServer, identity auth.UserIdentity) *streamSession {
	sess := &streamSession{
		service:      svc,
		stream:       stream,
		logger:       svc.logger,
		identity:     identity,
		eventChan:    make(chan events.Event, 256),
		closeChan:    make(chan struct{}),
		standingLost: make(chan error, 1),
	}

	// Start event forwarding goroutine
	go sess.forwardEvents()

	return sess
}

// forwardEvents listens for events from the event bus and forwards them to the client.
func (s *streamSession) forwardEvents() {
	for {
		select {
		case <-s.closeChan:
			return
		case event, ok := <-s.eventChan:
			if !ok {
				return
			}
			s.handleBusEvent(event)
		}
	}
}

// handleBusEvent converts an events.Event to a proto EventNotification and sends it.
func (s *streamSession) handleBusEvent(event events.Event) {
	// A stream that events keep arriving on is a busy one: the backstop for a
	// missed account-switch announcement (session_account_stream.go). The
	// check is bounded to one read per two seconds and reads nothing while no
	// event arrives. Once it fires, this event goes nowhere: delivering it
	// would continue a live collection for the account the session just left.
	if s.checkSessionAccount() {
		return
	}
	// NO EVENT GOES OUT ONCE THE STREAM'S BADGE OR ROLE TEST HAS ENDED, as no
	// request is taken from then on (badgeGate). The stream goes on, for the
	// terminal to rotate back to its own bearer. That a client missed something
	// meanwhile is said then (handleRotateAuth).
	if s.badgeEnded() {
		return
	}
	if s.logger != nil {
		s.logger.Debug("handleBusEvent received", "topic", event.Topic, "kind", event.Kind.String())
	}

	// Build a WIRE copy of the event payload. The internal event map stays
	// canonical for in-process subscribers and cross-node routing; only
	// this copy is bare-ified for the client (#2441 seam 3). Deep-clone first so mutating the copy (adding
	// wire fields + stripping ids) never touches the shared internal map.
	payload := memqlengine.CloneEventPayloadForWire(event.Payload)

	// Add standard event fields
	payload["topic"] = event.Topic
	payload["eventKind"] = event.Kind.String()

	// Add metadata
	for k, v := range event.Metadata {
		payload[k] = v
	}

	// Bare-ify id-position values (id / nodeId / createdBy / actor /
	// replyId + every FK, plus the nested `payload` object). Applied after
	// the standard fields + metadata are merged so an id-shaped metadata
	// value is caught too; `topic` / `eventKind` are concept-carrier keys
	// left verbatim.
	memqlengine.BareifyEventPayload(payload)

	// ROW AUTHORIZATION (memql#4309). Subscriptions were the one egress of
	// rows that never asked: this function matched a topic and sent the
	// whole flattened payload, and for the concepts that declare a tier
	// that is a leak the read path already refuses.
	//
	// Decided ONCE per event, not once per subscription: a stream holds
	// exactly one access context, so every subscription on it reaches the
	// same verdict and deciding inside the Range below would re-derive the
	// same answer N times.
	//
	// Admission runs against the INTERNAL event payload, not the bare-ified
	// wire copy built above -- that is the spelling the read path's gate
	// sees. (sameRowAuthzOwner normalizes canonical against bare, so both
	// would work; using the canonical one keeps this from depending on
	// that.) Forwarded mesh events are re-published on the receiving node's
	// bus, so this runs where the SUBSCRIBER is, with the subscriber's
	// context, and needs no forwarding change.
	//
	// Decided for ONE reader, whoever the stream has now, and sent to no other.
	reader := s.currentAccess()
	admission := memqlengine.SubscriptionAdmit
	rowOf := "" // the kind of the row this event tells of
	if concept, rowId, rowPayload, isGraphRow := graphRowFromEvent(event); isGraphRow {
		rowOf = concept
		memqlengine.WithoutWhatIsKept(concept, payload)
		admission = memqlengine.AdmitSubscriptionRow(
			s.rankScopeContext(reader), reader, concept, rowId, rowPayload)
		switch admission {
		case memqlengine.SubscriptionDeny:
			// Dropped silently for the subscriber: being told that a row
			// exists which you may not read is itself a disclosure. The
			// operator still sees it, at debug level and on a counter.
			metrics.SubscriptionRowDenied(concept)
			if s.logger != nil {
				s.logger.Debug("subscription row denied at fan-out",
					"topic", event.Topic, "concept", concept, "nodeId", rowId)
			}
			return
		case memqlengine.SubscriptionIdOnly:
			// The `granted` tier cannot be decided against one row: its
			// predicate is a relationship spec needing the join a filter
			// performs. Send the identity and let the client re-read
			// through the authorized read path.
			payload = idOnlyEventPayload(payload)
		}
	} else if !isOwnerOrAdmin(reader) || memqlengine.SubscriberHasNoPlace(s.rankScopeContext(reader), reader) {
		// AN EVENT THAT IS NO ROW has no concept to say who is told of it: who
		// signed in, what an automation did. It goes to whoever is the owner or
		// an administrator NOW. handleSubscribe takes a subscription to one from
		// them alone, and the subscription outlives the role: RotateAuth changes
		// who the stream's person is and leaves its subscriptions as they are.
		return
	}

	// Build each wire shape only if a matching subscriber needs it. Projected
	// collections reread through their authorized query and need only identity.
	var fullPayload, identityPayload *structpb.Struct

	// Find matching subscription IDs for this event
	matchCount := 0
	s.subscriptions.Range(func(key, value any) bool {
		subscriptionId, ok := key.(string)
		if !ok {
			return true
		}
		info, ok := value.(*subscriptionInfo)
		if !ok || info == nil || len(info.patterns) == 0 {
			return true
		}

		// Check if this subscription matches the event topic. Patterns
		// were composed once at subscribe time (server-side, #2460); a
		// subscription may carry several disjoint patterns (one per CDC
		// action), so any match delivers.
		matched := ""
		for _, pattern := range info.patterns {
			if events.Match(pattern, event.Topic) {
				matched = pattern
				break
			}
		}
		if matched == "" {
			if s.logger != nil {
				s.logger.Debug("subscription pattern mismatch", "subscriptionId", subscriptionId, "patterns", info.patterns, "topic", event.Topic)
			}
			return true
		}

		matchCount++
		if s.logger != nil {
			s.logger.Debug("subscription matched, sending event", "subscriptionId", subscriptionId, "pattern", matched, "topic", event.Topic)
		}

		// A thinned copy is a row too large to broadcast, without its largest
		// fields (the cluster's event bridge thins it). Rendering it would blank
		// them on the client's copy of the row, so it goes out id-only and the
		// client reads the whole row, as for the `granted` tier.
		omitted := admission == memqlengine.SubscriptionIdOnly ||
			(info.idOnly && strings.HasPrefix(event.Topic, events.TopicGraphNode+".")) ||
			event.PayloadThinned()
		wirePayload := &fullPayload
		if omitted {
			wirePayload = &identityPayload
		}
		if *wirePayload == nil {
			fields := payload
			if omitted {
				fields = idOnlyEventPayload(payload)
			} else if rowOf != "" && !memqlengine.SubscriptionTellsWhoMade(s.rankScopeContext(reader), reader, rowOf) {
				delete(fields, "createdBy")
				delete(fields, "actor")
			}
			var err error
			*wirePayload, err = structpb.NewStruct(fields)
			if err != nil {
				if s.logger != nil {
					s.logger.Warn("failed to convert event payload", "error", err, "topic", event.Topic)
				}
				return true
			}
		}
		notification := &memqlv1.EventNotification{
			SubscriptionId: subscriptionId,
			Kind:           events.ToProtoEventKind(event.Kind),
			Ts:             timestamppb.New(event.Timestamp),
			Payload:        *wirePayload,
			PayloadOmitted: omitted,
		}

		// ASKED AGAIN, because the decision above reads the database and can
		// take a while: the badge may have ended meanwhile, or the stream gone
		// on for somebody else. accessMu is not held for the send. A client that
		// does not read would hold up everybody who takes it, the check that
		// ends its stream among them (stream_standing.go).
		if s.badgeEnded() || s.currentAccess() != reader {
			s.eventGapped.Store(true)
			return false
		}
		_ = s.sendServerMessage("", &memqlv1.MemqlServerMessage{
			Payload: &memqlv1.MemqlServerMessage_Event{
				Event: notification,
			},
		})

		return true
	})
	if s.logger != nil && matchCount == 0 {
		s.logger.Debug("no subscriptions matched event", "topic", event.Topic)
	}
}

// currentAccess returns the AccessContext resolved by ensureAccess for
// this stream, or nil if no message has been dispatched yet (or the
// message didn't trigger an ACL load).
func (s *streamSession) currentAccess() *auth.AccessContext {
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	return s.access
}

// rankScopeContext returns the base context the row gate runs under at
// fan-out for reader, the stream's actor (currentAccess): one for all of their
// events, so that those of a window share what one of them read of whom the
// reader outranks and where they are (epic memql#4832). Resolving that per
// EVENT would put two principal-table scans on every graph event. It is read
// again for the next window (memqlengine.AdmitSubscriptionRow).
//
// WHAT WAS READ FOR ONE ACTOR ANSWERS NO OTHER. A reader who is not the stream's
// actor, because it has none yet or a rotation has replaced them, gets a context
// that nobody shares.
//
// Falls back to a bare Background context when no engine is wired -- the rank
// branch then declines to widen, which is the pre-rank behaviour and drops no
// row any other tier admits.
//
// THE STREAM'S OWN SESSION GOES WITH IT. The row
// gate decides an event on a context of its own, with the stream's actor and
// no sign-in, and without more the client boundary would take a person's own
// stream for a context that is not their session: it would read their stored
// role for every window of events, judge them by it, and on a read that
// failed give them no account at all. So the context is built over
// auth.CarryOwnSession of the context a request on this stream gets
// (callerContext: the stream's claims, the resolved actor and the session's
// assertion), and the person's own session holds for their events exactly
// when it holds for their requests. It carries nothing for anything else: a
// badge, a personal access token, a machine class, a forwarded stream, or an
// actor that a rotation replaced while this was built.
//
// The role it vouches for is the one the stream resolved: at its first message,
// at its last RotateAuth, or at the request that could read the person's row at
// last. It goes stale exactly as `access` does: a person demoted meanwhile is
// judged by the operator's role their stream still holds, and RotateAuth (which
// clears rankCtx) or a new stream ends it.
func (s *streamSession) rankScopeContext(reader *auth.AccessContext) context.Context {
	if s.service == nil || s.service.engine == nil {
		return context.Background()
	}
	s.accessMu.Lock()
	access, loaded, cached := s.access, s.accessLoaded, s.rankCtx
	s.accessMu.Unlock()
	if access == nil || access != reader {
		// NOT CACHED. A scope resolves under a sync.Once against whatever
		// actor asks FIRST. An event can reach the fan-out before ensureAccess
		// has run, and a no-actor scope -- which admits nothing -- would then
		// answer the first events of whoever the reader turns out to be. And a
		// rotation can overtake an event, whose reader's scope would then answer
		// the next reader's.
		//
		// A fresh holder each time costs one resolution per event: for the
		// handful between connect and the first message that needs an identity,
		// and for the one that was being decided when the reader changed.
		return s.service.engine.SubscriptionRankContext(context.Background())
	}
	if cached != nil {
		return cached
	}
	// Built outside accessMu: callerContext takes it (ensureAccess,
	// bindQueryAuthority). It runs once per actor, not per event.
	base := context.Background()
	if loaded {
		if session, actor := s.callerContext(); actor == access {
			base = auth.CarryOwnSession(base, session)
			// The session's account goes with it, for the admission an
			// account-narrowed read would make. Cleared with rankCtx by a
			// rotation; a switch ends the stream.
			if sa, ok := auth.SessionAccountFromContext(session); ok {
				base = auth.ContextWithSessionAccount(base, access.UserId, sa)
			}
		}
	}
	built := s.service.engine.SubscriptionRankContext(base)
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	if s.access != access {
		// A rotation swapped the actor while this was built. The carried
		// session names the old actor, which the next event's admission no
		// longer passes, so it holds for nothing; answer this one event from
		// it and let the next call build for the new actor.
		return built
	}
	if s.rankCtx == nil {
		s.rankCtx = built
	}
	return s.rankCtx
}

// ensureAccess resolves the caller's user identity (userId / role /
// email) from the database once per stream. Whoever has no active row
// there is who their token says they are: the operator's key, a machine,
// a person who was suspended a moment ago.
//
// A ROW THAT COULD NOT BE READ is read again for a later request, no sooner
// than sessionAccountRetryEvery. Until then the token has to do as well, and
// each request is told that the read failed (auth.NoteReadFailure), so that
// what it is refused for its role is answered as what nobody could check. The
// session's account and the rank scope are resolved for the actor, so they are
// resolved anew with it.
func (s *streamSession) ensureAccess(ctx context.Context) *auth.AccessContext {
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	if s.accessLoaded && (s.accessUnread == nil || time.Now().Before(s.accessRetryAt)) {
		auth.NoteReadFailure(ctx, s.accessUnread)
		return s.access
	}
	s.accessLoaded, s.accessUnread = true, nil

	// AN ANONYMOUS STREAM'S ACTOR IS ALREADY RESOLVED (epic memql#4541),
	// and it must survive this function.
	//
	// Everything below resolves an actor from CLAIMS. An anonymous stream has
	// none -- that is what makes it anonymous -- so it would fall through to
	// FallbackFromClaims and come back as an EMPTY actor: blank user id, blank
	// role, and crucially `IsAnonymous` false. Since handleExecuteQuery stamps
	// the result back onto the request context, that empty actor would REPLACE
	// the anonymous one the interceptor built, and row admission would then
	// take the ordinary path -- where an UNDECLARED concept admits every
	// caller. The one rule the public tier exists to enforce would be bypassed
	// on the only read path an anonymous caller has.
	//
	// It fails in the admitting direction and leaves no trace: the read
	// succeeds, the rows are returned, and every gate reports exactly what it
	// was asked. Caught by a security review of memql#4544, not by a test --
	// the row-gate tests build their own context and never cross this seam,
	// which is why the regression test for it lives beside this function
	// rather than beside the rule.
	//
	// Reading it back off the context is safe because the interceptor is the
	// ONLY thing that can produce an anonymous actor: no claim, header, token
	// class or role value yields one, so this cannot be reached by a caller
	// who presented a credential the chain rejected.
	if ac, ok := auth.AccessFromContext(ctx); ok && ac.IsAnonymousActor() {
		s.access = ac
		return s.access
	}

	resolver := s.service.identityResolver
	claims, _ := auth.ClaimsFromContext(ctx)

	if resolver != nil {
		ac, err := resolver.LoadFromClaims(ctx, claims)
		if err == nil {
			s.access, s.rankCtx = ac, nil
			// The person's own session starts in an account (account
			// switching).
			s.resetSessionAccountLocked(ac, ownSessionID(ctx, ac))
			return s.access
		}
		if errors.Is(err, auth.ErrUserUnread) {
			s.accessUnread, s.accessRetryAt = err, time.Now().Add(sessionAccountRetryEvery)
			auth.NoteReadFailure(ctx, err)
		}
		if !errors.Is(err, auth.ErrUserNotProvisioned) {
			if s.logger != nil {
				s.logger.Warn("identity resolver: LoadFromClaims failed; using claims fallback",
					"error", err, "subject", s.identity.Subject)
			}
		}
	}
	s.access = auth.FallbackFromClaims(claims)
	return s.access
}

// badgeGateAllows reports whether this envelope may proceed under the
// badge expiry gate (memql#2513). Cheap in-memory check -- no DB hit:
// non-badge sessions pass unconditionally; badge sessions pass until
// the grant token's exp, after which only the control frames a client
// needs to recover (rotate back to the terminal bearer, cancel, hello,
// ack, unsubscribe) are admitted. The credential's (class, exp) is
// stamped lazily from the stream-open claims and re-stamped by every
// successful RotateAuth.
// badgeGateVerdict classifies an envelope under the badge gate.
type badgeGateVerdict int

const (
	badgeGateAllow badgeGateVerdict = iota
	badgeGateExpired
	badgeGateRestricted
)

func (s *streamSession) authorityClass() string {
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	s.ensureAuthorityStampedLocked()
	return s.credentialClass
}

// callerContext returns the stream's context carrying the caller's
// verified actor and the stream's current credential authority, for work a
// handler does for the caller outside a query. The verifier interceptor
// stamps claims onto the stream's context and nothing else; ensureAccess is
// what turns them into the AccessContext the engine's gates read.
func (s *streamSession) callerContext() (context.Context, *auth.AccessContext) {
	return s.callerContextOn(s.stream.Context())
}

// callerContextOn is callerContext on ctx, which is made from the stream's, for work
// that goes on when the stream is over.
func (s *streamSession) callerContextOn(ctx context.Context) (context.Context, *auth.AccessContext) {
	actor := s.ensureAccess(ctx)
	if actor == nil {
		return ctx, nil
	}
	ctx = s.bindCaller(ctx, actor)
	ctx = s.bindQueryAuthority(ctx)
	return ctx, actor
}

// isOwnerOrAdmin reports whether the resolved AccessContext is a cluster
// owner or admin. Where places decide that is the Owner or a Manager.
func isOwnerOrAdmin(ac *auth.AccessContext) bool {
	if ac == nil {
		return false
	}
	if auth.PlacesDecide() {
		return auth.IsClusterOperator(ac.Role)
	}
	return ac.Role == auth.RoleOwner || ac.Role == auth.RoleAdmin
}

// badgeEnded reports whether the stream runs on a badge or a role test that has
// ended. No other credential has such an end.
func (s *streamSession) badgeEnded() bool {
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	return s.badgeEndedLocked()
}

// badgeEndedLocked is badgeEnded for a caller that holds accessMu.
func (s *streamSession) badgeEndedLocked() bool {
	s.ensureAuthorityStampedLocked()
	return !s.badgeExpiresAt.IsZero() && !time.Now().Before(s.badgeExpiresAt)
}

func (s *streamSession) badgeGate(envelope *memqlv1.MemqlClientMessage) badgeGateVerdict {
	kind := messageKindOf(envelope)
	if kind == messageControl {
		return badgeGateAllow
	}
	if s.badgeEnded() {
		return badgeGateExpired
	}

	s.accessMu.Lock()
	active := !s.badgeExpiresAt.IsZero()
	class := s.credentialClass
	s.accessMu.Unlock()

	if !active {
		return badgeGateAllow
	}
	if class == auth.RoleTestClass && kind == messageRestricted {
		return roleTestPayloadGate(envelope)
	}
	// A live badge grant is attribution-grade, not a full user session:
	// pin it away from credential/session/admin management so a
	// walked-away terminal can never mint the operator a DURABLE
	// credential (badge, account token, invite) or revoke sessions --
	// anything it could create would outlive the grant's own TTL
	// containment. Mirrors the surface-pinning the machine classes get
	// at stream-open, applied here because badge identities arrive
	// mid-stream via RotateAuth where interceptors cannot see them.
	// Which messages those are, and why each one, stands in messageKindOf.
	if kind.restricted() {
		return badgeGateRestricted
	}
	return badgeGateAllow
}

// roleTestPayloadGate is the badge gate's answer for a live role-test
// session: it may not mint a credential, change how an account is entered or
// drain a node. Of the identity-admin requests it may send those named here,
// which issue no credential and leave the cluster settings as they are, and no
// other: a request that is added to the protocol is refused until it is named,
// and so is one of a newer client that this node does not know.
func roleTestPayloadGate(envelope *memqlv1.MemqlClientMessage) badgeGateVerdict {
	switch p := envelope.GetPayload().(type) {
	case *memqlv1.MemqlClientMessage_CreateBadge,
		*memqlv1.MemqlClientMessage_CreateAccountToken,
		*memqlv1.MemqlClientMessage_SetSignInPolicy,
		*memqlv1.MemqlClientMessage_NodeMaintenance:
		return badgeGateRestricted
	case *memqlv1.MemqlClientMessage_IdentityAdmin:
		switch r := p.IdentityAdmin.GetRequest().(type) {
		case *memqlv1.IdentityAdminMsg_UpdateUserProfile,
			*memqlv1.IdentityAdminMsg_SetUserRole,
			*memqlv1.IdentityAdminMsg_SetUserSuspended,
			*memqlv1.IdentityAdminMsg_SetUserSharedMailbox,
			*memqlv1.IdentityAdminMsg_RevokeUserToken,
			*memqlv1.IdentityAdminMsg_RevokeNodeToken,
			*memqlv1.IdentityAdminMsg_RevokeEnrolmentLink,
			*memqlv1.IdentityAdminMsg_RevokeUserInvitation,
			*memqlv1.IdentityAdminMsg_SetOauthClientCorsOrigins:
			return badgeGateAllow
		case *memqlv1.IdentityAdminMsg_ReviewAccessRequest:
			// An approval issues an invitation (adminops.ReviewAccessRequest
			// calls IssueUserInvitation), so it is refused here as issuing one
			// is. A rejection mints nothing; any other decision is refused
			// rather than read as one.
			if r.ReviewAccessRequest.GetDecision() == "reject" {
				return badgeGateAllow
			}
		}
		return badgeGateRestricted
	}
	return badgeGateAllow
}

// badgeGateAllows is the boolean view of badgeGate, used by tests.
func (s *streamSession) badgeGateAllows(envelope *memqlv1.MemqlClientMessage) bool {
	return s.badgeGate(envelope) == badgeGateAllow
}

// badgePayloadRequestId pulls the inner request_id off the payloads the
// badge gate can reject, so the correlated QueryError carries the
// caller's request_id (not just the envelope messageId). Stream-keyed
// SDK dispatchers route by request_id; without it, a gate rejection
// never reaches the waiting listener. Empty for payloads that carry no
// request_id.
func badgePayloadRequestId(envelope *memqlv1.MemqlClientMessage) string {
	switch p := envelope.GetPayload().(type) {
	case *memqlv1.MemqlClientMessage_ExecuteQuery:
		return p.ExecuteQuery.GetRequestId()
	case *memqlv1.MemqlClientMessage_IdentityAdmin:
		return p.IdentityAdmin.GetRequestId()
	case *memqlv1.MemqlClientMessage_CreateAccountToken:
		return p.CreateAccountToken.GetRequestId()
	case *memqlv1.MemqlClientMessage_RevokeAccountToken:
		return p.RevokeAccountToken.GetRequestId()
	case *memqlv1.MemqlClientMessage_RevokeCurrentSession:
		return p.RevokeCurrentSession.GetRequestId()
	case *memqlv1.MemqlClientMessage_RevokeAllSessions:
		return p.RevokeAllSessions.GetRequestId()
	case *memqlv1.MemqlClientMessage_RevokeSession:
		return p.RevokeSession.GetRequestId()
	case *memqlv1.MemqlClientMessage_SetSignInPolicy:
		return p.SetSignInPolicy.GetRequestId()
	case *memqlv1.MemqlClientMessage_NodeMaintenance:
		return p.NodeMaintenance.GetRequestId()
	case *memqlv1.MemqlClientMessage_CreateBadge:
		return p.CreateBadge.GetRequestId()
	case *memqlv1.MemqlClientMessage_RevokeBadge:
		return p.RevokeBadge.GetRequestId()
	}
	return ""
}

// badgeExpiryFromClaims returns the token exp for the claims of a badge
// and of a role test, and the zero time for every other class (or when exp is
// missing/unreadable -- the verifier already enforced exp at
// stream-open, so absence here only disables the mid-stream gate).
func badgeExpiryFromClaims(claims map[string]any) time.Time {
	if claims == nil {
		return time.Time{}
	}
	class, _ := claims["class"].(string)
	if class != "badge" && class != auth.RoleTestClass {
		return time.Time{}
	}
	switch exp := claims["exp"].(type) {
	case float64:
		// narrowing: SATURATE -- `exp` is whatever JSON the token carried, and
		// a bare conversion is implementation-defined out of range
		// (memql#4779). Saturating keeps the expiry comparison's ordering.
		return time.Unix(num.ClampFloat64ToInt64(exp), 0)
	case int64:
		return time.Unix(exp, 0)
	case json.Number:
		if v, err := exp.Int64(); err == nil {
			return time.Unix(v, 0)
		}
	}
	return time.Time{}
}

// claimString reads a string claim, tolerating the json.Number / any shapes a
// decoded JWT payload arrives in.
func claimString(claims map[string]any, key string) string {
	if claims == nil {
		return ""
	}
	s, _ := claims[key].(string)
	return strings.TrimSpace(s)
}

// ensureAuthorityStampedLocked lazily records the STREAM-OPEN credential's
// authorization envelope, once per session. Caller holds accessMu.
//
// Reading the stream context is correct HERE and only here: this is the
// stream-open credential, which is exactly what the context carries. Every
// later change to it arrives through RotateAuth, which re-stamps these same
// fields directly (stampAuthorityLocked) because it cannot mutate the context.
func (s *streamSession) ensureAuthorityStampedLocked() {
	if s.badgeStamped {
		return
	}
	claims, _ := auth.ClaimsFromContext(s.stream.Context())
	s.credentialClaims = claims
	s.stampAuthorityLocked(
		claimString(claims, "class"),
		claimString(claims, "role_ceiling"),
		badgeExpiryFromClaims(claims),
	)
}

// stampAuthorityLocked records the credential's (class, ceiling, exp).
// Caller holds accessMu.
//
// The expiry is kept for a badge and for a role test, which are good for no
// request and no event from then on (badgeEnded), and every other class zeroes
// it so the gate stays inert.
// The class and ceiling are recorded for ALL classes, because the mesh assertion
// has to state a class for every session -- "not a badge session" is the value
// "user", not an absent field (memql#3205).
func (s *streamSession) stampAuthorityLocked(class, ceiling string, expiresAt time.Time) {
	s.badgeStamped = true
	// Mirror the verifier's own ""->"user" fallback so an unclassed JWT is a
	// stated ordinary user rather than an unstated anything.
	if strings.TrimSpace(class) == "" {
		class = identitycomp.ClassUser
	}
	s.credentialClass = class
	if class == identitycomp.ClassBadge {
		s.credentialCeiling = ceiling
		s.badgeExpiresAt = expiresAt
		return
	}
	// A ceiling only exists on a badge; carrying one anywhere else would let an
	// assertion look clamped while its class says nothing enforces it.
	s.credentialCeiling = ""
	s.badgeExpiresAt = time.Time{}
	if class == auth.RoleTestClass {
		s.badgeExpiresAt = expiresAt
	}
}

// handleRotateAuth swaps the bearer on a live stream. Re-verifies the
// presented token through the same verifier the interceptor uses at
// stream-open, then -- on success -- replaces the session's identity
// and reloads the resolved user record atomically.
//
// Semantics:
//   - The stream stays open in EVERY branch. Even on a hard reject,
//     the existing identity remains in effect; the client owns the
//     decision to retry / log out / re-login.
//   - Reply is always a RotateAuthResult correlated to the request's
//     message_id, so the client's SendAndWait pattern unblocks
//     regardless of outcome.
//   - The new identity is durable for the rest of the stream. There
//     is no rollback path -- a successful rotation supersedes the
//     stream-open identity permanently.
func (s *streamSession) handleRotateAuth(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.RotateAuthMsg) error {
	correlationId := envelope.GetMessageId()
	reply := func(ok bool, errCode, errDesc string) error {
		return s.sendServerMessage(correlationId, &memqlv1.MemqlServerMessage{
			Payload: &memqlv1.MemqlServerMessage_RotateAuthResult{
				RotateAuthResult: &memqlv1.RotateAuthResult{
					Ok:               ok,
					Error:            errCode,
					ErrorDescription: errDesc,
				},
			},
		})
	}

	v := s.service.verifier
	if v == nil {
		return reply(false, "verifier_unconfigured", "this node was not started with a JWT verifier; cannot honor RotateAuth")
	}
	token := strings.TrimSpace(msg.GetAccessToken())
	if token == "" {
		return reply(false, "invalid_token", "access_token is required")
	}

	// Verify against the same JWKS / issuer / audience the stream
	// interceptor enforces. Pass the stream's context so JWKS refresh
	// gets cancelled if the client hangs up mid-verify.
	vc, err := v.VerifyBearer(s.stream.Context(), token)
	if err == nil && isMachineCredentialClass(vc.Class) {
		// Such a token opens a stream of its own, which is pinned to what it may send
		// from its opening (serveByCredential). A stream that is open has no such pin.
		err = fmt.Errorf("an open stream does not go on with a token of class %q (label %s, subject %s): %w",
			vc.Class, vc.NodeId, vc.UserId, identitycomp.ErrNotAPersonsSession)
	}
	if err != nil {
		if s.logger != nil {
			s.logger.Info("rotate_auth: token verification failed",
				"subject", s.identity.Subject, "error", err)
		}
		if errors.Is(err, identitycomp.ErrNotAPersonsSession) {
			// A good token of a kind that this stream does not go on with. The
			// client learns the code stream open answers an assistant's with; the
			// credential in place is not in question.
			verifier.RecordStandingReject(metrics.SurfaceGRPC, err)
			return reply(false, verifier.StandingCode(err), verifier.DescribeStanding(err))
		}
		return reply(false, "invalid_token", err.Error())
	}

	claims, _ := auth.ClaimsFromContext(s.stream.Context())
	if vc.Class == auth.RoleTestClass || claims["class"] == auth.RoleTestClass {
		return reply(false, "role_test_reconnect_required", "Role tests use a separate connection; start a new test session.")
	}

	// A ROTATED-IN BEARER IS JUDGED AS ONE PRESENTED AT STREAM OPEN WOULD BE:
	// its signature above, and here whether it still stands (its session is
	// not revoked, its person is active, it is not older than the person's
	// last change of role).
	//
	// This check was missing. Rotation accepted any token whose signature
	// verified, so a stream could be kept alive on a revoked session for as
	// long as its tokens lasted, and the first token of a session revoked a
	// minute earlier rotated in cleanly.
	//
	// The stream stays open on a refusal, as in every other branch here: the
	// existing credential remains in effect and the client decides what to do
	// next. But a refusal usually says something about the credential in
	// place too (a revoked session is revoked for every token of it), so that
	// one is re-checked at once rather than at its next timer tick, and the
	// stream ends now if it no longer stands either. A check that could not
	// be made changes nothing: the client retries the rotation.
	if serr := v.CheckStanding(s.stream.Context(), vc); serr != nil {
		verifier.RecordStandingReject(metrics.SurfaceGRPC, serr)
		if s.logger != nil {
			s.logger.Info("rotate_auth: the presented credential no longer stands",
				"subject", vc.UserId, "session_id", vc.SessionId, "reason", verifier.DescribeStanding(serr))
		}
		code, description := rotateStandingError(serr)
		replyErr := reply(false, code, description)
		if verifier.StandingRefused(serr) {
			s.recheckStandingNow()
		}
		return replyErr
	}
	// Build the new UserIdentity off a synthetic context the verifier's
	// AttachToContext populates -- this routes through the same
	// auth.BuildTokenInfo path the interceptor uses, so the rotated
	// identity matches what a fresh stream would have seen.
	tempCtx := verifier.AttachToContext(context.Background(), vc)
	newIdentity, identityErr := auth.UserIdentityFromContext(tempCtx)
	if identityErr != nil {
		// Should not happen -- VerifyBearer success implies non-empty
		// claims -- but treat it as a hard reject rather than swap to
		// an unknown identity.
		if s.logger != nil {
			s.logger.Warn("rotate_auth: identity build from verified claims failed",
				"subject", s.identity.Subject, "error", identityErr)
		}
		return reply(false, "invalid_token", "verified claims did not yield an identity: "+identityErr.Error())
	}

	// Reload the user context under the lock. If LoadFromClaims errors
	// we DO NOT swap the identity -- leaving the session in a
	// half-rotated state (new identity, old user record) is worse than
	// failing the rotate. The client can retry.
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	before := s.access

	if resolver := s.service.identityResolver; resolver != nil {
		newAccess, err := resolver.LoadFromClaims(s.stream.Context(), vc.ClaimsMap)
		if err != nil {
			if errors.Is(err, auth.ErrUserNotProvisioned) {
				// Same fallback path ensureAccess takes -- the subject
				// has no active user row; derive context from the
				// verified claims.
				newAccess = auth.FallbackFromClaims(vc.ClaimsMap)
			} else {
				if s.logger != nil {
					s.logger.Warn("rotate_auth: identity reload failed; rotation rejected",
						"subject", newIdentity.Subject, "error", err)
				}
				return reply(false, "access_load_failed", err.Error())
			}
		}
		s.access = newAccess
		s.accessLoaded = true
		// THE SESSION'S ACCOUNT IS READ AGAIN for the credential rotated in,
		// in the same critical section as the actor, so a request can never
		// pair the new person with the old session's account. A credential
		// that is not a person's own session clears it. The row is not a
		// reason to refuse the rotation: a failed read binds nothing and is
		// retried (session_account_stream.go).
		s.resetSessionAccountLocked(newAccess, ownSessionID(auth.ContextWithClaims(s.stream.Context(), vc.ClaimsMap), newAccess))
	} else {
		// No identity resolver (test paths / no-DB builds). Clear the
		// cache; downstream code that needs an AccessContext will hit
		// ensureAccess and fall through to the claims-derived form.
		s.access = auth.FallbackFromClaims(vc.ClaimsMap)
		s.accessLoaded = true
		s.resetSessionAccountLocked(nil, "")
	}

	// THE RANK SCOPE GOES WITH THE CREDENTIAL (epic memql#4832), and so does
	// everything else that the stream's events share.
	//
	// rankScopeContext keeps one context for the stream's actor, so without this
	// the next events would be answered from the SUPERSEDED credential's owner
	// set and rank, its places and its accounts. A caller rotating in a
	// lower-privileged token would receive events for rows their new credential
	// cannot read, including cluster-owned rows under an `unowned` floor that it
	// does not clear.
	//
	// Cleared here rather than refreshed: the next event resolves it against
	// the access this same critical section just installed, which is the only
	// ordering that cannot serve a mixed answer.
	//
	// The stream's own session goes the same way:
	// rankScopeContext rebuilds the context over the NEW actor's request
	// context, so the new actor's sign-in, and only it, is carried to the
	// fan-out, and a badge or another class rotated in carries none. The
	// cleared context's session named the old actor and holds for no other.
	s.rankCtx = nil

	// So does a row that could not be read for the token before: ensureAccess
	// would read it again for that one.
	s.accessUnread = nil

	// EVENTS MAY BE MISSING. Up to this moment each was decided for whoever read
	// the stream, by the rights that they had on it, and since the end of a badge
	// none went out at all. So when it goes on for somebody else, with other
	// rights or after a badge that had ended, the next notification says so
	// (gap_before). The answer to a rotation does not.
	//
	// THE SAME PERSON HAS OTHER RIGHTS with a token of another class, with another
	// role, and with a badge at a terminal that lends another one: their place in
	// an account counts for no more than what the terminal lends
	// (auth.BadgeTerminalRole). The badge's end is asked first, because that notes
	// the class and the terminal's role of the token that the stream was opened
	// with. before is nil until the stream needs to know who its person is. It has
	// no subscription until then, and misses nothing.
	prevSubject := s.identity.Subject
	if s.badgeEndedLocked() || prevSubject != newIdentity.Subject ||
		s.credentialClass != vc.Class || s.credentialCeiling != claimString(vc.ClaimsMap, "role_ceiling") ||
		before != nil && before.Role != s.access.Role {
		s.eventGapped.Store(true)
	}
	s.identity = newIdentity

	// Re-stamp the credential's authorization envelope for the rotated-in
	// credential (memql#2513 for the expiry gate; memql#3205 for the class +
	// ceiling the mesh assertion needs). A badge grant arms the gate at its
	// exp; any other class disarms it.
	//
	// THIS is the call the mesh contract depends on. It runs inside the same
	// accessMu critical section that swaps s.access and s.identity, so a
	// forward can never capture a pre-rotate role beside a post-rotate ceiling
	// -- and it is why the forwarded assertion is sourced from the session
	// rather than from the stream context, which cannot see this at all.
	s.stampAuthorityLocked(vc.Class, claimString(vc.ClaimsMap, "role_ceiling"), vc.ExpiresAt)
	s.credentialClaims = vc.ClaimsMap
	// The credential the standing re-check asks about from now on
	// (stream_standing.go). Same critical section as the identity swap, so a
	// tick can never check the old token against the new identity.
	s.credential = vc
	s.credentialLoaded = true

	if s.logger != nil {
		s.logger.Info("rotate_auth: identity swapped",
			"previousSubject", prevSubject,
			"newSubject", newIdentity.Subject)
	}
	return reply(true, "", "")
}

func (s *streamSession) handleMessage(envelope *memqlv1.MemqlClientMessage) error {
	if envelope == nil {
		return nil
	}
	// What a restricted message changes is still changed when the stream is over, so it
	// is carried out for a credential that stands at this moment (stream_standing.go).
	// It is asked before anything else: a client that hears that its session acts in
	// another account opens the stream again, and one whose sign-in is over would do so
	// for nothing.
	if messageKindOf(envelope).restricted() {
		ctx, cancel := s.contextOfQuestion(envelope)
		err := s.standingBeforeAdministration(ctx, envelope)
		cancel()
		if err != nil {
			return s.refuseForStanding(envelope, err)
		}
	}
	// A switch ends this stream, not merely its next request. Check before any
	// handler can build a context or stamp a row: when the backstop discovers a
	// replacement account, executing this message with the old one would be a
	// new act in the old account, not an already-running request draining.
	//
	// An ending is an act in no account: whoever signs out is signed out,
	// whichever one their session acts in. The verdict is there already, so the
	// stream ends once it is answered.
	if s.checkSessionAccount() && !endsASession(envelope) {
		return accountSwitchedStatus()
	}

	switch s.badgeGate(envelope) {
	case badgeGateExpired:
		if s.authorityClass() == auth.RoleTestClass {
			return s.sendQueryErrorWithMetadata(badgePayloadRequestId(envelope), envelope.GetMessageId(), codes.Unauthenticated,
				"role_test_expired: start another role test from Users", map[string]string{"code": "role_test_expired"})
		}
		// The operator grant this stream rotated in has expired: the
		// operator walked away (or the terminal missed the re-tap). Reject
		// work until the client rotates back to the terminal bearer or
		// re-taps for a fresh grant. Control frames (hello / ack /
		// cancel / unsubscribe / rotateAuth) still pass so recovery is
		// always possible. Preserve the payload's inner request_id so
		// stream-keyed clients route the rejection to the waiting
		// request instead of hanging.
		return s.sendQueryErrorWithMetadata(badgePayloadRequestId(envelope), envelope.GetMessageId(), codes.Unauthenticated,
			"badge_grant_expired: the operator grant has expired; rotate back to the terminal bearer or present a fresh badge grant",
			map[string]string{"code": "badge_grant_expired"})
	case badgeGateRestricted:
		if s.authorityClass() == auth.RoleTestClass {
			return s.sendQueryErrorWithMetadata(badgePayloadRequestId(envelope), envelope.GetMessageId(), codes.PermissionDenied,
				"role_test_restricted: test sessions cannot manage credentials, other sessions, or cluster settings",
				map[string]string{"code": "role_test_restricted"})
		}
		// Live grant, restricted surface: credential/session/admin
		// management stays with real user sessions.
		return s.sendQueryErrorWithMetadata(badgePayloadRequestId(envelope), envelope.GetMessageId(), codes.PermissionDenied,
			"badge_grant_restricted: operator grants cannot manage credentials, sessions, or cluster state; use a full user session",
			map[string]string{"code": "badge_grant_restricted"})
	}

	payload := envelope.GetPayload()

	switch payload := payload.(type) {
	case *memqlv1.MemqlClientMessage_ClientHello:
		return s.handleClientHello(envelope, payload.ClientHello)
	case *memqlv1.MemqlClientMessage_ExecuteQuery:
		return s.handleExecuteQuery(envelope, payload.ExecuteQuery)
	case *memqlv1.MemqlClientMessage_CancelRequest:
		return s.handleCancelRequest(envelope, payload.CancelRequest)
	case *memqlv1.MemqlClientMessage_Subscribe:
		return s.handleSubscribe(envelope, payload.Subscribe)
	case *memqlv1.MemqlClientMessage_Unsubscribe:
		return s.handleUnsubscribe(envelope, payload.Unsubscribe)
	case *memqlv1.MemqlClientMessage_Ack:
		return nil
	// Concepts -- schema metadata
	case *memqlv1.MemqlClientMessage_ConceptsList:
		return s.handleConceptsList(envelope, payload.ConceptsList)
	case *memqlv1.MemqlClientMessage_ConceptsSubscribe:
		return s.handleConceptsSubscribe(envelope, payload.ConceptsSubscribe)
	// DSL spec export -- the language's portable description
	case *memqlv1.MemqlClientMessage_DslSpec:
		return s.handleDslSpec(envelope, payload.DslSpec)
	case *memqlv1.MemqlClientMessage_MyAccess:
		return s.handleMyAccess(envelope, payload.MyAccess)
	// In-stream bearer rotation -- swap the session's identity
	// without dropping the stream. Lives next to the
	// other control-plane handlers so long-lived clients (cockpit)
	// can keep the in-flight bearer aligned with their background
	// refresh-token rotation. See handleRotateAuth.
	case *memqlv1.MemqlClientMessage_RotateAuth:
		return s.handleRotateAuth(envelope, payload.RotateAuth)
	// Operator maintenance trigger (memql#1270): owner/admin-gated; puts
	// THIS node into Draining on demand through the drain a SIGTERM runs.
	case *memqlv1.MemqlClientMessage_NodeMaintenance:
		return s.handleNodeMaintenance(envelope, payload.NodeMaintenance)
	// Account-token mint / revoke (memql#3322). A credential issued to the
	// calling USER on behalf of one of their accounts; the account is a
	// binding, never a subject. See account_token_handlers.go.
	case *memqlv1.MemqlClientMessage_CreateAccountToken:
		return s.handleCreateAccountToken(envelope, payload.CreateAccountToken)
	case *memqlv1.MemqlClientMessage_RevokeAccountToken:
		return s.handleRevokeAccountToken(envelope, payload.RevokeAccountToken)
	case *memqlv1.MemqlClientMessage_RevokeCurrentSession:
		return s.handleRevokeCurrentSession(envelope, payload.RevokeCurrentSession)
	case *memqlv1.MemqlClientMessage_RevokeAllSessions:
		return s.handleRevokeAllSessions(envelope, payload.RevokeAllSessions)
	case *memqlv1.MemqlClientMessage_RevokeSession:
		return s.handleRevokeSession(envelope, payload.RevokeSession)
	case *memqlv1.MemqlClientMessage_SetSignInPolicy:
		return s.handleSetSignInPolicy(envelope, payload.SetSignInPolicy)
	// Badge registration lifecycle (memql#2513); the grant exchange
	// itself lives on the identity HTTP surface. See badge_handlers.go.
	case *memqlv1.MemqlClientMessage_CreateBadge:
		return s.handleCreateBadge(envelope, payload.CreateBadge)
	case *memqlv1.MemqlClientMessage_RevokeBadge:
		return s.handleRevokeBadge(envelope, payload.RevokeBadge)
	// Identity administration (memql#3324). The handler stamps the session's
	// access context and calls component/identity/adminops; the owner/admin
	// gate and the audit write live there, not here. See
	// identity_admin_handlers.go.
	case *memqlv1.MemqlClientMessage_IdentityAdmin:
		return s.handleIdentityAdmin(envelope, payload.IdentityAdmin)
	default:
		if s.logger != nil {
			s.logger.Warn("ignoring unsupported memql client payload", "message_id", envelope.GetMessageId())
		}
		return nil
	}
}

func (s *streamSession) handleClientHello(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.ClientHello) error {
	if msg == nil {
		return nil
	}
	response := &memqlv1.ServerHello{
		NodeId: string(ComponentName),
		// Version is the WIRE PROTOCOL version and stays "v1". Repurposing it
		// as the release would silently change what every existing client
		// reads out of this field.
		Version: "v1",
		// EngineVersion is the release this binary was cut from (memql#3998),
		// read straight from the link-time stamp rather than plumbed through
		// the Server. That is deliberate: a build fact has no reason to travel
		// as a constructor argument, and a value the process can be handed at
		// runtime is exactly the thing the epic is trying to stop trusting.
		EngineVersion: buildinfo.Version(),
		// EngineCommit is the revision that binary was built from (memql#4575),
		// read from the same link-time source for the same reason. It is EMPTY
		// rather than absent when unknown, which is the honest answer and the
		// one clients are told to render as unknown -- see the field comment in
		// memql.proto for why a release's revision cannot ride EngineVersion.
		EngineCommit: buildinfo.ShortCommit(),
		// The language this node speaks (memql#5362), read from the
		// parser's own constants: they ARE the grammar this binary parses, so
		// there is nothing to plumb and nothing a deployment could override.
		// An editor compares them with the language it was built from, and
		// EditorRelease is the release it is told to install when it is older.
		Edition:        langparser.Edition,
		GrammarVersion: langparser.GrammarVersion,
		EditorRelease:  langparser.EditorRelease,
	}
	return s.sendServerMessage(envelope.GetMessageId(), &memqlv1.MemqlServerMessage{
		Payload: &memqlv1.MemqlServerMessage_ServerHello{
			ServerHello: response,
		},
	})
}

func (s *streamSession) handleExecuteQuery(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.ExecuteQueryMsg) error {
	if msg == nil {
		return s.sendQueryError("", envelope.GetMessageId(), codes.InvalidArgument, "query request missing")
	}
	requestId := s.normalizeRequestId(envelope, msg.GetRequestId())
	query := strings.TrimSpace(msg.GetQuery())
	if query == "" {
		return s.sendQueryError(requestId, envelope.GetMessageId(), codes.InvalidArgument, "query cannot be empty")
	}

	ctx, cancel := context.WithCancel(s.stream.Context())

	// Enrich context with request metadata for the metadata collector.
	ctx = s.enrichContextWithMetadata(ctx, envelope)

	// Re-hydrate cross-node provenance: when this envelope was forwarded
	// from another node, the forwarder put the caller's provenance on the
	// envelope. We attach it to ctx so engine.Execute uses it instead of
	// stamping a fresh default. From anybody but a node none is taken.
	ctx = contextWithEnvelopeProvenance(ctx, s.currentCredential(), envelope)

	// Resolve + attach the caller's AccessContext so the engine can bind
	// actor.* references in DSL filters/bodies (e.g. currentUser's
	// `id==actor.userId`, or `createdBy: actor.userId` on mutations). The
	// verifier interceptor only stamps claims onto the stream context;
	// ensureAccess converts them to a full AccessContext (cached per
	// stream). Without this the engine's resolveActorPath sees no
	// AccessContext, actor.userId resolves to "", and every self-scoped
	// query/mutation silently no-ops (zero rows). See memql#216.
	//
	// Whatever of the caller's rights cannot be read from here on is heard, so
	// that a refusal for a right says so (refusedOrUnread). This only listens:
	// with auth.ContextWithReadFailures the gate below and the engine would share
	// one memory of the caller's grants, and a read that fails at the gate would
	// answer the engine's question too.
	ctx, rights := auth.ContextHearingReadFailures(ctx)
	ctx, err := s.bindConnectionAccount(s.bindCaller(ctx, s.ensureAccess(ctx)))
	if err != nil {
		cancel()
		return s.answerQueryFailure(requestId, envelope.GetMessageId(), err)
	}
	ctx = s.bindQueryAuthority(ctx)

	// The client-origin stamp that used to live here (#2800) moved to the
	// stream interceptor -- see withClientOrigin. It was never a property of
	// this handler: #2889 asked why 1 of ~33 engine entry points carried it,
	// and the answer was that the wire boundary is a single frame, so it
	// belongs at that frame. Every request-derived handler is stamped now,
	// this one included, and a test proves it rather than a comment asserting
	// it.

	// An assistant's call that writes by itself is not run, whatever its person
	// may do, nor is one that cannot be read. Asked before their role is, so that
	// it has one answer, and on this ctx for the reason the gate below is.
	if err := s.refuseAssistantCall(ctx, query); err != nil {
		cancel()
		return s.answerQueryFailure(requestId, envelope.GetMessageId(), err)
	}

	// Coarse data-resource capability gate (memql#3179, carrying memql#2802).
	// The request-path caller for auth.CapableFor(ctx, subject, verb,
	// auth.ResourceData), the subject being the verified caller plus their
	// groups (epic memql#5296): it answers "may this actor read / write the
	// data plane at all", which is what makes `reader` and `writer`
	// distinguishable here -- before this, nothing consulted the data-plane
	// capability and a reader could execute any mutation the DSL exposes.
	//
	// It runs on the FULLY-BUILT ctx (origin + provenance + resolved
	// AccessContext) on purpose: the classification it performs re-parses the
	// query exactly as executeQuery is about to, so it must see the same
	// context or the two could disagree.
	//
	// COARSE HALF ONLY. It never narrows WHICH rows come back. Row visibility
	// stays per-row inside the engine (the row gate, @rowAuthz, and the
	// query/mutation bodies), and this gate does not touch that. Rationale, scope,
	// and the surfaces it deliberately does NOT cover: data_capability_gate.go.
	if allowed, refusal := s.allowDataPlaneAccess(ctx, query); !allowed {
		err := refusedOrUnread(ctx, rights, &structuredQueryError{code: codes.PermissionDenied, message: refusal})
		if out := whoIsOut(ctx); out != nil {
			err = s.service.queryFailure(ctx, out)
		}
		cancel()
		answered := s.answerQueryFailure(requestId, envelope.GetMessageId(), err)
		s.standingAfterAnswer(err)
		return answered
	}

	s.activeRequests.Store(requestId, cancel)

	// Extract clientId for optimistic update reconciliation
	// First check the proto field, then fall back to variables struct
	clientId := msg.GetClientId()
	if clientId == "" {
		if vars := msg.GetVariables(); vars != nil {
			if v, ok := vars.GetFields()["clientId"]; ok {
				clientId = v.GetStringValue()
			}
		}
	}

	go func() {
		defer cancel()
		defer s.activeRequests.Delete(requestId)
		// A panic on this goroutine would end the node: nothing above it
		// recovers. It is logged with its stack under a reference, and the
		// request is answered Internal with that reference. returned is false
		// when the work left by a panic, panic(nil) included.
		returned := false
		defer func() {
			if returned {
				return
			}
			rec := recover()
			ref := publicerror.NewRef()
			publicerror.Record(ctx, s.logger, ref, publicerror.Panic,
				"request_id", requestId, "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
			_ = s.answerQueryError(requestId, envelope.GetMessageId(), codes.Internal, ref, "", nil)
		}()

		result, err := s.service.executeQuery(ctx, query, clientId, msg.GetCursor())
		if err != nil {
			_ = s.answerQueryFailure(requestId, envelope.GetMessageId(), refusedOrUnread(ctx, rights, err))
			s.standingAfterAnswer(err)
		} else {
			// An answer over the stream's limit fails THIS request with a
			// sentence (sendQueryResult); it is never handed to gRPC, which
			// would end the stream and every other request riding it.
			_ = s.sendQueryResult(requestId, envelope.GetMessageId(), result)
		}
		returned = true
	}()

	return nil
}

func (s *streamSession) handleCancelRequest(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.CancelRequestMsg) error {
	if msg == nil {
		return s.sendQueryError("", envelope.GetMessageId(), codes.InvalidArgument, "cancel request missing")
	}
	requestId := strings.TrimSpace(msg.GetRequestId())
	if requestId == "" {
		return s.sendQueryError("", envelope.GetMessageId(), codes.InvalidArgument, "cancel request must include request_id")
	}

	if cancel, ok := s.activeRequests.Load(requestId); ok {
		if fn, ok := cancel.(context.CancelFunc); ok && fn != nil {
			fn()
		}
		s.sendEventNotification(envelope.GetMessageId(), requestId, "request-cancelled", map[string]any{
			"requestId": requestId,
			"status":    "cancelled",
		})
		return nil
	}

	return s.sendEventNotification(envelope.GetMessageId(), requestId, "request-missing", map[string]any{
		"requestId": requestId,
		"status":    "not_found",
	})
}

func (s *streamSession) handleSubscribe(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.SubscribeMsg) error {
	if msg == nil {
		return s.sendSubscriptionError(envelope.GetMessageId(), "", codes.InvalidArgument, "subscription payload missing")
	}
	if s.logger != nil {
		s.logger.Info("handleSubscribe called", "kind", msg.GetKind().String(), "filter", msg.GetFilter(), "concept", msg.GetConcept())
	}

	// NON-GRAPH KINDS ARE OWNER/ADMIN-ONLY (memql#4311).
	//
	// TELEMETRY, MESSAGE and AI_STREAM carry NODE-LEVEL events: there is
	// no row, so there is no owner, so the per-row gate the graph topics
	// get at fan-out (memql#4309) has nothing to ask. ALL (`#`) is both --
	// every node-level topic AND every graph topic. The only thing these
	// subscriptions do carry is the caller, so they are decided against the
	// caller's role: here, and again for every node-level event, by the role
	// the stream has when it arrives (handleBusEvent).
	//
	// Refused as a DEVELOPER ERROR, not as a security event: a
	// subscription-error notification carrying the PermissionDenied code
	// and a reason, plus a log line and no audit row. Deliberately not a
	// returned gRPC error -- that would tear down the whole stream, so a
	// client that asked for one thing it may not have would lose every
	// other request in flight on the same connection.
	//
	// An ALL subscription an admin does hold still passes each graph event
	// through row admission at fan-out: the topic-prefix check there keys
	// on the EVENT, not on the subscription's kind, so `#` cannot be used
	// to reach rows a GRAPH_EVENTS subscription would have been denied.
	//
	// RESOLVED with ensureAccess, not currentAccess. handleMessage does NOT
	// resolve the identity before dispatching, so a stream whose FIRST
	// message is a Subscribe has no access context yet -- and reading the
	// unresolved value would refuse a legitimate owner or admin for the
	// order they happened to send their messages in. ensureAccess is what
	// every other role gate on this stream calls (the identity-admin and
	// node-maintenance handlers both do), it caches what it resolved for
	// the stream, and it is safe HERE because this runs on the request path.
	// The fan-out gate deliberately does the opposite: handleBusEvent runs
	// on the event pump, where a resolve would put a database round trip
	// and a lock acquisition on the delivery path of every event.
	// RESOLVE THE ACTOR FOR EVERY KIND, not just the non-graph ones (epic
	// memql#4541). It was resolved inside the branch below, which was
	// enough while the only thing needing it here was the owner/admin check.
	//
	// It is not enough now. handleBusEvent admits each delivered graph event
	// with currentAccess(), which returns the CACHED actor and deliberately
	// does not resolve -- a resolve on the event pump would put a lock and a
	// database round trip on the delivery path of every event. So a stream
	// whose first message is a GRAPH_EVENTS subscribe reached fan-out with a
	// nil actor, and rowAuthzAdmits treats nil as an empty actor: for a
	// concept that declares no tier, that ADMITS.
	//
	// For an authenticated caller that is the standing undeclared behaviour
	// and fails toward fewer rows on the declared tiers. For an ANONYMOUS
	// caller it fails the other way -- it is precisely the "undeclared
	// refuses anonymous" rule, bypassed on the live path, which would have
	// made the subscription looser than the read it is supposed to mirror.
	//
	// Resolving here is cheap and correct: this is the request path, the
	// result is cached for the stream, and for an anonymous stream
	// ensureAccess returns the interceptor's actor without touching the
	// database at all.
	access := s.ensureAccess(s.stream.Context())

	if msg.GetKind() != memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS {
		if !isOwnerOrAdmin(access) {
			return s.sendSubscriptionError(envelope.GetMessageId(), strings.TrimSpace(msg.GetSubscriptionId()), codes.PermissionDenied,
				fmt.Sprintf(
					"%s: subscription kind %s carries node-level events with no row owner to authorize against, so it is restricted to the owner and admin roles (memql#4311). Use SUBSCRIPTION_KIND_GRAPH_EVENTS, which is authorized per row at delivery.",
					codes.PermissionDenied.String(), msg.GetKind().String()),
				"kind", msg.GetKind().String())
		}
	}

	// Compose the bus topic pattern(s) SERVER-SIDE (#2460). Graph
	// subscriptions are structured (concept + actions); every other kind
	// uses the legacy free-text filter. A malformed request is rejected
	// loudly rather than silently subscribing to nothing.
	patterns, err := composeSubscriptionPatterns(msg)
	if err != nil {
		return s.sendSubscriptionError(envelope.GetMessageId(), strings.TrimSpace(msg.GetSubscriptionId()), codes.InvalidArgument,
			err.Error(), "kind", msg.GetKind().String())
	}

	subscriptionId := strings.TrimSpace(msg.GetSubscriptionId())
	if subscriptionId == "" {
		subscriptionId = id.NewShortId()
	}

	// Store the subscription info for matching.
	info := &subscriptionInfo{
		kind:     msg.GetKind(),
		patterns: patterns,
		idOnly:   msg.GetConfig().GetFields()["idOnly"].GetBoolValue(),
	}
	s.subscriptions.Store(subscriptionId, info)

	// Register every composed pattern with the event bus. A graph
	// subscription can carry several disjoint patterns (one per CDC
	// action); each registers its own bus subscription funnelling into the
	// shared eventChan, and the combined unsubscribe tears them all down.
	if s.service.eventBus != nil {
		unsubFns := make([]func(), 0, len(patterns))
		forward := func(event events.Event) {
			select {
			case s.eventChan <- event:
			default:
				// Channel full: drop the event AND mark the stream gapped
				// (memql#4536). The drop itself is correct -- a slow consumer
				// must not block the engine's write path -- but until this
				// flag existed it was invisible to the only party that could
				// act on it. The next notification to reach the wire carries
				// gap_before=true, and a client's answer to that is to
				// re-seed.
				//
				// Set from the BUS's goroutine, consumed from the send path:
				// an atomic, deliberately, so the drop stays lock-free.
				s.eventGapped.Store(true)
				if s.logger != nil {
					s.logger.Warn("event channel full, dropping event",
						"subscription_id", subscriptionId,
						"topic", event.Topic,
					)
				}
			}
		}
		for _, pattern := range patterns {
			unsubFns = append(unsubFns, s.service.eventBus.Subscribe(pattern, forward))
		}
		s.unsubscribers.Store(subscriptionId, func() {
			for _, fn := range unsubFns {
				if fn != nil {
					fn()
				}
			}
		})

		if s.logger != nil {
			s.logger.Info("subscription registered with event bus",
				"subscription_id", subscriptionId,
				"patterns", patterns,
				"kind", msg.GetKind().String(),
			)
		}
	}

	// structpb only encodes []any (not []string), so widen for the ack.
	patternsAny := make([]any, len(patterns))
	for i, p := range patterns {
		patternsAny[i] = p
	}
	responsePayload := map[string]any{
		"status":           "subscribed",
		"subscriptionId":   subscriptionId,
		"subscriptionKind": msg.GetKind().String(),
		"patterns":         patternsAny,
	}

	return s.sendEventNotification(envelope.GetMessageId(), subscriptionId, "subscription-created", responsePayload)
}

// graphConceptPattern validates the client-supplied concept TYPE id on a
// structured graph subscription: a version-prefixed, colon-delimited type
// string carrying no dots / whitespace / wildcards (any of which would
// corrupt the composed graph.node.<action>.<concept> topic). Empty concept
// (all concepts) is handled by the caller and never reaches here.
// The domain segment admits `/` since memql#3898: a namespace is a directory
// PATH, so a concept declared in a subdirectory is `v1:accounts/billing:widget`.
// The arity is unchanged (version:domain:entity) -- the path lives inside the
// domain segment precisely so it stays that way. A slash is still refused
// everywhere the comment above says it must be: it appears in no topic
// grammar, and dots / whitespace / wildcards remain rejected.
var graphConceptPattern = regexp.MustCompile(`^v[0-9]+:[a-z0-9/]+:[a-zA-Z0-9_:]+$`)

// composeSubscriptionPatterns turns a SubscribeMsg into the bus topic
// pattern(s) the server registers, enforcing the #2460 wire contract:
//
//   - SUBSCRIPTION_KIND_GRAPH_EVENTS is STRUCTURED. The topic is composed
//     from `concept` + `actions`; a non-empty legacy `filter` is rejected
//     loudly (the topic grammar must not appear on the client wire).
//   - Every other kind keeps the legacy free-text `filter`. Supplying the
//     structured `concept`/`actions` on a non-graph kind is rejected.
func composeSubscriptionPatterns(msg *memqlv1.SubscribeMsg) ([]string, error) {
	kind := msg.GetKind()
	concept := strings.TrimSpace(msg.GetConcept())
	actions := msg.GetActions()

	if kind == memqlv1.SubscriptionKind_SUBSCRIPTION_KIND_GRAPH_EVENTS {
		if strings.TrimSpace(msg.GetFilter()) != "" {
			return nil, fmt.Errorf("graph subscriptions are structured (concept + actions); the free-text `filter` field is not accepted for SUBSCRIPTION_KIND_GRAPH_EVENTS (#2460)")
		}
		if concept != "" && !graphConceptPattern.MatchString(concept) {
			return nil, fmt.Errorf("invalid graph subscription concept %q: must be a canonical concept type id (e.g. \"v1:identity:account\") with no dots or wildcards", concept)
		}
		verbs := make([]string, 0, len(actions))
		for _, a := range actions {
			verb, ok := events.GraphNodeActionVerb(a)
			if !ok {
				return nil, fmt.Errorf("invalid graph subscription action %q: use GRAPH_NODE_ACTION_{CREATED,UPDATED,DELETED} (an empty actions list means all actions)", a.String())
			}
			verbs = append(verbs, verb)
		}
		return events.GraphSubscriptionPatterns(concept, verbs), nil
	}

	// Non-graph kinds: the structured fields do not apply.
	if concept != "" || len(actions) > 0 {
		return nil, fmt.Errorf("the structured `concept`/`actions` fields are only valid for SUBSCRIPTION_KIND_GRAPH_EVENTS, not %s", kind.String())
	}
	return []string{events.TopicPatternFromSubscriptionKind(kind, msg.GetFilter())}, nil
}

func (s *streamSession) handleUnsubscribe(envelope *memqlv1.MemqlClientMessage, msg *memqlv1.UnsubscribeMsg) error {
	if msg == nil {
		return s.sendSubscriptionError(envelope.GetMessageId(), "", codes.InvalidArgument, "unsubscribe payload missing")
	}
	subscriptionId := strings.TrimSpace(msg.GetSubscriptionId())
	if subscriptionId == "" {
		return s.sendSubscriptionError(envelope.GetMessageId(), "", codes.InvalidArgument, "subscription_id required")
	}

	// Call the unsubscribe function if it exists
	if unsubFn, ok := s.unsubscribers.LoadAndDelete(subscriptionId); ok {
		if fn, ok := unsubFn.(func()); ok && fn != nil {
			fn()
		}
	}

	s.subscriptions.Delete(subscriptionId)
	return s.sendEventNotification(envelope.GetMessageId(), subscriptionId, "subscription-removed", map[string]any{
		"status":         "unsubscribed",
		"subscriptionId": subscriptionId,
	})
}

// answerQueryFailure answers a request whose query failed, with the engine's
// own error on the log line beside the sentence the caller used to get.
func (s *streamSession) answerQueryFailure(requestId, correlate string, err error) error {
	// Extract structured metadata if available
	var metadata map[string]string
	var attrs []any
	if sqe, ok := err.(*structuredQueryError); ok {
		metadata = sqe.metadata
		if sqe.cause != nil {
			attrs = append(attrs, "error", sqe.cause.Error())
		}
	}
	return s.answerQueryError(requestId, correlate, status.Code(err), "", status.Convert(err).Message(), metadata, attrs...)
}

// sendQueryError answers one request with a QueryError; message is the
// diagnosis, logged under the reference the caller is sent (answerQueryError).
func (s *streamSession) sendQueryError(requestId, correlate string, code codes.Code, message string) error {
	return s.sendQueryErrorWithMetadata(requestId, correlate, code, message, nil)
}

// sendQueryErrorWithMetadata is sendQueryError with metadata: its "code"
// stays public, every other entry is logged (answerQueryError).
func (s *streamSession) sendQueryErrorWithMetadata(requestId, correlate string, code codes.Code, message string, metadata map[string]string) error {
	if message == "" {
		message = code.String()
	}
	return s.answerQueryError(requestId, correlate, code, "", message, metadata)
}

func (s *streamSession) sendEventNotification(correlate, subscriptionId, eventType string, payload map[string]any) error {
	now := timestamppb.Now()
	if payload == nil {
		payload = make(map[string]any)
	}
	if strings.TrimSpace(eventType) != "" {
		payload["eventType"] = eventType
	}
	structPayload, _ := structpb.NewStruct(payload)
	event := &memqlv1.EventNotification{
		SubscriptionId: subscriptionId,
		Kind:           memqlv1.EventKind_EVENT_KIND_MESSAGE,
		Ts:             now,
		Payload:        structPayload,
	}
	return s.sendServerMessage(correlate, &memqlv1.MemqlServerMessage{
		Payload: &memqlv1.MemqlServerMessage_Event{
			Event: event,
		},
	})
}

// sendServerMessage writes a MemqlServerMessage to the stream. Callers
// construct the message with the Payload oneof variant already set; the
// function stamps a fresh MessageId and the caller-supplied CorrelateTo
// and hands it to stream.Send. The Go compiler enforces that Payload is
// a valid oneof variant (the generated isMemqlServerMessage_Payload
// interface), so there is no per-type allow-list to maintain and new
// oneof variants "just work" the moment the proto is regenerated.
//
// Historical note: an earlier version of this function took `any` and
// ran a hand-maintained type switch on the payload, falling through to
// `default: return nil` for unlisted types. Adding a new oneof variant
// to the proto without also adding it to the switch silently dropped
// every send on that type, surfacing as mysterious 30-second frontend
// timeouts. Passing the full message eliminates that footgun by
// leaning on the Go type system.
func (s *streamSession) sendServerMessage(correlate string, msg *memqlv1.MemqlServerMessage) error {
	if msg == nil {
		return nil
	}
	// A reply that reports a failure says the fixed message and carries the
	// reference of the line that holds its words (public_error.go).
	s.publicReply(msg)
	msg.MessageId = id.NewShortId()
	msg.CorrelateTo = s.safeCorrelate(correlate)

	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	s.stampEventContinuityLocked(msg)

	// Measured AFTER stamping, so the size is what would go on the wire: the
	// ids and, for an event, its sequence number are part of the message the
	// receiver's limit applies to. A message over the limit is never given to
	// the stream. grpc-go answers an oversize send by finishing the RPC with
	// ResourceExhausted, which closes the stream for every request on it, so
	// the refusal has to be made here, where the caller can still fail just
	// the one request (sendQueryResult) or drop just the one event.
	if size := proto.Size(msg); size > grpclimits.MaxMessageBytes {
		if msg.GetEvent() != nil {
			// The event never reached the wire, so it gives back the number
			// it was stamped with (seq counts notifications ON the wire, and
			// a number spent on one that never left would be a gap the
			// client cannot tell from a real loss), and the next
			// notification says that something was missed.
			s.eventSeq.Add(^uint64(0))
			s.eventGapped.Store(true)
		}
		return &messageTooLargeError{size: size, limit: grpclimits.MaxMessageBytes}
	}
	return s.stream.Send(msg)
}

// stampEventContinuityLocked numbers an outgoing EventNotification with this
// stream's sequence and flags a preceding drop (memql#4536). CALLED WITH
// sendMu HELD, by every path that writes to the stream.
//
// Assigning inside the send lock is what makes the contract true: seq order
// IS wire order. Stamping at the call site instead would let two goroutines
// take 5 and 6 and then send 6 first, which a client cannot tell apart from a
// dropped delivery -- so it would manufacture the exact false alarm this
// field exists to make trustworthy.
//
// EVERY EventNotification is numbered, control acks included. The contract a
// client gets is "each notification on this stream is the previous one's
// number plus one", which is checkable without the client having to know
// which notifications are subscription deliveries and which are replies.
//
// A notification that arrived from another node is stamped here too, and
// re-stamping it is correct rather than lossy: seq is a property of the
// SOCKET THE CLIENT HOLDS, so the only counter that can answer "did I miss
// anything" is this one.
func (s *streamSession) stampEventContinuityLocked(msg *memqlv1.MemqlServerMessage) {
	ev := msg.GetEvent()
	if ev == nil {
		return
	}
	ev.Seq = s.eventSeq.Add(1)
	// Swap rather than Load: the FIRST notification after a drop carries the
	// flag and the ones after it do not, which is what makes gap_before mean
	// "since the previous delivered notification" rather than "this stream
	// has dropped something at some point".
	if s.eventGapped.Swap(false) {
		ev.GapBefore = true
	}
}

func (s *streamSession) normalizeRequestId(envelope *memqlv1.MemqlClientMessage, requestId string) string {
	requestId = strings.TrimSpace(requestId)
	if requestId != "" {
		return requestId
	}
	if envelope != nil {
		if trimmed := strings.TrimSpace(envelope.GetMessageId()); trimmed != "" {
			return trimmed
		}
	}
	return id.NewShortId()
}

func (s *streamSession) safeCorrelate(messageId string) string {
	if trimmed := strings.TrimSpace(messageId); trimmed != "" {
		return trimmed
	}
	return ""
}

func (s *streamSession) shutdown() {
	// Signal the event forwarding goroutine to stop
	close(s.closeChan)

	// Cancel all active requests
	s.activeRequests.Range(func(key, value any) bool {
		if cancel, ok := value.(context.CancelFunc); ok && cancel != nil {
			cancel()
		}
		return true
	})

	// Unsubscribe all subscriptions from the event bus
	s.unsubscribers.Range(func(key, value any) bool {
		if fn, ok := value.(func()); ok && fn != nil {
			fn()
		}
		return true
	})
}

// classifyEngineError chooses the public status from the original error.
// WrapError can infer diagnostic hints from text, so it runs after classification.
func classifyEngineError(err error) (codes.Code, error) {
	var declared *memqlengine.StructuredError
	if errors.As(err, &declared) && declared != nil {
		switch declared.Code {
		case memqlengine.ErrorCodeInvalidArgument, memqlengine.ErrorCodeValidationFailed,
			memqlengine.ErrorCodeMissingRequiredFields, memqlengine.ErrorCodeInvalidFieldType:
			return codes.InvalidArgument, declared
		}
	}

	code := codes.Internal
	switch {
	case errors.Is(err, memqlengine.ErrInvalidArgument),
		errors.Is(err, memqlengine.ErrInvalidQuerySyntax),
		errors.Is(err, memqlengine.ErrEmptyQuery):
		code = codes.InvalidArgument
	case errors.Is(err, memqlengine.ErrEngineNotInitialized):
		code = codes.FailedPrecondition
	}
	return code, memqlengine.WrapError(err)
}

// callerGoneCode reports whether the caller's own context has ended -- its
// stream closed, or the deadline it set passed -- and the gRPC code that says
// which. It reads the CALLER's context, never the error text: an engine-side
// cancellation the caller did not cause (a query timeout of the engine's own,
// a shutdown) surfaces as the same "context canceled" string while ctx is
// still live, and that one stays an Internal error (callerGoneCode's test,
// server_caller_gone_test.go).
func callerGoneCode(ctx context.Context) (codes.Code, bool) {
	if ctx == nil || ctx.Err() == nil {
		return codes.OK, false
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return codes.DeadlineExceeded, true
	}
	return codes.Canceled, true
}

func buildEngineErrorMessage(err error) string {
	const maxRunes = 512
	base := "MemQL engine failed to execute query."
	if err == nil {
		return base
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if msg == "" {
		return base
	}
	runes := []rune(msg)
	if len(runes) > maxRunes {
		msg = string(runes[:maxRunes]) + "…"
	}
	return fmt.Sprintf("%s Details: %s", base, msg)
}
