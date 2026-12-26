package app

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/events"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/component/server"
)

// nodeTokenRevocationResolver bridges the node package's
// NodeTokenRevocationResolver port to a live *identity.Store. It lives in the
// app layer so the node package stays free of any identity-store dependency:
// node sits below identity in the dependency graph, and this bridge connects
// them at wire time.
//
// "Not found" is treated as not-revoked: a token minted out of band has no row
// to look up, but its JWT signature is still valid. Only an explicit row state
// (Active == false, an operator's revoke) stops it.
type nodeTokenRevocationResolver struct {
	Store *identity.Store
}

// IsNodeTokenRevoked implements node.NodeTokenRevocationResolver. It looks up
// the v1:identity:identity[node_token] row by (nodeType, nodeId) and returns
// true when the row exists AND Active == false (operator-revoked). Lookup
// failures surface as errors so the interceptor logs and rejects rather than
// silently admitting traffic on a partial check.
func (r *nodeTokenRevocationResolver) IsNodeTokenRevoked(ctx context.Context, nodeType, nodeId string) (bool, error) {
	if r == nil || r.Store == nil {
		return false, errors.New("this node has no engine to read the token's row with")
	}
	row, err := r.Store.LookupNodeTokenIdentityByBinding(ctx, identity.NodeTokenBinding{
		NodeType: nodeType,
		NodeId:   nodeId,
	})
	if err != nil {
		return false, err
	}
	if row == nil {
		// No persisted row: a token minted out of band, or a single node in
		// development. Treat as not-revoked; the JWT signature is still the
		// authority.
		return false, nil
	}
	return !row.Active, nil
}

// nodeTokens is what this node checks another node's token with: its verifier, or on the
// sign-in node the keys it signs with. Nil on a node that has neither, whose port for
// other nodes then refuses every stream.
func (a *App) nodeTokens() node.BearerVerifier {
	switch {
	case a.identityVerifier != nil:
		return a.identityVerifier
	case a.identityService != nil:
		return ownTokens{issuer: a.identityService.Issuer()}
	}
	return nil
}

// ownTokens checks the tokens that the sign-in node signed, with its own keys. It refuses an
// assistant's as the verifier of the other nodes does.
type ownTokens struct{ issuer *identity.JWTIssuer }

func (o ownTokens) VerifyBearer(_ context.Context, token string) (*verifier.VerifiedClaims, error) {
	claims, err := o.issuer.VerifyAccessToken(token, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(claims.Class) == identity.ClassAssistant {
		return nil, fmt.Errorf("a token of class %q is not accepted here (person %s, session %s): %w",
			claims.Class, claims.Subject, claims.SessionId, identity.ErrNotAPersonsSession)
	}
	return &verifier.VerifiedClaims{UserId: claims.Subject, Class: claims.Class, NodeId: claims.NodeId, NodeType: claims.NodeType, Source: verifier.SourceJWT}, nil
}

// cluster wires the distributed node components through the node type's
// bootstrap strategy. Run emits the system.startup event with the
// infrastructure metadata automations read once every dependency is ready.
func (a *App) cluster() {
	// The integration-executor audit runs HERE because this is the last phase
	// every Build calls, and the first point at which every integration has
	// registered. Anything earlier would report registered integrations as
	// missing.
	//
	// Fatal on the decidable half only: a builtin naming a capability its
	// PRESENT integration does not offer is a typo in every build. An absent
	// provider is a warning the engine emits itself; see
	// component/memql/integration_executor_audit.go for why the split is
	// where it is.
	if a.engine != nil {
		if err := a.engine.AuditIntegrationExecutors(); err != nil {
			a.fatal("integration executor audit refused boot", "error", err)
		}
	}

	nodeIdentity := node.NewIdentity(a.Version)

	// Self-bootstrap a node-class JWT when MEMQL_NODE_TOKEN is empty but the
	// operator opted into self-bootstrap through MEMQL_NODE_BOOTSTRAP_TOKEN and
	// MEMQL_IDENTITY_VERIFIER_BASE_URL (component/node/bootstrap_token.go).
	// A no-op when MEMQL_NODE_TOKEN was provisioned out of band, and on the
	// sign-in node, which issues node tokens. A failure is logged and the
	// start-up proceeds rather than blocking the instance.
	if err := nodeIdentity.EnsureBearerToken(context.Background(), a.Logger); err != nil {
		if a.Logger != nil {
			a.Logger.Warn("node bootstrap failed; proceeding with empty BearerToken (every NodeService.Stream call will fail with 'authorization header missing' until MEMQL_NODE_TOKEN is set out-of-band or the bootstrap path is fixed)",
				"error", err.Error(),
				"node_type", nodeIdentity.Type,
				"node_id", nodeIdentity.ID,
			)
		}
	}

	// Database peer discovery: query v1:cluster:node for an existing healthy
	// peer to connect to. If one is found, identity.ParentAddress is set so the
	// ParentConnector dials it. The first node of a fresh instance finds
	// nothing and becomes the mesh root.
	bootCtx := node.BootstrapContext{
		Identity: nodeIdentity,
		Logger:   a.Logger,
		EventBus: a.eventBus,
		Engine:   a.engine,
		Version:  a.Version,
		Wiring:   a.busWiring,
	}
	// Only mesh node types participate in the peer mesh. The sign-in node has
	// no node token, so it must NOT discover and dial a parent: the
	// ParentConnector would dial tokenless and fill the target's log with
	// "node auth: token extraction failed" on every retry.
	if node.ValidNodeTypes[nodeIdentity.Type] {
		node.DiscoverPeerAddress(bootCtx)
	}

	bootstrap := node.BootstrapFor(nodeIdentity.Type)
	nodeDeps, err := bootstrap.NodeDependencies(bootCtx)
	if err != nil {
		a.fatal("failed to create node dependencies", "error", err)
	}
	a.Dependencies = append(a.Dependencies, nodeDeps...)

	var peerMgr *node.PeerManager
	var nodeServer *node.NodeServer
	var eventBridge *node.EventBridge
	for _, dep := range nodeDeps {
		switch d := dep.(type) {
		case *node.PeerManager:
			peerMgr = d
		case *node.NodeServer:
			nodeServer = d
		case *node.EventBridge:
			eventBridge = d
		}
	}

	// Install the class="node" JWT enforcement interceptor on
	// NodeService.Stream, with the revocation gate that rides alongside, on
	// every node (nodeTokens).
	// NodeService.Stream rejects every bearer that is not of the node class,
	// and every stream opened by a node whose v1:identity:identity[node_token]
	// row is Active == false (an operator revoked it). The revocation check
	// short-circuits to a 5s in-process cache, so a healthy peer pinging every
	// ~30s costs at most one database read per cache window.
	if nodeServer != nil {
		rows := &nodeTokenRevocationResolver{}
		if a.engine != nil {
			rows.Store = &identity.Store{Engine: a.engine, Logger: a.Logger}
		}
		nodeServer.SetAuthInterceptor(node.NodeClassStreamInterceptorWithRevocation(a.nodeTokens(), &node.NodeRevocationCheck{Resolver: rows}, a.Logger))
	}

	// The API node opens one outbound NodeService stream to each dialable peer
	// (accepting inbound streams only gives a server-side send handle).
	// MEMQL_WORKER_PEERS seeds cover the first start, before v1:cluster:node
	// is populated; database discovery (an engine query and an event
	// subscription) takes over once the instance has registered its nodes.
	if peerMgr != nil && nodeIdentity.Type == node.NodeTypeBFF {
		if dialer := node.NewWorkerDialer(
			nodeIdentity,
			peerMgr,
			a.engine,
			a.eventBus,
			a.workerPeerSeedsFromEnv(),
			a.Logger,
		); dialer != nil {
			a.Dependencies = append(a.Dependencies, dialer)
		}
	}

	// Store the node identity for the start-up event.
	a.nodeIdentity = nodeIdentity

	// Capture this node's lifecycle state machine (Starting, Ready, Draining,
	// Stopped) and bridge it to the readiness surface: the moment the node
	// enters Draining (or the terminal Stopped) the readiness probe (/healthz,
	// /readyz) flips to 503 so the orchestrator and the load balancer de-route
	// it, while /livez stays 200 (readiness is not liveness). The observer
	// fires only on an actual transition. The advertised gossip health rides
	// the heartbeats, so peers route around a Draining node at once rather
	// than after a missed heartbeat. node sits below component/server in the
	// import graph, so the bridge is wired here.
	if peerMgr != nil {
		a.nodeLifecycle = peerMgr.Lifecycle()
		selfStatus := a.wireNodeSelfStatus(nodeIdentity, a.nodeLifecycle)
		// What this node hears, on its own row: the mesh report, refreshed by
		// the heartbeat above.
		if selfStatus != nil && eventBridge != nil {
			selfStatus.SetMeshReporter(eventBridge.MeshReport)
		}
		a.nodeLifecycle.SetObserver(func(_, newState node.LifecycleState) {
			if newState == node.LifecycleDraining || newState == node.LifecycleStopped {
				server.SetDraining(true)
			}
			a.Logger.Info("node lifecycle transition",
				"node_id", nodeIdentity.ID,
				"state", newState.String(),
			)
			selfStatus.SyncLifecycle()
		})

		// The operator maintenance trigger: bring up the operator-drain
		// channel Run's wait path selects on, and wire the owner/admin-gated
		// NodeMaintenanceMsg handler to it. A drain request funnels into the
		// SAME drain sequence SIGTERM uses. Only on mesh nodes with a
		// lifecycle; elsewhere the handler reports itself unavailable. A
		// NodeMaintenanceMsg targets the node that receives it: operators
		// address a specific node directly, one replica at a time.
		a.opDrain = make(chan struct{})
		if a.grpcServer != nil {
			a.grpcServer.SetNodeMaintenanceHandler(&appNodeMaintenanceHandler{app: a})
		}

		// Active topology reconciliation. API nodes start the loop; a
		// Postgres advisory lock elects ONE instance-wide leader, so two
		// replicas never retire the same node twice. It retires nodes whose
		// deployment is superseded, failed or rolled back, and directly
		// discoverable roles absent from the live mesh past a grace period.
		// The heartbeat prune stays as the backstop; both write the same
		// idempotent terminal health="stopped".
		//
		// The leader lock is session-scoped and held for the loop's lifetime,
		// so it rides the DIRECT (non-pooled) endpoint: a transaction-mode
		// pooler would recycle the backend out from under the held lock.
		if a.engine != nil {
			if reconciler := node.NewTopologyReconciler(
				nodeIdentity, peerMgr, a.engine, a.directDBGetter(), a.Logger,
			); reconciler != nil {
				a.Dependencies = append(a.Dependencies, reconciler)
			}
		}
	}

	// Expose the node identity in /healthz so load balancers can route by type.
	server.SetNodeIdentity(
		nodeIdentity.ID,
		string(nodeIdentity.Type),
		nodeIdentity.Flavor,
		os.Getenv("MEMQL_GRPC_ADDRESS"),
	)

	a.Logger.Info("cluster node initialized",
		"node_id", nodeIdentity.ID,
		"node_type", string(nodeIdentity.Type),
		"node_address", nodeIdentity.Address,
		"parent_address", nodeIdentity.ParentAddress,
		"bootstrap", bootstrap.Description(),
	)
}

// MarkNodeReady flips this node's lifecycle from Starting to Ready, advertised
// on the next gossip heartbeat and consulted by the readiness handler. Run
// calls it once every dependency has reported ready, before
// EmitSystemStartup. A no-op on a node with no lifecycle. Idempotent.
func (a *App) MarkNodeReady() {
	if a.nodeLifecycle == nil {
		return
	}
	if err := a.nodeLifecycle.MarkReady(); err != nil {
		// A node already past Ready (a drain raced the start-up) is fine:
		// don't regress it. Log and move on.
		a.Logger.Warn("node lifecycle: could not mark ready", "error", err)
		return
	}
	a.Logger.Info("node marked ready", "node_id", a.nodeIdentity.ID)
}

// BeginNodeDrain flips this node's lifecycle to Draining, which a graceful
// SIGTERM drain and the operator trigger both drive. Run orchestrates the
// drain itself (finish in-flight work within a grace period, then
// MarkNodeStopped and the dependency Stop sweep). Draining is advertised in
// gossip, so peers route around at once, and flips readiness to 503 through
// the lifecycle observer, while /livez stays 200. A no-op on a node with no
// lifecycle.
func (a *App) BeginNodeDrain() {
	if a.nodeLifecycle == nil {
		return
	}
	if err := a.nodeLifecycle.MarkDraining(); err != nil {
		a.Logger.Warn("node lifecycle: could not mark draining", "error", err)
	}
}

// MarkNodeStopped flips this node's lifecycle to the terminal Stopped state,
// advertised as STOPPED in gossip. Run calls it at the END of the graceful
// drain, after in-flight work has finished (or the grace deadline fired) and
// immediately before the dependency Stop sweep, and before the database pools
// close, so the node leaves the mesh cleanly Stopped rather than vanishing
// mid-Draining. A no-op on a node with no lifecycle.
func (a *App) MarkNodeStopped() {
	if a.nodeLifecycle == nil {
		return
	}
	if err := a.nodeLifecycle.MarkStopped(); err != nil {
		a.Logger.Warn("node lifecycle: could not mark stopped", "error", err)
	}
}

// RequestOperatorDrain is the on-demand operator entry into the graceful
// drain: the same drain triggered two ways, automatically on deploy (SIGTERM)
// and by an operator command. An owner or admin's NodeMaintenanceMsg lands in
// the handler, which calls this. It closes the opDrain channel exactly once;
// Run's wait path selects on that channel beside the OS shutdown signal, so
// the operator trigger runs the IDENTICAL drain sequence: BeginNodeDrain, the
// drain delay, the in-flight wait bounded by MEMQL_SHUTDOWN_GRACE_PERIOD,
// MarkNodeStopped, and the dependency Stop sweep. There is no separate drain
// path.
//
// Idempotent: a second call, or a SIGTERM that races it, is a no-op because
// the drain is already under way. It returns true if THIS call started the
// drain. A nil opDrain (a node with no lifecycle) returns false: such a node
// has no operator drain entry, and the handler reports it as unavailable
// rather than pretending to drain.
func (a *App) RequestOperatorDrain(reason string) bool {
	if a == nil || a.opDrain == nil {
		return false
	}
	initiated := false
	a.opDrainOnce.Do(func() {
		if reason == "" {
			reason = "operator maintenance"
		}
		a.opDrainReason.Store(reason)
		a.Logger.Warn("operator maintenance drain requested",
			"reason", reason,
			"node_id", a.operatorNodeID(),
		)
		close(a.opDrain)
		initiated = true
	})
	return initiated
}

// OperatorDrainSignal returns the channel Run's wait path selects on (closed
// by RequestOperatorDrain). Nil on a node with no operator entry, in which
// case Run waits on the OS signal only.
func (a *App) OperatorDrainSignal() <-chan struct{} {
	if a == nil {
		return nil
	}
	return a.opDrain
}

// OperatorDrainReason returns the reason the operator drain trigger recorded
// (empty if none). Used for shutdown log context.
func (a *App) OperatorDrainReason() string {
	if a == nil {
		return ""
	}
	if v, ok := a.opDrainReason.Load().(string); ok {
		return v
	}
	return ""
}

// operatorNodeID is a nil-safe helper for log context.
func (a *App) operatorNodeID() string {
	if a == nil || a.nodeIdentity == nil {
		return ""
	}
	return a.nodeIdentity.ID
}

// appNodeMaintenanceHandler bridges the grpc package's NodeMaintenanceHandler
// port to the App, so the owner/admin-gated NodeMaintenanceMsg handler can
// drive THIS node's lifecycle. It lives in app rather than in grpc so the grpc
// layer stays free of any App or node-lifecycle dependency. The handler's
// owner/admin gate is enforced in component/grpc before this is called.
type appNodeMaintenanceHandler struct {
	app *App
}

// NodeID reports the local node's id so the operator's reply confirms which
// node it drained.
func (h *appNodeMaintenanceHandler) NodeID() string {
	if h == nil {
		return ""
	}
	return h.app.operatorNodeID()
}

// CurrentState reports the node's current lifecycle state (lowercase:
// starting, ready, draining, stopped) so the reply echoes it.
func (h *appNodeMaintenanceHandler) CurrentState() string {
	if h == nil || h.app == nil || h.app.nodeLifecycle == nil {
		return "unknown"
	}
	return h.app.nodeLifecycle.State().String()
}

// BeginDrain runs the operator-initiated drain by funneling into the SAME
// sequence SIGTERM uses (RequestOperatorDrain). It returns whether THIS call
// started it (false means a drain is already under way, which the handler
// reports as already draining rather than as an error).
func (h *appNodeMaintenanceHandler) BeginDrain(reason string) bool {
	if h == nil || h.app == nil {
		return false
	}
	return h.app.RequestOperatorDrain(reason)
}

// EmitSystemStartup publishes the system.startup event with the
// infrastructure metadata the start-up automations read. Run calls it after
// every dependency has started.
func (a *App) EmitSystemStartup() {
	if a.eventBus == nil || a.nodeIdentity == nil {
		return
	}

	nodePayload := map[string]any{
		"id":      a.nodeIdentity.ID,
		"type":    string(a.nodeIdentity.Type),
		"address": a.nodeIdentity.Address,
		"version": a.Version,
		"labels":  a.nodeIdentity.Labels,
	}
	if a.nodeIdentity.Flavor != "" {
		nodePayload["flavor"] = a.nodeIdentity.Flavor
	}
	payload := map[string]any{
		"node": nodePayload,
	}

	// Parse the database's location from the DSN, then ASK THE DATABASE for
	// the rest: the DSN carries where the database is; only the connection
	// carries what it IS.
	if dbInfo := parseDatabaseInfo(); dbInfo != nil {
		a.addDatabaseServerFacts(dbInfo)
		payload["database"] = dbInfo
	}

	// The identity provider's non-secret fields.
	if idpInfo := parseIdentityProviderInfo(); idpInfo != nil {
		payload["identityProvider"] = idpInfo
	}

	// The instance's own domain, for the self-account seed. MEMQL_DOMAIN is
	// the ONE domain input; the seed uses it to prepopulate
	// `v1:accounts:account:self.domain`, the only field of the owner's own
	// company a start-up can honestly fill. Forwarded here because a DSL body
	// has no environment access: the start-up payload is the seam every other
	// start-up fact travels on.
	//
	// Empty when unset, and the automation coalesces: an instance with no
	// MEMQL_DOMAIN gets a company row with no domain, which is true, rather
	// than a localhost placeholder somebody has to notice and delete.
	payload["domain"] = strings.TrimSpace(os.Getenv("MEMQL_DOMAIN"))

	payload["region"] = firstNonEmptyStr(os.Getenv("MEMQL_REGION"), "local")

	// The deploy provider, so the cluster bootstrap can stamp it on the
	// v1:cluster:cluster row.
	payload["provider"] = deployProvider()

	// The deployment id, so registerNode can stamp it (with the provider and
	// region on this payload) on the v1:cluster:node row, tying every node to
	// the deployment that created it. The rollout injects MEMQL_DEPLOYMENT_ID
	// per deploy. It falls back to "local" in development, so the node row
	// always carries a non-empty deploymentId (one logical local deployment).
	payload["deploymentId"] = firstNonEmptyStr(os.Getenv("MEMQL_DEPLOYMENT_ID"), "local")

	a.eventBus.Publish(events.Event{
		Topic:   events.TopicSystemStartup,
		Kind:    events.KindSystemStartup,
		Payload: payload,
	})

	a.Logger.Info("system.startup event emitted",
		"node_type", string(a.nodeIdentity.Type),
		"node_id", a.nodeIdentity.ID,
	)
}

// EmitSystemShutdown publishes the system.shutdown event asynchronously.
func (a *App) EmitSystemShutdown() {
	if a.nodeIdentity != nil {
		a.eventBus.Publish(a.shutdownEvent())
	}
}

// The shutdown automation stores the node's final audit event. Give its local
// handler time to commit while the database is open, including on owner drain.
func (a *App) waitForShutdownHandlers(timeout time.Duration) {
	if a.nodeIdentity == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := a.eventBus.PublishAndWait(ctx, a.shutdownEvent()); err != nil {
		a.Logger.Warn("shutdown event handlers did not finish before teardown", "error", err)
	}
}

func (a *App) shutdownEvent() events.Event {
	return events.Event{
		Topic: events.TopicSystemShutdown,
		Kind:  events.KindSystemShutdown,
		Cause: events.Cause{CorrelationId: a.shutdownID},
		Payload: map[string]any{
			"node": map[string]any{
				"id":   a.nodeIdentity.ID,
				"type": string(a.nodeIdentity.Type),
			},
		},
	}
}

// parseDatabaseInfo extracts non-secret database metadata from the DSN.
func parseDatabaseInfo() map[string]any {
	dsn := os.Getenv("MEMQL_DATABASE_DSN")
	if dsn == "" {
		return nil
	}

	u, err := url.Parse(dsn)
	if err != nil {
		return nil
	}

	info := map[string]any{
		"host":   u.Hostname(),
		"dbName": strings.TrimPrefix(u.Path, "/"),
		"engine": "postgresql",
	}
	if port, ok := databasePortFromDSN(u); ok {
		info["port"] = port
	}

	// Extract sslmode from the query parameters.
	if sslMode := u.Query().Get("sslmode"); sslMode != "" {
		info["sslMode"] = sslMode
	}

	return info
}

// defaultPostgresPort is what a DSN naming no port connects to, so it is what
// the row should record for one.
const defaultPostgresPort = 5432

// databasePortFromDSN reads the DSN's port as a NUMBER.
//
// It is a number here because no later layer could make it one.
// `createDatabase` declares `port int`; an automation step renders its
// resolved arguments back into MemQL source text, and a Go string is rendered
// QUOTED, so a string here arrives at argument validation as `port: "5432"`
// and is refused. The automation's own `port: database.port ?? 5432` cannot
// rescue it either: `??` falls through on absent or blank, and `"5432"` is
// neither. The refusal stops the whole `bootstrapCluster` run on every start.
//
// `net/url` has already refused a port that is not all digits, so the only
// value that fails to parse here is one too large to be a port. That is a DSN
// no node connected through, and it answers `false` rather than a fabricated
// 5432: an absent key leaves the mutation to stamp its own default, and
// nothing on the payload claims a reading that was never taken.
func databasePortFromDSN(u *url.URL) (int, bool) {
	raw := strings.TrimSpace(u.Port())
	if raw == "" {
		return defaultPostgresPort, true
	}
	port, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	return port, true
}

// addDatabaseServerFacts fills the fields only the live connection knows: the
// engine version and the installed extensions.
//
// BEST-EFFORT, AND SILENT ON FAILURE BY DESIGN. This runs on the start-up
// path of every node; a database that cannot answer `version()` is an
// instance with much louder problems than an unpopulated topology row, and
// failing the start-up event here would turn a cosmetic gap into an outage.
// Each field is probed independently for the same reason: an unreadable
// pg_extension must not cost the engine version.
func (a *App) addDatabaseServerFacts(info map[string]any) {
	if a == nil || info == nil {
		return
	}
	db := a.BunDB()
	if db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// `server_version` rather than `version()`: the latter is a sentence
	// ("PostgreSQL 16.4 on aarch64-...") and the field documents itself with
	// the example "16.4".
	var serverVersion string
	if err := db.NewSelect().
		ColumnExpr("current_setting('server_version')").
		Scan(ctx, &serverVersion); err != nil {
		a.Logger.Warn("cluster topology: could not read the database engine version", "error", err)
	} else if v := strings.TrimSpace(serverVersion); v != "" {
		info["engineVersion"] = v
	}

	type extRow struct {
		Name    string `bun:"name"`
		Version string `bun:"version"`
	}
	var rows []extRow
	if err := db.NewSelect().
		TableExpr("pg_extension AS e").
		ColumnExpr("e.extname AS name").
		ColumnExpr("e.extversion AS version").
		OrderExpr("e.extname").
		Scan(ctx, &rows); err != nil {
		a.Logger.Warn("cluster topology: could not read the installed extensions", "error", err)
		return
	}
	// Both shapes are written, because they answer different questions and
	// the concept declares both: `extensions` is "what is installed" (a list
	// a surface can render or search), `extensionVersions` is "at which
	// version" (a map keyed by the same names).
	names := make([]string, 0, len(rows))
	versions := make(map[string]any, len(rows))
	for _, row := range rows {
		if row.Name == "" {
			continue
		}
		names = append(names, row.Name)
		versions[row.Name] = row.Version
	}
	if len(names) > 0 {
		info["extensions"] = names
		info["extensionVersions"] = versions
	}
}

// parseIdentityProviderInfo extracts non-secret identity-service metadata for
// the v1:cluster:identityProvider row stamped on system.startup. It returns
// nil when no verifier is configured (development, no auth), so the row is
// omitted rather than half populated.
func parseIdentityProviderInfo() map[string]any {
	baseURL := strings.TrimRight(os.Getenv("MEMQL_IDENTITY_VERIFIER_BASE_URL"), "/")
	if baseURL == "" {
		// The sign-in node sets MEMQL_IDENTITY_BASE_URL instead: it does not
		// verify against a remote JWKS, it owns the keys. Fall back to that
		// so the row populates on the sign-in node too.
		baseURL = strings.TrimRight(os.Getenv("MEMQL_IDENTITY_BASE_URL"), "/")
	}
	if baseURL == "" {
		return nil
	}

	info := map[string]any{
		"name":         firstNonEmptyStr(os.Getenv("MEMQL_IDENTITY_BRAND_NAME"), "MemQL Identity"),
		"providerType": "oidc",
		"issuerUrl":    firstNonEmptyStr(os.Getenv("MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER"), baseURL),
	}
	if aud := firstNonEmptyStr(os.Getenv("MEMQL_IDENTITY_VERIFIER_AUDIENCE"), os.Getenv("MEMQL_IDENTITY_JWT_AUDIENCE")); aud != "" {
		info["acceptedAudiences"] = []string{aud}
	}
	if jwksURL := firstNonEmptyStr(os.Getenv("MEMQL_IDENTITY_VERIFIER_JWKS_URL"), os.Getenv("MEMQL_IDENTITY_JWKS_URL")); jwksURL != "" {
		info["jwksUrl"] = jwksURL
	}
	return info
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// deployProvider is the deploy target stamped on the v1:cluster:cluster row
// and the system.startup payload.
//
// MEMQL_DEPLOY_PROVIDER is the whole input, and an unset value stays EMPTY.
// Nothing is guessed in its place: `v1:cluster:cluster.provider` documents
// itself as "Empty until stamped by the deploy driver", so an unset value
// reads as "nobody said" rather than as a claim about where this node runs.
func deployProvider() string {
	return strings.TrimSpace(os.Getenv("MEMQL_DEPLOY_PROVIDER"))
}

// wireNodeSelfStatus gives every role an authoritative stored heartbeat,
// independent of gossip.
func (a *App) wireNodeSelfStatus(identity *node.Identity, lifecycle *node.NodeLifecycle) *node.SelfStatusWriter {
	writer := node.NewSelfStatusWriter(identity, lifecycle, a.engine, a.Logger)
	if writer != nil {
		a.Dependencies = append(a.Dependencies, writer)
	}
	return writer
}
