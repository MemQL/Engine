package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/authactivity"
	"github.com/MemQL/Engine/component/identity/devicecode"
	"github.com/MemQL/Engine/component/identity/enrolment"
	httpidentity "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/identity/invitation"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/pat"
	"github.com/MemQL/Engine/component/identity/recoverykey"
	"github.com/MemQL/Engine/component/identity/refresh"
	"github.com/MemQL/Engine/component/identity/web"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// identityStore is the sign-in node's access to its rows.
func (a *App) identityStore() *identity.Store {
	return &identity.Store{
		Engine: a.engine,
		Logger: a.Logger,
		// Shared passkey challenges and single-use identity gates resolve the
		// live connection on every operation, including after recovery.
		DirectDB: func() *sql.DB {
			bdb := a.directDBGetter()()
			if bdb == nil {
				return nil
			}
			return bdb.DB
		},
		GateDB: a.gateDBGetter(),
	}
}

// integrationsIdentity registers integration providers for the sign-in node
// and builds its identity service: the OAuth-style token endpoints, the
// passkey and magic-link sign-in routes, and the JWKS feed every other node
// uses to verify access tokens.
//
// The sign-in node does not run the per-node verifier middleware: it owns the
// signing keys itself rather than verifying against a remote JWKS
// (configAndAuth).
func (a *App) integrationsIdentity() {
	a.integrationsCore()

	cfg, err := identity.LoadConfigFromEnv()
	if err != nil {
		a.fatal("failed to load identity configuration", "error", err, "component", identity.ComponentName)
	}

	if !cfg.Enabled {
		a.Logger.Warn("identity service is disabled (MEMQL_IDENTITY_ENABLED=false); sign-in node started but will not serve auth")
		return
	}

	if err := cfg.Validate(); err != nil {
		a.fatal("identity configuration validation failed", "error", err, "component", identity.ComponentName)
	}

	// TWO SINKS BEHIND ONE LOGGER. Decisions and security signals land in
	// v1:identity:auditEvent; routine mechanics (refresh rotations,
	// grace-window accepts, requests authenticated by a personal access token)
	// land in v1:identity:authActivity. Both also go to the slog stream.
	//
	// Without the activity sink every mechanic falls back to the audit log,
	// which is the noise the split exists to remove, and the reuse-detection
	// lookup has nothing to key on.
	auditLogger := &identity.SlogAuditLogger{
		Logger: a.Logger,
		DB: &identity.EngineAuditSink{
			Engine: a.engine,
			Logger: a.Logger,
		},
		Activity: &identity.ActivitySink{
			Engine: a.engine,
			Logger: a.Logger,
		},
	}

	svc, err := identity.NewService(cfg, a.Logger, auditLogger)
	if err != nil {
		a.fatal("failed to construct identity service", "error", err, "component", identity.ComponentName)
	}

	store := a.identityStore()
	// The arrival seams' group placement. Built here because it is the
	// meeting point of two packages that must not import each other:
	// component/identity does not depend on integrations/, and
	// integrations/groups does not know what an invitation is.
	placer := &groupPlacer{
		groups: groups.New(placerEngine{a.engine}, func(msg string, args ...any) {
			if a.Logger != nil {
				a.Logger.Warn(msg, args...)
			}
		}),
		logger: a.Logger,
	}
	// An invitation that names a role in an account is the engine's to judge
	// and to place (component/memql/account_invitation_accept.go). Guarded on
	// a.engine because a typed nil in the interface would answer every
	// invitation with an error, where none refuses only the invitations that
	// name an account role.
	if a.engine != nil {
		placer.accounts = a.engine
	}

	// The bootstrap check shared by the magic-link issuer: the instance is
	// bootstrapped once its owner has been claimed
	// (clusterSettings.bootstrappedAt is set). Before that, the sign-in
	// routes that would mint a first user are gated, so a stranger cannot
	// claim ownership.
	bootstrapCheck := func(ctx context.Context) bool {
		return store.IsClusterBootstrapped(ctx)
	}

	// THE ONE DOOR RESOLVER FOR THIS PROCESS, installed before anything that
	// resolves a redirect URI or builds a WebAuthn relying party
	// (component/identity/frontdoor.go). Guarded on a.engine because a typed
	// nil is not a nil interface: the resolver's own nil check would read
	// false and the first sign-in to reach it would dereference a nil engine.
	if a.engine != nil {
		identity.InstallDoorResolver(identity.NewDoorResolver(a.engine))
	}

	invitations := os.Getenv("MEMQL_IDENTITY_FIRST_OWNER")
	// Only the named mail adapter is initialized here. Identity never runs
	// application routes or the general app background services. Writing
	// invitations is an adapter's choice, and so are other letters to an owner.
	var send magiclink.Delivery
	var invite magiclink.OwnerInvitationDelivery
	var letters magiclink.OwnerLetterDelivery
	if name := os.Getenv("MEMQL_IDENTITY_BROWSER_PROVIDER"); name != "" {
		provider := a.engine.IntegrationByName(name)
		adapter, ok := provider.(interface {
			BrowserSignInDelivery(*Wiring) (magiclink.Delivery, error)
		})
		if !ok {
			a.fatal("browser mail provider unavailable")
		}
		w := &Wiring{app: a, name: name}
		send, err = adapter.BrowserSignInDelivery(w)
		if inviter, ok := provider.(interface {
			OwnerInvitationDelivery(*Wiring) (magiclink.OwnerInvitationDelivery, error)
		}); ok && err == nil {
			invite, err = inviter.OwnerInvitationDelivery(w)
		}
		if writer, ok := provider.(interface {
			OwnerLetterDelivery(*Wiring) (magiclink.OwnerLetterDelivery, error)
		}); ok && err == nil {
			letters, err = writer.OwnerLetterDelivery(w)
		}
		w.done = true
		if err != nil || send == nil {
			a.fatal("browser mail provider rejected configuration")
		}
	}
	browserOrigin, signIn, err := magiclink.BrowserMailWithDelivery(cfg, send)
	if err != nil {
		a.fatal("browser email configuration rejected", "error", err)
	}

	var claim *magiclink.OwnerClaim
	var first *httpidentity.FirstOwner
	socket := os.Getenv("MEMQL_IDENTITY_SETUP_SOCKET")
	switch invitations {
	case "":
		if socket != "" {
			a.fatal("installer socket requires invitation setup")
		}
		claim, err = magiclink.OwnerClaimFromEnv(cfg)
		if err != nil {
			a.fatal("owner claim configuration rejected", "error", err)
		}
	case "invitation":
		if err := takesOwnerInvitations(cfg); err != nil {
			a.fatal("invalid first-owner invitation configuration", "error", err)
		}
		verify, err := magiclink.FirstOwnerDelivery(cfg)
		if err != nil && !errors.Is(err, magiclink.ErrNoOwnerMailbox) {
			a.fatal("invalid first-owner invitation configuration", "error", err)
		}
		handoff, err := magiclink.OwnershipDelivery(cfg, signIn, invite)
		if err != nil {
			a.fatal("invalid organization handoff configuration", "error", err)
		}
		roles, err := httpidentity.NewOwnership(a.engine, os.Getenv("MEMQL_IDENTITY_ORGANIZATION_OWNER_EMAIL"), handoff)
		if err != nil {
			a.fatal("invalid organization handoff configuration", "error", err)
		}
		first = &httpidentity.FirstOwner{Origin: cfg.ShellOrigin(), Send: verify, Ownership: roles}
	default:
		a.fatal("unknown owner setup mode")
	}
	var handOver *httpidentity.Ownership
	if first == nil && auth.PlacesDecide() && cfg.ShellOrigin() != "" {
		// Every instance hands on where places decide. This opens nothing of the first owner's setup.
		handoff, err := magiclink.OwnershipDelivery(cfg, signIn, invite)
		if errors.Is(err, magiclink.ErrNoOwnerMailbox) { // said to whoever invites
			handoff, err = func(context.Context, string, string, string) error { return magiclink.ErrNoOwnerMailbox }, nil
		}
		if err == nil {
			handOver, err = httpidentity.NewOwnership(a.engine, "", handoff)
		}
		if err != nil {
			a.fatal("handing the instance on is not configured right", "error", err)
		}
	}
	recoveryLetters, err := magiclink.RecoveryLetters(cfg, signIn, letters)
	if err != nil {
		a.fatal("the mailbox for letters to an owner is not configured right", "error", err)
	}
	// Ordinary sign-in never receives the operator's delivery credentials.
	mlIssuer := &magiclink.Issuer{
		Cfg:            cfg,
		Store:          store,
		Audit:          auditLogger,
		Logger:         a.Logger,
		IsBootstrapped: bootstrapCheck,
		// A stranger the registration mode admits gets a link only when
		// arriving places them in an account; otherwise they wait in the
		// access-request queue. The directory sign-in below asks the same.
		ArrivalPlaced: placer.arrivalPlaced,
	}
	// THE SEAMS THAT SPEND AN INVITATION, built once: the magic-link verifier
	// spends the invitation a link was issued under when it completes. One
	// literal, so every door that spends an invitation asks and places the
	// same way.
	invitationSeams := invitation.AcceptDeps{
		PlaceInGroups:     placer.placeInvitedUser,
		JoinsOrganization: placer.invitationJoinsOrganization,
		// The account an invitation names, asked about before the user row
		// and placed after the accepted stamp, ahead of the groups.
		AccountAcceptable: placer.accountInvitationAcceptable,
		PlaceInAccount:    placer.placeInAccount,
	}
	// The page that an invitation's link opens accepts it by the same rules. Whoever has
	// the link has not shown that the address is theirs, so nothing places them by it.
	invitationPage := &invitation.Page{AcceptDeps: invitationSeams, Cfg: cfg, AccountName: a.engine.AccountInvitationAccountName, Roles: a.engine.RolesOfInvitation}
	invitationPage.Store, invitationPage.Enrolments = store, &enrolment.Store{Engine: a.engine, Logger: a.Logger}
	invitationPage.PlaceInGroups = placer.placeInvitedGroups
	mlVerifier := &magiclink.Verifier{
		// A magic-link first sign-in is VERIFIED by the flow: the link was
		// sent to the address and the person holding it just followed it.
		OnUserProvisioned: placer.placeFirstSignIn,
		Invitation:        invitationSeams,
		Cfg:               cfg,
		Store:             store,
		Audit:             auditLogger,
		Logger:            a.Logger,
	}
	rotator := &refresh.Rotator{
		Cfg:      cfg,
		Store:    store,
		Issuer:   svc.Issuer(),
		Accounts: a.accountChoices,
		Doors:    identity.Doors(),
		Audit:    auditLogger,
		Logger:   a.Logger,
	}
	// Anti-abuse middleware in front of POST /auth/magic-link: a per-IP rate
	// limit, MX-record validation and risk scoring. Each rejection emits an
	// audit event with action=magic_link_blocked and a failureReason naming
	// the defense.
	rateLimit := cfg.RateLimitPerIPPerHour
	if rateLimit <= 0 {
		rateLimit = identity.DefaultRateLimitPerIPPerHour
	}
	threshold := cfg.RiskThreshold
	if threshold <= 0 {
		threshold = identity.DefaultRiskThreshold
	}
	abuseMW := &abuse.Middleware{
		Cfg:       cfg,
		Audit:     auditLogger,
		Logger:    a.Logger,
		MX:        abuse.NewMXValidator(a.Logger),
		IPLimiter: abuse.NewIPRateLimiter(rateLimit, a.Logger),
		Threshold: threshold,
	}

	// The RFC 8628 device authorization grant: POST /device/code and the
	// device_code grant on the HTTP server.
	deviceCodeStore := &devicecode.Store{Engine: a.engine, Logger: a.Logger}

	browserIssuer := *mlIssuer
	browserIssuer.Sender = signIn
	httpSrv := &httpidentity.Server{
		BrowserOrigin: browserOrigin,
		BrowserIssuer: &browserIssuer,
		HostedOwner:   claim,
		FirstOwner:    first,
		HandOver:      handOver,
		Cfg:           cfg,
		Store:         store,
		DeviceCodes:   deviceCodeStore,
		Issuer:        svc.Issuer(),
		MLIssuer:      mlIssuer,
		MLVerifier:    mlVerifier,
		Rotator:       rotator,
		Audit:         auditLogger,
		Logger:        a.Logger,
		Abuse:         abuseMW,
		// An OIDC first sign-in reaches this only once the provider has
		// VERIFIED the address.
		OnUserProvisioned: placer.placeFirstSignIn,
		// The same arrival check as the magic-link issuer's: a directory
		// sign-in nothing places files an access request instead of getting
		// a user row.
		ArrivalPlaced: placer.arrivalPlaced,
		// The owner exists from this moment, so the recovery-key invariant is
		// evaluated now rather than at the next start.
		OnOwnerClaimed: func(ctx context.Context) { a.ensureOwnerRecoveryKey(ctx, store) },
		// Whoever has to hear that a recovery key waits is written to.
		RecoveryLetters: recoveryLetters,
		// The standing read's access revision, resolved by this node's engine,
		// which puts grant resolution in place when it starts.
		Access: a.engine,
		// What accepts an invitation on the page of its link.
		Invitations: invitationPage,
		// Where a person may let an assistant work: the accounts the engine
		// says they are in, the list every client shows them.
		Accounts: a.accountChoices,
	}
	// UPSTREAM FEDERATION. Wired unconditionally: both hooks are inert unless
	// MEMQL_IDENTITY_OIDC_ENABLED is set, and the routes answer 404 without a
	// provider. Left nil on a configured instance, every person would reach
	// "federation_not_wired", a start-up configuration problem reported to
	// everybody except the operator.
	httpSrv.OIDCLookup = httpSrv.DefaultOIDCLookup
	httpSrv.OIDCSignIn = httpSrv.DefaultOIDCSignIn
	if first != nil {
		// Asked before anything is served: at sign-in the same answer would
		// turn everybody away, the owner included.
		claimed, err := httpSrv.FirstOwnerClaimed(context.Background())
		if errors.Is(err, httpidentity.ErrOlderClaim) {
			a.fatal("this instance was claimed before owner invitations: unset MEMQL_IDENTITY_FIRST_OWNER, run this program once with the arguments owner-roles separate, which opens the ownership page, then set it again")
		}
		if err != nil {
			a.fatal("could not establish whether this instance has its owner", "error", err)
		}
		if !claimed && first.Send == nil {
			a.fatal("this instance has no owner yet, and the first one proves an address through the claim mailbox: set MEMQL_IDENTITY_BOOTSTRAP_SMTP_ADDR, FROM, USERNAME and PASSWORD")
		}
	}
	if socket != "" {
		closeSocket, err := httpSrv.StartInstaller(socket)
		if err != nil {
			a.fatal("installer socket unavailable")
		}
		life := newLifetime("identity installer")
		life.onStop(closeSocket)
		a.Dependencies = append(a.Dependencies, life)
	}
	svc.SetHTTPMounter(httpSrv)
	// The pages an assistant or a device sends a person to, and a tool on the
	// person's own computer. They mount nothing where there is no web address to
	// sign in at.
	svc.SetWebMounter(&web.Server{Cfg: cfg, Doors: identity.Doors(), Store: store, Invitations: invitationPage, EmailSignInAt: browserOrigin, Logger: a.Logger})

	// Personal access tokens. They live under the v1:identity:identity
	// concept (the api_key variant); the pat package wraps the engine with
	// typed create, revoke and lookup, plus the verifier this node's own auth
	// path uses. Every other node fetches the JWKS instead.
	patStore := &pat.Store{Engine: a.engine, Logger: a.Logger}
	patVerifier := &pat.Verifier{
		Store:  patStore,
		Issuer: svc.Issuer(),
		Users:  &patUserLookup{store: store},
		Audit:  auditLogger,
		Logger: a.Logger,
	}
	svc.SetPATStore(patStore)
	svc.SetPATVerifier(patVerifier)

	a.identityService = svc
	a.Logger.Info("identity service initialized",
		"base_url", cfg.BaseURL,
		"registration_mode", string(cfg.RegistrationMode),
		"registered_clients", len(cfg.RegisteredClients),
		"key_dir", cfg.KeyDir,
		"key_encryption_at_rest", cfg.KeyEncryptionKey != "",
	)

	// The HTTP routes are mounted by transportIdentity once the mux exists;
	// the key rotation starts here so it keeps time before transport is up.
	// Service.Shutdown stops it.
	svc.Start(context.Background())

	// The unattended path: when every required MEMQL_IDENTITY_BOOTSTRAP_*
	// variable is set and the instance has not been bootstrapped, persist the
	// cluster settings from them. Failures are warnings, not fatal.
	a.attemptAutoBootstrap(context.Background(), cfg, store, mlIssuer, claim)

	// The owner recovery key is an INVARIANT, evaluated on every start: "if
	// an owner exists and there is no active, unredeemed recovery key, mint
	// one". After attemptAutoBootstrap, which can name the owner. On an
	// instance claimed by first sign-in this is a no-op now, and the claim
	// itself evaluates it (OnOwnerClaimed above).
	//
	// Warnings, not fatal: an instance that cannot mint a break-glass key
	// must still serve sign-in.
	a.ensureOwnerRecoveryKey(context.Background(), store)

	a.startAuthActivityRetention(cfg)
	go a.sweepApprovalRequests(context.Background(), store)
	if err := a.engine.BeginErasing(context.Background()); err != nil {
		a.Logger.Warn("identity: whether erasing has to wait is not known yet; the first pass asks again", "error", err, "component", identity.ComponentName)
	}
	go a.removesWhoeverIsDue(context.Background())
	go a.erasesWhoeverIsDue(context.Background(), time.Hour)
	go a.sweepApprovalLinks(context.Background(), store)
	if recoveryLetters != nil {
		go a.sendIdentityLetters(context.Background(), httpSrv.SendLetters)
	}
	if send := magiclink.InvitationLetters(cfg, signIn, invite); send != nil {
		go a.sendInvitationLetters(context.Background(), store, send)
	}
}

// accountChoices is the engine's list of a person's accounts, as an assistant's
// approval, the exchange of its code and each refresh ask for it.
func (a *App) accountChoices(ctx context.Context, userID string) ([]identity.AccountChoice, error) {
	accounts, err := a.engine.PersonAccounts(ctx, userID)
	if err != nil {
		return nil, err
	}
	choices := make([]identity.AccountChoice, 0, len(accounts))
	for _, account := range accounts {
		choices = append(choices, identity.AccountChoice{ID: account.AccountID, Name: account.Name})
	}
	return choices, nil
}

// startAuthActivityRetention arms the daily hard-delete over
// v1:identity:authActivity.
//
// A GO JOB AND NOT AN AUTOMATION: the audit log is append-only and is never
// deleted, but authActivity is one row per rotation and one per request
// authenticated by a personal access token, whose value decays in weeks. So
// this deletes from the node table directly.
//
// THE DIRECT (non-pooled) handle, as ensureOwnerRecoveryKey uses: a
// transaction-mode pooler recycles the backend between statements. Deletes
// are idempotent, so two replicas sweeping at once race harmlessly. Every
// replica runs it, which is what makes the job survive a leader
// disappearing.
func (a *App) startAuthActivityRetention(cfg identity.Config) {
	getDB := a.directDBGetter()
	pruner := &authactivity.Pruner{
		DB: func() *sql.DB {
			bdb := getDB()
			if bdb == nil {
				return nil
			}
			return bdb.DB
		},
		Retention: cfg.AuthActivityRetention,
		Logger:    a.Logger,
	}
	// Background, not tied to a request; the loop exits with the process.
	// Run sweeps once IMMEDIATELY, so a pod that restarts daily still prunes.
	go pruner.Run(context.Background())
	a.Logger.Info("identity: authActivity retention armed",
		"retention_days", int(cfg.AuthActivityRetention.Hours()/24),
		"component", identity.ComponentName)
}

// sweepApprovalRequests deletes what people were asked to approve a day after it
// ended, once now and then every hour. What a request says has names in it, and
// nobody has a use for it by then: the audit trail keeps who answered.
//
// A job of the node's for startAuthActivityRetention's reasons. Every replica runs
// it, and two at once delete the same rows.
func (a *App) sweepApprovalRequests(ctx context.Context, store *identity.Store) {
	for next := time.Tick(time.Hour); ; <-next {
		if deleted, err := store.SweepApprovalRequests(ctx, time.Now().Add(-identity.ApprovalRequestKept)); err != nil {
			a.Logger.Warn("identity: approval request sweep failed", "error", err, "component", identity.ComponentName)
		} else {
			// Also when there was nothing to delete, so that a sweep that runs can be told
			// from one that does not.
			a.Logger.Info("identity: approval request sweep", "deleted", deleted, "component", identity.ComponentName)
		}
	}
}

// removesWhoeverIsDue takes everybody off the team whose Manager left and whom the Owner did
// not keep in time (component/memql, person_removal.go). Every replica runs it: who is due is
// asked again under the lock of all authority.
func (a *App) removesWhoeverIsDue(ctx context.Context) {
	for next := time.Tick(time.Hour); ; <-next {
		if removed, err := a.engine.RemoveWhoeverIsDue(ctx); err != nil {
			a.Logger.Warn("identity: whoever was to go is still on the team; it is tried again", "error", err, "component", identity.ComponentName)
		} else if removed > 0 {
			a.Logger.Info("identity: people went whose Manager left", "removed", removed, "component", identity.ComponentName)
		}
	}
}

// erasesWhoeverIsDue erases everybody who was removed long enough ago, but for the name
// (component/memql, person_erasing.go). Nobody is erased before the first of these times is
// over, so that whoever starts a node with a wrong clock or setting can stop it. Any number of
// replicas run it at once.
func (a *App) erasesWhoeverIsDue(ctx context.Context, every time.Duration) {
	next := time.NewTicker(every)
	defer next.Stop()
	if on, _ := memql.ErasingIsOn(); !on || !auth.PlacesDecide() {
		// nothing is erased here
	} else if err := a.engine.TablesWithoutAnswer(ctx); err != nil {
		a.Logger.Warn("identity: nobody is erased while such a table has rows", "error", err, "component", identity.ComponentName)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
		}
		erased, err := a.engine.EraseWhoeverIsDue(ctx)
		if err != nil {
			a.Logger.Warn("identity: somebody who was removed is not erased; it is tried again", "error", err, "component", identity.ComponentName)
		}
		if erased > 0 {
			a.Logger.Info("identity: people who were removed are erased but for the name", "erased", erased, "component", identity.ComponentName)
		}
	}
}

// ensureOwnerRecoveryKey evaluates the recovery-key invariant.
//
// THE PLAINTEXT IS DISCARDED HERE AND THAT IS THE DESIGN. EnsureForAllOwners
// returns it, and this caller drops it: a plaintext owner-equivalent
// credential must never reach a log.
func (a *App) ensureOwnerRecoveryKey(ctx context.Context, store *identity.Store) {
	if store == nil || a.engine == nil {
		return
	}
	// The DIRECT (non-pooled) handle. A transaction-mode pooler recycles the
	// backend between statements and would silently drop the advisory lock,
	// and a dropped lock here means two replicas each mint a live owner
	// credential, which is the exact failure the lock exists for.
	getDB := a.directDBGetter()
	// THE CREDENTIAL ACTOR, NOT THE SERVICE ACTOR. `recovery_key` is a
	// machine credential identity type, which the engine's guard admits only
	// from a SYSTEM actor (role "system", or an actor prefixed "system:").
	// ContextWithSystemActor satisfies neither, so the mint would die here on
	// every start; ContextWithSystemCredentialActor exists for this guard.
	// Who minted the key is carried by the payload's `mintedBy`.
	res, err := recoverykey.EnsureForAllOwners(identity.ContextWithSystemCredentialActor(ctx), recoverykey.EnsureOptions{
		DB: func() *sql.DB {
			bdb := getDB()
			if bdb == nil {
				return nil
			}
			return bdb.DB
		},
		Store:    &recoverykey.Store{Engine: a.engine, Logger: a.Logger},
		Owners:   store,
		MintedBy: "system:identity-svc",
		Logger:   a.Logger,
	})
	if err != nil {
		a.Logger.Warn("identity: recovery-key invariant did not complete; this instance may have no break-glass route for its owner",
			"error", err, "component", identity.ComponentName)
		return
	}
	if res.Minted > 0 {
		a.Logger.Info("identity: owner recovery key minted",
			"minted", res.Minted, "component", identity.ComponentName)
	}
}

// attemptAutoBootstrap persists the cluster settings from the environment
// when all required MEMQL_IDENTITY_BOOTSTRAP_* variables are present and the
// instance has not been bootstrapped yet, and then issues the owner's claim
// link. Idempotent: it is a no-op once the instance is bootstrapped.
func (a *App) attemptAutoBootstrap(
	ctx context.Context,
	cfg identity.Config,
	store *identity.Store,
	mlIssuer *magiclink.Issuer,
	claim *magiclink.OwnerClaim,
) {
	if cfg.LocalPasskeyOnly() || !cfg.Bootstrap.HasAllRequired() {
		return
	}
	ctx = identity.ContextWithSystemActor(ctx)
	release, err := store.AcquireBootstrapGate(ctx)
	if err != nil {
		a.Logger.Warn("identity auto-bootstrap unavailable")
		return
	}
	defer release()
	issue := func() {
		if claim != nil {
			if err := claim.IssueLocked(ctx, mlIssuer); err != nil {
				a.Logger.Warn("hosted owner verification unavailable", "error", err)
			}
		}
	}

	// Decide from the instance's CLAIMED state, not from bootstrappedAt
	// alone: an existing owner user is definitional proof it was claimed,
	// even when the stamp went missing. FAIL-SAFE: an error means a start-up
	// read failed and the state cannot be determined, so no claim link is
	// issued. Bounded retry first; never fall through to issue on error.
	action, err := a.evaluateAutoBootstrapWithRetry(ctx, store)
	if err != nil {
		a.Logger.Warn("identity auto-bootstrap skipped: could not determine the instance's claim state (database read error); NOT issuing the claim link (fail-safe)",
			"error", err,
			"owner_email", cfg.Bootstrap.OwnerEmail,
			"component", identity.ComponentName)
		return
	}
	switch action {
	case identity.BootstrapActionSkip:
		a.Logger.Info("identity auto-bootstrap skipped: instance already bootstrapped",
			"component", identity.ComponentName)
		return
	case identity.BootstrapActionSelfHeal:
		// An owner exists but bootstrappedAt was never stamped. The instance
		// IS claimed: reconcile the stamp, and issue nothing. Stamped under
		// the system actor (a mutation requires one).
		stampCtx := identity.ContextWithSystemActor(ctx)
		if stampErr := store.StampClusterBootstrapped(stampCtx); stampErr != nil {
			a.Logger.Warn("identity auto-bootstrap: self-heal stamp failed; will retry on next start; NOT issuing the claim link (owner already exists)",
				"error", stampErr,
				"owner_email", cfg.Bootstrap.OwnerEmail,
				"component", identity.ComponentName)
			return
		}
		a.Logger.Info("identity auto-bootstrap: self-healed missing bootstrappedAt stamp (owner already exists); claim link suppressed",
			"owner_email", cfg.Bootstrap.OwnerEmail,
			"component", identity.ComponentName)
		return
	case identity.BootstrapActionSuppress:
		// The settings already exist. Each operator-selected revision can
		// send only once, including across a concurrent replica restart.
		issue()
		return
	case identity.BootstrapActionSend:
		// A fresh instance (no stamp, no owner, no row, reads succeeded):
		// persist the row and issue exactly one claim link.
	}

	row := identity.ClusterSettingsRow{
		BrandName:                 cfg.BrandName,
		ClusterDomain:             cfg.Bootstrap.Domain,
		RegistrationMode:          cfg.Bootstrap.RegistrationMode,
		RegistrationDomains:       strings.Join(cfg.Bootstrap.RegistrationDomains, ","),
		InternalDomains:           strings.Join(cfg.Bootstrap.InternalDomains, ","),
		InternalDefaultRole:       cfg.Bootstrap.InternalDefaultRole,
		AccessRequestNotifyEmails: strings.Join(cfg.Bootstrap.NotifyEmails, ","),
		BootstrapEmail:            cfg.Bootstrap.OwnerEmail,
		BootstrapFirstName:        cfg.Bootstrap.OwnerFirstName,
		BootstrapLastName:         cfg.Bootstrap.OwnerLastName,
		BootstrapPhone:            cfg.Bootstrap.OwnerPhone,
		BootstrapPrimaryRole:      cfg.Bootstrap.OwnerPrimaryRole,
		BootstrapGender:           cfg.Bootstrap.OwnerGender,
		BootstrapBirthdate:        cfg.Bootstrap.OwnerBirthdate,
	}
	if err := store.PersistClusterSettings(ctx, row); err != nil {
		a.Logger.Warn("identity auto-bootstrap: persist cluster settings failed",
			"error", err, "component", identity.ComponentName)
		return
	}

	issue()
}

// autoBootstrapReadRetries bounds how many times the claim-link guard
// re-reads the instance's state before giving up. A failed read at start-up
// is usually transient, so a couple of short retries let the guard decide
// instead of failing safe.
const autoBootstrapReadRetries = 3

// autoBootstrapRetryDelay is the gap between guard read retries.
var autoBootstrapRetryDelay = 500 * time.Millisecond

// evaluateAutoBootstrapWithRetry runs EvaluateAutoBootstrap, retrying on a
// read error up to autoBootstrapReadRetries times. A definitive decision
// returns at once; if every attempt errors, the final error propagates so
// the caller fails safe.
func (a *App) evaluateAutoBootstrapWithRetry(
	ctx context.Context,
	store identity.BootstrapGuardStore,
) (identity.BootstrapAction, error) {
	var action identity.BootstrapAction
	var err error
	for attempt := 0; attempt < autoBootstrapReadRetries; attempt++ {
		action, err = identity.EvaluateAutoBootstrap(ctx, store)
		if err == nil {
			return action, nil
		}
		if attempt < autoBootstrapReadRetries-1 {
			a.Logger.Warn("identity auto-bootstrap: instance-state read failed; retrying before fail-safe",
				"error", err, "attempt", attempt+1,
				"component", identity.ComponentName)
			select {
			case <-ctx.Done():
				return identity.BootstrapActionSkip, ctx.Err()
			case <-time.After(autoBootstrapRetryDelay):
			}
		}
	}
	return identity.BootstrapActionSkip, err
}

// transportIdentity mounts the identity service's HTTP routes on the node's
// mux: the JWKS feed, the sign-in and token routes, refresh and logout.
func (a *App) transportIdentity() {
	if a.identityService == nil {
		return
	}
	if a.mux == nil {
		a.fatal("transport mux not constructed before transportIdentity", "component", identity.ComponentName)
	}
	a.identityService.RegisterRoutes(a.mux)
	a.Logger.Info("identity HTTP routes mounted", "component", identity.ComponentName)
}

// patUserLookup satisfies pat.UserLookup over the identity store.
type patUserLookup struct {
	store *identity.Store
}

func (l *patUserLookup) UserById(ctx context.Context, userId string) (*pat.UserSummary, error) {
	if l == nil || l.store == nil {
		return nil, nil
	}
	res, err := l.store.Engine.Execute(auth.ContextWithInternalOrigin(ctx),
		`query userByIdSystem(userId: "`+escapeMemQLArg(userId)+`")`)
	if err != nil {
		return nil, err
	}
	if res == nil || res.Bundle == nil || len(res.Bundle.Nodes) == 0 {
		return nil, nil
	}
	n := res.Bundle.Nodes[0]
	if n == nil || n.Payload == nil {
		return nil, nil
	}
	fields := n.Payload.GetFields()
	str := func(k string) string {
		if v, ok := fields[k]; ok && v != nil {
			return v.GetStringValue()
		}
		return ""
	}
	boolean := func(k string, def bool) bool {
		v, ok := fields[k]
		if !ok || v == nil {
			return def
		}
		return v.GetBoolValue()
	}
	return &pat.UserSummary{
		ID:           n.GetId(),
		DisplayName:  str("displayName"),
		PrimaryEmail: str("primaryEmail"),
		Role:         str("role"),
		Active:       boolean("active", true),
		Internal:     boolean("internal", false),
	}, nil
}

// escapeMemQLArg is the minimal escape needed to embed a string safely inside
// a quoted MemQL argument.
func escapeMemQLArg(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		switch r {
		case '"', '\\':
			out = append(out, '\\', r)
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			out = append(out, r)
		}
	}
	return string(out)
}
