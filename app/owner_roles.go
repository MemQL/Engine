package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/node"
	"github.com/MemQL/Engine/core/buildinfo"
)

// ownerRolesCommand is the program run as `owner-roles separate|undo`: it
// gives an instance claimed before owner invitations its two owner roles, or
// takes them back (component/identity/FIRST_OWNER.md). Where places decide it has one
// Owner, and the command opens the ownership page or closes it. It is for whoever can
// run the installation's programs. It runs once beside the nodes and serves
// nothing, so no request reaches it. The answer is the process's exit status:
// 0 done, 1 refused, 2 a wrong command line.
func ownerRolesCommand(args []string) int {
	if len(args) != 1 || args[0] != "separate" && args[0] != "undo" {
		fmt.Fprintln(os.Stderr, "usage: owner-roles separate|undo")
		return 2
	}
	if err := ownerRoles(args[0] == "undo"); err != nil {
		fmt.Fprintf(os.Stderr, "owner-roles %s: %v\n", args[0], err)
		return 1
	}
	fmt.Printf("owner-roles %s: done\n", args[0])
	return 0
}

func ownerRoles(undo bool) error {
	if node.ConfiguredNodeType() != node.NodeTypeIdentity {
		return errors.New("this is the sign-in node's to do (MEMQL_NODE_TYPE)")
	}
	// With invitations on, the undo would shut everybody out at once.
	if os.Getenv("MEMQL_IDENTITY_FIRST_OWNER") != "" {
		return errors.New("owner invitations are on: unset MEMQL_IDENTITY_FIRST_OWNER on every node first")
	}
	cfg, err := identity.LoadConfigFromEnv()
	if err != nil {
		return err
	}
	if !undo {
		if err := takesOwnerInvitations(cfg); err != nil {
			return err
		}
	}

	a := newApp(mustCreateServiceLogger(), buildinfo.Version(), Overrides{})
	a.signInEngine()
	defer a.releaseDatabasePools(DefaultRunShutdownTimeout)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	store := a.identityStore()
	release, err := store.AcquireBootstrapGate(ctx)
	if err != nil {
		return err
	}
	defer release()
	if undo {
		if auth.PlacesDecide() {
			return a.engine.CloseOwnershipPage(ctx, identity.ForgetClaimOrigin)
		}
		return a.engine.UndoSeparateOwnership(ctx, identity.ForgetClaimOrigin)
	}
	claimed, err := store.IsClusterBootstrappedE(ctx)
	if err != nil {
		return err
	}
	if !claimed {
		return errors.New("nobody has claimed this instance yet")
	}
	record := func(ctx context.Context, tx *sql.Tx) error {
		return identity.RecordClaimOrigin(ctx, tx, cfg.ShellOrigin())
	}
	if !auth.PlacesDecide() {
		return a.engine.SeparateOwnership(ctx, record)
	}
	return a.engine.OpenOwnershipPage(ctx, record, func(ctx context.Context, tx *sql.Tx) (bool, error) {
		return identity.RecordMissingClaimOrigin(ctx, tx, cfg.ShellOrigin())
	})
}

// takesOwnerInvitations is nil for an installation that can invite its owners:
// a hosted one, at the addresses its domain gives it, that nobody joins
// without an invitation.
func takesOwnerInvitations(cfg identity.Config) error {
	for _, need := range []struct {
		met  bool
		what string
	}{
		{cfg.DeployProvider != "" && !cfg.LocalPasskeyOnly(), "a hosted MEMQL_DEPLOY_PROVIDER"},
		{cfg.SigningKeyB64 != "", "MEMQL_IDENTITY_SIGNING_KEY_B64"},
		{cfg.BaseURL == "https://identity."+cfg.Bootstrap.Domain, "MEMQL_IDENTITY_BASE_URL to be https://identity. and MEMQL_IDENTITY_BOOTSTRAP_DOMAIN"},
		{slices.Contains(cfg.CORSAllowedOrigins, cfg.ShellOrigin()), "the shell's origin in MEMQL_IDENTITY_CORS_ALLOWED_ORIGINS"},
		{cfg.BrandName != "", "MEMQL_IDENTITY_BRAND_NAME"},
		{cfg.Bootstrap.RegistrationMode == "invite_only", "MEMQL_IDENTITY_BOOTSTRAP_REGISTRATION_MODE to be invite_only"},
	} {
		if !need.met {
			return fmt.Errorf("owner invitations need %s", need.what)
		}
	}
	return nil
}
