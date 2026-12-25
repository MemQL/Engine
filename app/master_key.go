package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/MemQL/Engine/component/identity"
	httpidentity "github.com/MemQL/Engine/component/identity/http"
	"github.com/MemQL/Engine/component/masterkey"
	"github.com/MemQL/Engine/component/secret"
)

// replaceMasterKey gives the node its part in replacing the instance's master
// key (component/masterkey): the service on every node, and the work in the
// background where the node holds a second key. A node with one key runs, asks
// and logs nothing of it.
//
// A second key beside a first one that cannot be used replaces nothing. The node
// starts all the same, as it does with an unusable first key alone.
func (a *App) replaceMasterKey() {
	service, err := masterkey.New(masterkey.Options{
		DB:           a.BunDB,
		OpenSession:  a.maintenanceSessionOpener(),
		Concepts:     a.engine.Concepts(),
		Invalidate:   a.engine.InvalidateCacheForConcept,
		Finished:     a.masterKeyReplaced,
		SignInOrigin: a.signInOrigin,
		Logger:       a.Logger,
	})
	if err != nil {
		a.fatal("the replacement of the master key cannot be set up", "error", err)
	}
	a.masterKey = service
	if held, _ := secret.HeldKeys(); held.Opens == "" {
		return
	}
	runner, err := service.NewRunner()
	if err != nil {
		a.Logger.Warn("this node cannot take part in replacing the master key", "error", err)
		return
	}
	a.Dependencies = append(a.Dependencies, runner)
}

// masterKeyReplaced puts the end of a replacement on the audit trail. No request leads
// to it, so it names nobody: who started the replacement is on the event of the start.
func (a *App) masterKeyReplaced(ctx context.Context, from, to string) {
	trail := &identity.SlogAuditLogger{Logger: a.Logger, DB: &identity.EngineAuditSink{Engine: a.engine, Logger: a.Logger}}
	trail.Log(identity.ContextWithSystemActor(ctx), identity.AuditEvent{
		Category: identity.AuditCategoryConfiguration, Action: "master_key_replacement_finished", Outcome: identity.AuditOutcomeSuccess,
		Detail: map[string]any{"from": from, "to": to},
	})
}

// ownersMasterKey is the node's part in it as the requests of the owner's page ask for
// it (MasterKey in component/identity/http).
type ownersMasterKey struct{ service *masterkey.Service }

func (k ownersMasterKey) Status(ctx context.Context) (any, error) { return k.service.Status(ctx) }

// Start answers no marks when a node does not hold both keys yet, and names it, or when
// the work has begun already. Nothing has gone wrong then.
func (k ownersMasterKey) Start(ctx context.Context, by string) (httpidentity.MasterKeyStart, error) {
	held, err := secret.HeldKeys()
	if err == nil {
		err = k.service.Start(ctx, by)
	}
	var notReady masterkey.NotReady
	switch {
	case errors.Is(err, masterkey.ErrRunning):
		return httpidentity.MasterKeyStart{}, nil
	case errors.As(err, &notReady):
		return httpidentity.MasterKeyStart{WaitsFor: notReady.Nodes}, nil
	case errors.Is(err, secret.ErrNoSecondKey), errors.Is(err, secret.ErrSameKey):
		return httpidentity.MasterKeyStart{}, fmt.Errorf("%w: %w", httpidentity.ErrNoSecondKey, err)
	case err != nil:
		return httpidentity.MasterKeyStart{}, err
	}
	return httpidentity.MasterKeyStart{From: held.Opens, To: held.Seals}, nil
}
