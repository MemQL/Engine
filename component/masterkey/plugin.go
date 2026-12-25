package masterkey

import (
	"context"
	"encoding/json"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/memql"
)

// plugin.go -- the builtin masterKeyReplacement (dsl/cluster/builtins.memql):
// where replacing the master key stands, for an owner. It reads, and there is
// nothing here that starts one.

// Integration is the plug-in.
type Integration struct{ service *Service }

func init() {
	memql.RegisterPlugin("masterkey", func(pctx memql.PluginContext) (memql.IntegrationProvider, error) {
		service, err := New(Options{DB: pctx.BunDB, OpenSession: pctx.OpenMaintenanceSession, Concepts: pctx.Concepts, SignInOrigin: pctx.SignInOrigin, Logger: pctx.Logger})
		if err != nil {
			return nil, err
		}
		return &Integration{service}, nil
	})
}

func (*Integration) IntegrationName() string { return "masterkey" }

func (i *Integration) Capabilities() []memql.IntegrationCapability {
	return []memql.IntegrationCapability{{
		Name:        "status",
		Description: "Where replacing this instance's master key stands. For an owner of the instance alone. It reads, and starts nothing.",
		Handler:     i.status,
	}}
}

// ownAccount is the account of the instance itself, beside those of its clients.
const ownAccount = "self"

// forAnOwner is the answer to anybody else. The status is gRPC's PermissionDenied.
var forAnOwner = &memql.BuiltinRefusal{Status: 7, Code: "owner_only", Sentence: "where replacing the master key stands is for an owner of this instance alone"}

// status answers an owner, in one row.
//
// WHOEVER ASKS IS JUDGED BEFORE ANYTHING IS READ, because the names are read as
// the deployment itself. The rights of an owner that the cluster takes for work
// of its own do not count: no owner has asked. And an owner whose session is in a
// client account is there as one of its people.
func (i *Integration) status(ctx context.Context, _ map[string]any, _ int) ([]memorynodes.MemoryNode, error) {
	caller, _ := auth.AccessFromContext(ctx)
	session, _ := auth.SessionAccountFromContext(ctx)
	if !caller.IsClusterOwner() || caller.Synthetic || session.Account != "" && session.Account != ownAccount {
		return nil, forAnOwner
	}
	is, err := i.service.Status(ctx)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(is)
	if err != nil {
		return nil, err
	}
	return []memorynodes.MemoryNode{{ID: "masterKeyReplacement", Concept: "integration:masterkey:status", Type: "object", CreatedAt: time.Now().UTC(), Payload: payload}}, nil
}
