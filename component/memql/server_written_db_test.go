package memql

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// serverWrittenDomain is the overlay that declares the @serverWritten
// fixtures: owned records whose only writers are validated server mutations.
const serverWrittenDomain = "fixture"

const serverWrittenConcepts = `use identity.concepts.{ user }
use accounts.concepts.{ account }

/// A record only server code writes.
@serverWritten
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountId")
@belongsTo(account, stated)
concept record {
  ownerUserId string @serverSet
  accountId   string
  name        string!
  status      enum("active", "disconnected")!

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="references", as="forAccount", field="accountId", target=account, direction="outgoing")
}

/// A run only server code writes, readable from the developer rank up.
@serverWritten
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountId", rankFloor="developer")
@belongsTo(account, stated)
concept run {
  ownerUserId string @serverSet
  accountId   string
  status      enum("queued", "in_progress", "completed")!
  conclusion  enum("", "success", "failure", "cancelled", "refused")

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="references", as="forAccount", field="accountId", target=account, direction="outgoing")
}

/// A delivery channel only server code writes.
@serverWritten
@rowAuthz(owner="ownerUserId", clusterOwner, account="accountId")
@belongsTo(account, stated)
concept channel {
  ownerUserId string @serverSet
  accountId   string
  name        string!
  kind        enum("webhook", "email")!
  secretRef   string
  recipients  []string
  status      enum("active", "archived")!

  @relationship(type="parent", field="ownerUserId", target=user, direction="outgoing")
  @relationship(type="references", as="forAccount", field="accountId", target=account, direction="outgoing")
}
`

const serverWrittenMutations = `/// Create a channel: the validated server write for v1:fixture:channel.
@serverOnly
@actor
mutation channel createFixtureChannel {
  args {
    channelId   string!
    accountId   string
    name        string!
    kind        string!
    secretRef   string
    recipients  []string
  }
  insert {
    accept { accountId, name, kind, secretRef, recipients }
    stamp {
      id: args.channelId
      ownerUserId: actor.userId
      status: "active"
    }
  }
}
`

// serverWrittenEngine mounts the @serverWritten fixtures and boots a private
// engine over them: an engine only sees an overlay mounted before it booted.
// The overlay is removed, and the concept registry restored, when the test
// ends.
func serverWrittenEngine(t *testing.T) (*MemQLEngine, *bun.DB) {
	t.Helper()
	before := concept.All()
	memqldsl.RegisterTree(serverWrittenDomain, withLanguageLine(fstest.MapFS{
		"concepts.memql":  {Data: []byte(serverWrittenConcepts)},
		"mutations.memql": {Data: []byte(serverWrittenMutations)},
	}))
	t.Cleanup(func() {
		memqldsl.UnregisterTree(serverWrittenDomain)
		concept.ReplaceAll(before)
	})
	eng, db, _ := readMergeTestEngine(t)
	return eng, db
}

// Exercise the actual raw-write seam, not the named @serverOnly mutations.
// TestServerWrittenChannelAllowsInternalWriteButNotClientRewrite below proves
// the validated writer path stays admitted.
func TestServerWrittenRecordsRefuseRawClientWrites(t *testing.T) {
	eng, db := serverWrittenEngine(t)
	for _, name := range []string{"record", "run", "channel"} {
		kind := "v1:fixture:" + name
		meta, err := eng.concepts.Get(kind)
		if err != nil || !meta.ServerWritten {
			t.Fatalf("%s must declare @serverWritten: %+v %v", kind, meta, err)
		}
		for _, role := range []string{"writer", "owner", "system"} {
			ctx := actorCtx(map[string]any{"sub": "v1:identity:user:record-owner", "role": role})
			for _, verb := range []string{"insert", "update"} {
				t.Run(name+"/"+role+"/"+verb, func(t *testing.T) {
					id := fmt.Sprintf("%s:forged-%d", kind, time.Now().UnixNano())
					// Raw insert is a public expression. Update reaches the same
					// seam as a lowered mutation, not a public update() function.
					err := attemptServerRecordWrite(eng, ctx, verb, kind, id, `{"ownerUserId":"v1:identity:user:record-owner","status":"completed","conclusion":"success"}`)
					if err == nil || !strings.Contains(err.Error(), "@serverWritten requires internal origin") {
						t.Fatalf("raw %s must be refused by the concept contract: %v", verb, err)
					}
					n, err := db.NewSelect().Model((*concept.MemoryNode)(nil)).Where("concept = ? AND id = ?", kind, id).Count(context.Background())
					if err != nil || n != 0 {
						t.Fatalf("refused write stored %d rows: %v", n, err)
					}
				})
			}
		}
	}
}

func TestServerWrittenChannelAllowsInternalWriteButNotClientRewrite(t *testing.T) {
	eng, db := serverWrittenEngine(t)
	const kind = "v1:fixture:channel"
	id := fmt.Sprintf("guard-%d", time.Now().UnixNano())
	ctx := auth.ContextWithUserActor(context.Background(), "v1:identity:user:record-owner")
	if _, err := eng.Execute(auth.ContextWithInternalOrigin(ctx), fmt.Sprintf(`mutation createFixtureChannel(channelId: %s, name: "guard-test", kind: "email", recipients: ["test@example.test"])`, langparser.QuoteString(id))); err != nil {
		t.Fatalf("validated server write: %v", err)
	}
	canonical := kind + ":" + id
	for _, verb := range []string{"insert", "update"} {
		err := attemptServerRecordWrite(eng, ctx, verb, kind, canonical, `{"name":"forged","status":"archived"}`)
		if err == nil || !strings.Contains(err.Error(), "@serverWritten") {
			t.Fatalf("client %s rewrote a real server row: %v", verb, err)
		}
	}
	if got := latestPayload(t, context.Background(), db, kind, canonical)["name"]; got != "guard-test" {
		t.Fatalf("refused rewrite changed the row: %v", got)
	}
}

func attemptServerRecordWrite(eng *MemQLEngine, ctx context.Context, verb, kind, id, payload string) error {
	if verb == "insert" {
		_, err := eng.Execute(ctx, fmt.Sprintf(`insert(%s, id=%s, payload=%s)`, langparser.QuoteString(kind), langparser.QuoteString(id), payload))
		return err
	}
	_, _, err := eng.executeWrite(ctx, MutationNode{Concept: kind, ID: id, PayloadRaw: payload}, true)
	return err
}
