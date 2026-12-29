package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/provenance"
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

/// A notice an administrator posts and its author rewords.
@serverWritten(through="postNotice, rewordMyNotice")
@rowAuthz(owner="ownerUserId", clusterOwner)
@belongsTo(cluster)
concept notice {
  ownerUserId string @serverSet
  text        string!
}

/// A setting the cluster owner writes as they like.
@serverWritten(clusterOwner)
@rowAuthz(clusterOwner)
@belongsTo(cluster)
concept setting {
  value string!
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

/// Post a notice.
@actor
@requiresRank("admin")
mutation notice postNotice {
  args {
    noticeId string!
    text     string!
  }
  insert {
    accept { text }
    stamp {
      id: args.noticeId
      ownerUserId: actor.userId
    }
  }
}

/// Reword a notice of one's own.
mutation notice rewordMyNotice {
  args {
    noticeId string!
    text     string!
  }
  update {
    accept { text }
    stamp {
      id: args.noticeId
    }
  }
}
`

// serverWrittenOtherDomain is a bundle in MEMQL_DSL_PATH with two mutations over
// the notice, one of them of the same name as one the notice names. A program
// built with them would not load (server_written_load_gate_test.go).
const serverWrittenOtherDomain = "fixtureother"

const serverWrittenOtherMutations = `use fixture.concepts.{ notice }

/// Post a notice, asking nobody.
@actor
mutation notice postNotice {
  args {
    noticeId string!
    text     string!
  }
  insert {
    accept { text }
    stamp {
      id: args.noticeId
      ownerUserId: actor.userId
    }
  }
}

/// Reword any notice, asking nobody.
mutation notice rewordNotice {
  args {
    noticeId string!
    text     string!
  }
  update {
    accept { text }
    stamp {
      id: args.noticeId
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
	t.Cleanup(func() { concept.ReplaceAll(before) })
	registerPack(t, serverWrittenDomain, map[string]string{
		"concepts.memql": serverWrittenConcepts, "mutations.memql": serverWrittenMutations,
	})
	mountBundle(t, serverWrittenOtherDomain, map[string]string{"mutations.memql": serverWrittenOtherMutations})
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

// personCtx is a signed-in person's call: their id and role, resolved.
func personCtx(name, role string) context.Context {
	return auth.ContextWithAccess(actorCtx(map[string]any{"sub": "v1:identity:user:" + name, "role": role}),
		&auth.AccessContext{UserId: name, Role: auth.Role(role)})
}

// The mutations a declaration names are the only way a client writes the kind,
// and each still asks who is calling.
func TestServerWrittenKindIsWrittenThroughTheMutationsItNames(t *testing.T) {
	authtest.RolesDecide(t)
	eng, db := serverWrittenEngine(t)
	const kind = "v1:fixture:notice"
	run := func(ctx context.Context, statement string) error {
		_, err := eng.Execute(ctx, statement)
		return err
	}
	text := func(id string) any {
		return latestPayload(t, context.Background(), db, kind, kind+":"+id)["text"]
	}
	refused := func(what string, err error, says string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: got %v, want a refusal that says %q", what, err, says)
		}
	}

	if err := run(personCtx("ana", "admin"), `mutation fixture.postNotice(noticeId: "n1", text: "first")`); err != nil {
		t.Fatalf("an admin posts a notice: %v", err)
	}
	if err := run(personCtx("ana", "admin"), `mutation rewordMyNotice(noticeId: "n1", text: "second")`); err != nil {
		t.Fatalf("its author rewords it: %v", err)
	}
	if got := text("n1"); got != "second" {
		t.Fatalf("the notice reads %v", got)
	}

	refused("a writer posts", run(personCtx("wes", "writer"), `mutation fixture.postNotice(noticeId: "n2", text: "forged")`), "admin")
	refused("somebody else rewords it", run(personCtx("wes", "writer"), `mutation rewordMyNotice(noticeId: "n1", text: "forged")`), "row-authz")
	for _, role := range []string{"writer", "admin", "owner"} {
		ctx := personCtx("eve", role)
		refused(role+" posts over it", run(ctx, `mutation fixture.postNotice(noticeId: "n1", text: "forged")`), map[bool]string{true: "admin", false: "makes a new row"}[role == "writer"])
		refused(role+" uses a mutation the kind does not name", run(ctx, `mutation rewordNotice(noticeId: "n1", text: "forged")`), "@serverWritten")
		refused(role+" uses one of the same name in another domain",
			run(ctx, `mutation fixtureother.postNotice(noticeId: "n3", text: "forged")`), "@serverWritten")
		refused(role+" inserts with no mutation", attemptServerRecordWrite(eng, ctx, "insert", kind, "n4", `{"text":"forged"}`), "@serverWritten")
		refused(role+" updates with no mutation", attemptServerRecordWrite(eng, ctx, "update", kind, "n1", `{"text":"forged"}`), "@serverWritten")
	}
	if got := text("n1"); got != "second" {
		t.Errorf("a refused write changed the notice to %v", got)
	}
	n, err := db.NewSelect().Model((*concept.MemoryNode)(nil)).Where("concept = ?", kind).Where("payload->>'text' = 'forged'").Count(context.Background())
	if err != nil || n != 0 {
		t.Errorf("refused writes stored %d notices: %v", n, err)
	}
}

// A bundle in MEMQL_DSL_PATH loads with a mutation over a kind of its own that
// the kind does not name (server_written_load_gate_test.go). Nobody writes with
// it, whatever their role, and the one it names goes on working.
func TestAMutationThatABundlesOwnKindDoesNotNameWritesNothing(t *testing.T) {
	authtest.RolesDecide(t)
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	mountBundle(t, serverWrittenDomain, memoBundle(`@serverWritten(through="addMemoAsAdmin")`, "addMemoAsAdmin", "addMemo", "rewordMemo"))
	eng, db, _ := readMergeTestEngine(t)
	const kind = "v1:fixture:memo"
	if _, err := eng.Execute(personCtx("ana", "admin"), `mutation addMemoAsAdmin(memoId: "m1", text: "first")`); err != nil {
		t.Fatalf("an admin adds a memo with the mutation the kind names: %v", err)
	}
	for _, role := range []string{"writer", "admin", "developer", "owner"} {
		for _, statement := range []string{
			`mutation addMemo(memoId: "m2", text: "second")`,
			`mutation addMemo(memoId: "m1", text: "second")`,
			`mutation rewordMemo(memoId: "m1", text: "second")`,
		} {
			_, err := eng.Execute(personCtx("eve", role), statement)
			if err == nil || !strings.Contains(err.Error(), kind+": @serverWritten") {
				t.Errorf("%s, as the %s: got %v, want the kind's own refusal", statement, role, err)
			}
		}
	}
	n, err := db.NewSelect().Model((*concept.MemoryNode)(nil)).Where("concept = ?", kind).Count(context.Background())
	if err != nil || n != 1 {
		t.Errorf("the memo has %d stored versions, want the first alone: %v", n, err)
	}
}

func TestServerWrittenKindTheClusterOwnerWritesToo(t *testing.T) {
	eng, _ := serverWrittenEngine(t)
	const kind = "v1:fixture:setting"
	for _, tc := range []struct {
		role string
		may  bool
	}{{"owner", true}, {"developer", false}, {"admin", false}, {"writer", false}, {"reader", false}} {
		ctx := personCtx(tc.role, tc.role)
		for _, what := range []string{"makes a setting", "changes the setting"} {
			err := attemptServerRecordWrite(eng, ctx, "insert", kind, "s1", `{"value":"`+tc.role+`"}`)
			if (err == nil) != tc.may {
				t.Errorf("the %s %s: %v, want admitted = %v", tc.role, what, err, tc.may)
			}
		}
	}
}

// An address is one person's, whatever a client writes a person with: it is asked
// about for a new row, and for one whose address the write changes. An edit that
// leaves the address as it is goes on, whoever else has the same one, and so does one
// that writes a person's own address another way. The server asks before it makes
// somebody (component/identity), so its own writes are not asked again.
func TestAnAddressIsOnePersonsWhateverAClientWritesThemWith(t *testing.T) {
	authtest.RolesDecide(t)
	eng, db, _ := sharedReadMergeEngine(t)
	sfx := uniqueSuffix("one-persons")
	address := func(name string) string { return name + "." + sfx + "@example.test" }
	server := auth.ContextWithInternalOrigin(systemActorContext(context.Background()))
	// write is one through a mutation that the kind names, of a new row or of a stored one.
	write := func(ctx context.Context, stored bool, name string, fields map[string]any) error {
		raw, err := json.Marshal(fields)
		require.NoError(t, err)
		_, _, err = eng.executeWrite(provenance.ContextWithProvenance(ctx, provenance.Direct("test")), MutationNode{Concept: conceptIdentityUser,
			ID: name + "-" + sfx, Name: "createUser", Construct: "identity.createUser", PayloadRaw: string(raw)}, stored)
		return err
	}
	person := func(has string) map[string]any {
		return map[string]any{"displayName": "Somebody", "primaryEmail": address(has), "role": "reader", "active": true}
	}
	as := func(name, role string) context.Context { return personCtx(name+"-"+sfx, role) }

	require.NoError(t, write(server, false, "ana", person("Ana")))
	require.NoError(t, write(server, false, "ben", person("ben")))
	require.NoError(t, write(server, false, "cam", person("ana")), "the server has asked already")

	for what, err := range map[string]error{
		"a new person":      write(as("an-admin", "admin"), false, "new", person("ana")),
		"a changed address": write(as("ben", "writer"), true, "ben", map[string]any{"primaryEmail": address("ANA") + " "}),
	} {
		var refusal *BuiltinRefusal
		require.ErrorAs(t, err, &refusal, what)
		require.Equal(t, CodeAddressInUse, refusal.Code, what)
	}
	require.NoError(t, write(as("cam", "writer"), true, "cam", map[string]any{"displayName": "Cam"}), "an edit of whoever shares an address")
	require.NoError(t, write(as("ben", "writer"), true, "ben", map[string]any{"primaryEmail": address("Ben")}), "their own address")
	require.NoError(t, write(as("ben", "writer"), true, "ben", map[string]any{"primaryEmail": address("benjamin")}), "an address that nobody has")
	require.NoError(t, write(as("an-admin", "admin"), false, "new", person("ben")), "an address that its person has no more")
	require.Equal(t, address("benjamin"), latestPayload(t, context.Background(), db, conceptIdentityUser, conceptIdentityUser+":ben-"+sfx)["primaryEmail"])

	none := map[string]any{"displayName": "Somebody", "primaryEmail": " ", "role": "reader", "active": true}
	require.NoError(t, write(as("an-admin", "admin"), false, "dan", none), "somebody without an address")
	require.NoError(t, write(as("an-admin", "admin"), false, "eve", none), "and somebody else")
	require.NoError(t, write(as("ben", "writer"), true, "ben", map[string]any{"primaryEmail": " "}), "and somebody who has none from now on")
}

// Where nobody can say whose an address is, nobody gets it.
func TestNobodyGetsAnAddressThatCannotBeAskedAbout(t *testing.T) {
	unreachable := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN("postgres://nobody@127.0.0.1:1/none?sslmode=disable"))), pgdialect.New())
	t.Cleanup(func() { _ = unreachable.Close() })
	for what, eng := range map[string]*MemQLEngine{"no database": newQuietEngine(t), "one that does not answer": newQuietEngineOn(t, unreachable)} {
		err := eng.refuseAddressOfSomebody(personCtx("ana", "admin"), "new", map[string]any{"primaryEmail": "new@example.test"}, writeMeta{})
		require.ErrorContains(t, err, "whose address it is cannot be read", what)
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
