package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/component/provenance"
	"github.com/MemQL/Engine/core/publicerror"
)

// TWO WRITE RULES OF THE PLATFORM'S CONFIGURATION ROWS, THROUGH THE REQUEST
// HANDLER.
//
// component/memql holds both rules against the engine. This drives them through
// handleExecuteQuery, which is where a client's ExecuteQueryMsg lands: the named
// mutation the generated SDK exposes and the raw insert literal a concept
// browser can send, under client origin, as each role's stream.
//
//   - A CONFIGURATION VARIABLE's row is written by a cluster owner or by stamped
//     server code, and read by everyone signed in. Three gates stand on the
//     write and the test reads which one answered: the coarse data-plane gate
//     refuses a reader's write before the engine sees it, and everyone else
//     below the cluster owner is refused a mutation by the rank it asks for and
//     a raw insert by the concept's @serverWritten.
//   - A SOURCE CREDENTIAL's row is server-written: a person's own stream may
//     revoke their credential and nothing else.
//
// Skips (via openWireTestDB -> dbtest.Unreachable) when no Postgres is
// reachable; CI's db-tests lane sets MEMQL_REQUIRE_DB=1.

// wireConfigHarness is one engine and the session plumbing both tests share.
type wireConfigHarness struct {
	t      *testing.T
	eng    *memqlengine.MemQLEngine
	suffix string
	stored func(conceptName, id string) (versions int, payload map[string]any)
	// logs is each session's log, where a refusal's sentence is.
	logs map[*captureStream]*logLines
}

func newWireConfigHarness(t *testing.T) *wireConfigHarness {
	t.Helper()
	db := openWireTestDB(t)
	if _, err := memqlengine.LoadUnifiedConcepts(nil); err != nil {
		t.Fatalf("LoadUnifiedConcepts: %v", err)
	}
	eng, err := memqlengine.New(db)
	require.NoError(t, err)
	eng.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	require.NoError(t, eng.Init(concept.DefaultRegistry()))
	return &wireConfigHarness{
		t: t, eng: eng, suffix: fmt.Sprintf("wire-%d", time.Now().UnixNano()),
		logs: map[*captureStream]*logLines{},
		stored: func(conceptName, id string) (int, map[string]any) {
			t.Helper()
			var nodes []concept.MemoryNode
			err := db.NewSelect().Model(&nodes).Where("id = ?", conceptName+":"+id).Order("createdAt DESC").Scan(context.Background())
			require.NoError(t, err)
			if len(nodes) == 0 {
				return 0, nil
			}
			payload := map[string]any{}
			require.NoError(t, json.Unmarshal(nodes[0].Payload, &payload))
			return len(nodes), payload
		},
	}
}

// actor is a signed-in caller acting on the engine directly: the fixture's
// writer, never a stream under test.
func (h *wireConfigHarness) actor(who string, role auth.Role) context.Context {
	ctx := provenance.ContextWithProvenance(context.Background(), provenance.Direct("test:config-write-wire"))
	ctx = auth.ContextWithAccess(ctx, &auth.AccessContext{UserId: who, Role: role})
	return auth.ContextWithToken(ctx, &auth.TokenInfo{Subject: who})
}

// session is one role's stream, as the interceptor presents it: client origin
// on every request-derived context.
func (h *wireConfigHarness) session(who string, role auth.Role) (*streamSession, *captureStream) {
	log := &logLines{}
	logger := log.logger()
	cs := newCaptureStream(h.t)
	h.logs[cs] = log
	cs.ctx = auth.ContextWithClientOrigin(auth.ContextWithToken(context.Background(), &auth.TokenInfo{Subject: who}))
	return &streamSession{
		service: &service{engine: h.eng, logger: logger}, stream: cs, logger: logger,
		access:       &auth.AccessContext{UserId: who, Role: role},
		accessLoaded: true,
	}, cs
}

// outcome waits for a request's answer: the nodes it returned, or the refusal
// it got -- the sentence on the session's log under the reference the caller
// was sent with the fixed message.
func (h *wireConfigHarness) outcome(cs *captureStream, requestId string) (nodes int, payload map[string]any, refusal string) {
	h.t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		cs.mu.Lock()
		for _, m := range cs.sent {
			if qe := m.GetQueryError(); qe != nil && qe.GetRequestId() == requestId {
				cs.mu.Unlock()
				require.Equal(h.t, publicerror.Message, qe.GetError().GetMessage())
				lines := h.logs[cs].under(h.t, qe.GetError().GetMetadata()["errorId"])
				require.Len(h.t, lines, 1, "the refusal's reference names no one log line")
				return 0, nil, fmt.Sprint(lines[0]["message"])
			}
			if qr := m.GetQueryResult(); qr != nil && qr.GetRequestId() == requestId && qr.GetDone() {
				cs.mu.Unlock()
				got := qr.GetResult().GetBundle().GetNodes()
				if len(got) > 0 {
					payload = got[0].GetPayload().AsMap()
				}
				return len(got), payload, ""
			}
		}
		cs.mu.Unlock()
		time.Sleep(15 * time.Millisecond)
	}
	h.t.Fatalf("no answer for request %q within 8s", requestId)
	return 0, nil, ""
}

func TestVariableRowsOverTheStreamAreWrittenByTheClusterOwner(t *testing.T) {
	authtest.RolesDecide(t)
	h := newWireConfigHarness(t)
	// Every value rides through the parser's own quoter, never %q
	// (the parser's quote_test.go).
	quote := langparser.QuoteString
	const variable = "v1:platform:globalVariable"
	setVariable := func(id, name, value string) string {
		return fmt.Sprintf(`mutation setGlobalVariable(id: %s, name: %s, value: %s)`, quote(id), quote(name), quote(value))
	}

	// The row every stream below asks for, written by a cluster owner.
	seedId := "variable-wire-seed-" + h.suffix
	seedName := "VARIABLE_WIRE_SEED_" + strings.ToUpper(strings.ReplaceAll(h.suffix, "-", "_"))
	_, err := h.eng.Execute(h.actor("variable-wire-owner", auth.RoleOwner), setVariable(seedId, seedName, "set before any stream opened"))
	require.NoError(t, err, "seed the row")
	// The raw form, which answers a bundle of nodes this harness can read; the
	// named query's reach is component/memql's to hold.
	readSeed := fmt.Sprintf(`concept==%s && payload.name==%s`, variable, quote(seedName))

	const (
		byItsRank    = `requires the "owner" role or above`
		byTheConcept = "@serverWritten requires internal origin, or the cluster owner"
	)
	for _, tc := range []struct {
		role auth.Role
		// What the refusal names, of a mutation and of a raw insert; "" when the
		// write lands.
		mutation, raw string
	}{
		{auth.RoleReader, "data plane", "data plane"},
		{auth.RoleWriter, byItsRank, byTheConcept},
		{auth.RoleAdmin, byItsRank, byTheConcept},
		{auth.RoleDeveloper, byItsRank, byTheConcept},
		{auth.RoleOwner, "", ""},
	} {
		t.Run(string(tc.role), func(t *testing.T) {
			s, cs := h.session("variable-wire-"+string(tc.role), tc.role)

			// READS ARE NOT THIS RULE'S: every role's stream reads the row.
			driveGateQuery(t, s, "read", readSeed)
			nodes, payload, refusal := h.outcome(cs, "read")
			require.Empty(t, refusal, "a %s's stream could not read a variable", tc.role)
			require.Equal(t, 1, nodes, "a %s's stream did not read the variable row", tc.role)
			require.Equal(t, "set before any stream opened", payload["value"])

			role := string(tc.role)
			writes := []struct{ kind, id, query string }{
				{"named", "variable-wire-named-" + role + "-" + h.suffix,
					setVariable("variable-wire-named-"+role+"-"+h.suffix, "VARIABLE_WIRE_NAMED_"+strings.ToUpper(role), "written over the stream")},
				{"raw", "variable-wire-raw-" + role + "-" + h.suffix,
					fmt.Sprintf(`insert(%s, id=%s, payload={"name":%s,"value":"written over the stream","active":true})`,
						quote(variable), quote("variable-wire-raw-"+role+"-"+h.suffix), quote("VARIABLE_WIRE_RAW_"+strings.ToUpper(role)))},
				// Over the stored row: the write that would change what a name means.
				{"overwrite", seedId, setVariable(seedId, seedName, "overwritten by a "+role)},
			}
			for _, w := range writes {
				before, _ := h.stored(variable, w.id)
				driveGateQuery(t, s, w.kind, w.query)
				nodes, _, refusal := h.outcome(cs, w.kind)
				after, stored := h.stored(variable, w.id)
				refusedBy := tc.mutation
				if w.kind == "raw" {
					refusedBy = tc.raw
				}
				if refusedBy == "" {
					require.Empty(t, refusal, "a cluster owner's %s write was refused", w.kind)
					require.Equal(t, 1, nodes)
					require.Greater(t, after, before, "a cluster owner's %s write did not land", w.kind)
					continue
				}
				require.Contains(t, refusal, refusedBy, "a %s's %s write was not refused by the gate that owns it", tc.role, w.kind)
				require.Equal(t, before, after, "a %s's refused %s write reached the table", tc.role, w.kind)
				if w.kind == "overwrite" {
					require.Equal(t, "set before any stream opened", stored["value"], "a %s's refused write changed the stored value", tc.role)
				}
			}
		})
	}
}

// Where places decide the Owner and a Manager set a variable with the mutation, whose right
// lends them the write, and a member does not. The raw text stays the Owner's.
func TestAManagersStreamSetsAVariable(t *testing.T) {
	h := newWireConfigHarness(t)
	const variable = "v1:platform:globalVariable"
	for place, role := range map[auth.Place]auth.Role{auth.PlaceOwner: auth.RoleOwner, auth.PlaceManager: auth.RoleManager, auth.PlaceMember: auth.RoleMember} {
		t.Run(string(place), func(t *testing.T) {
			authtest.EverybodyIs(t, place)
			s, cs := h.session("v1:identity:user:variable-wire-"+string(place), role)
			named, raw := "named-"+string(place)+"-"+h.suffix, "raw-"+string(place)+"-"+h.suffix
			driveGateQuery(t, s, "named", fmt.Sprintf(`mutation setGlobalVariable(id: %q, name: "SHOWN", value: "x")`, named))
			nodes, _, refusal := h.outcome(cs, "named")
			if place == auth.PlaceMember {
				require.Contains(t, refusal, "requires the update on construct capability")
			} else {
				require.Empty(t, refusal)
				require.Equal(t, 1, nodes)
			}
			driveGateQuery(t, s, "raw", fmt.Sprintf(`insert(%q, id=%q, payload={"name":"SHOWN","value":"x"})`, variable, raw))
			_, _, refusal = h.outcome(cs, "raw")
			require.Equal(t, place == auth.PlaceOwner, refusal == "", refusal)
			for id, may := range map[string]bool{named: place != auth.PlaceMember, raw: place == auth.PlaceOwner} {
				versions, _ := h.stored(variable, id)
				require.Equal(t, may, versions > 0, id)
			}
		})
	}
}
