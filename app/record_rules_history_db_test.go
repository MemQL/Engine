package app

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/automations"
	"github.com/MemQL/Engine/component/events"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// WHAT A CALL LEAVES BEHIND.
//
// The store itself writes down each version that is added to it, changed in its place
// or taken away, of whatever kind and in whoever's name. So what a call did is read
// there and not from its answer. Then it is put back, and the next call is asked about
// the same rows.

// theRecords is the table of every record. What a call writes into another table counts
// too, but for those that a node keeps for itself, whoever calls: who had no account when
// it first looked, which node runs an automation, and the schemas that its rows share.
const theRecords = "MemoryNodes"

var keptForItself = []string{"account_required_list", "account_required_state", "automation_execution_claims", "memory_node_schemas"}

// change is one version of a row, or one line of another table.
type change struct {
	kind, id string // for a line of another table the name of that table, and no id
	by       string // in whose name the version is written
	// was is what the row said before, nil for a new one, and is what this version
	// says of it, nil where it was taken away.
	was, is map[string]any
	inPlace bool // a version that was there says something else now, or is gone
}

// byItself is true of a version that a node writes with nobody asking. In the names of
// what writes how it is, how the nodes it is connected to are and which of them are gone,
// that is a row about the instance's nodes and no other. And it is what an automation
// writes that a clock has started. A version says itself what started its automation, so
// one that somebody's write has started is theirs, whichever automation it is.
const byItself = `(now->>'createdBy' IN ('system:node-self-status-writer', 'system:node-status-writer', 'system:topology-reconciler') AND now->>'concept' LIKE 'v1:cluster:%'
	OR now->'provenance'->>'kind' = 'automation' AND now->'provenance'->>'trigger' = 'schedule') IS TRUE`

// writesDown has the store write down what happens to it from here on.
func (r *recordRules) writesDown(t *testing.T) {
	t.Helper()
	statements := []string{
		`CREATE TABLE written (seq bigserial PRIMARY KEY, what text, was jsonb, now jsonb)`,
		`CREATE FUNCTION write_down() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF current_setting('test.puts_back', true) IS DISTINCT FROM 'yes' THEN
				INSERT INTO written (what, was, now) VALUES (TG_ARGV[0],
					CASE WHEN TG_OP <> 'INSERT' THEN to_jsonb(OLD) END, CASE WHEN TG_OP <> 'DELETE' THEN to_jsonb(NEW) END);
			END IF;
			RETURN NULL;
		END $$`,
		`CREATE FUNCTION put_back(up_to bigint) RETURNS void LANGUAGE plpgsql AS $$ DECLARE one record; BEGIN
			PERFORM set_config('test.puts_back', 'yes', true);
			FOR one IN SELECT * FROM written WHERE seq <= up_to AND NOT ` + byItself + ` ORDER BY seq DESC LOOP
				IF one.now IS NOT NULL AND one.what = '` + theRecords + `' THEN
					DELETE FROM "` + theRecords + `" WHERE id = one.now->>'id' AND "createdAt" = (one.now->>'createdAt')::timestamptz;
				ELSIF one.now IS NOT NULL THEN
					EXECUTE format('DELETE FROM %I t WHERE to_jsonb(t) = $1', one.what) USING one.now;
				END IF;
				IF one.was IS NOT NULL THEN
					EXECUTE format('INSERT INTO %1$I SELECT * FROM jsonb_populate_record(NULL::%1$I, $1)', one.what) USING one.was;
				END IF;
			END LOOP;
			DELETE FROM written WHERE seq <= up_to;
		END $$`,
	}
	var tables []string
	require.NoError(t, r.db.NewRaw(`SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename`).Scan(context.Background(), &tables))
	for _, kept := range append([]string{theRecords}, keptForItself...) {
		require.Contains(t, tables, kept)
	}
	for _, table := range tables {
		if !slices.Contains(keptForItself, table) {
			statements = append(statements, fmt.Sprintf(`CREATE TRIGGER write_down AFTER INSERT OR UPDATE OR DELETE ON "%s" FOR EACH ROW EXECUTE FUNCTION write_down('%s')`, table, table))
		}
	}
	for _, statement := range statements {
		_, err := r.db.DB.ExecContext(context.Background(), statement)
		require.NoError(t, err, statement)
	}
	r.telling = beingTold()
}

// left is what the calls since it was last put back have done, but for what a node
// writes by itself. What somebody has started may go on when they have their answer, so
// where something is written it waits for that.
func (r *recordRules) left(t *testing.T) []change {
	t.Helper()
	found := r.writtenDown(t)
	if len(found) > 0 {
		r.settles(t)
		found = r.writtenDown(t)
	}
	return found
}

func (r *recordRules) writtenDown(t *testing.T) []change {
	t.Helper()
	var lines []struct {
		Seq      int64
		What     string
		Was, Now []byte
	}
	require.NoError(t, r.db.NewRaw(`SELECT seq, what, was, now FROM written WHERE NOT `+byItself+` ORDER BY seq`).Scan(context.Background(), &lines))
	read := func(raw []byte, into any) {
		if len(raw) > 0 {
			require.NoError(t, json.Unmarshal(raw, into), "%s", raw)
		}
	}
	var out []change
	for _, line := range lines {
		r.upTo = line.Seq
		one := change{kind: line.What, inPlace: len(line.Was) > 0}
		if line.What != theRecords {
			read(line.Was, &one.was)
			read(line.Now, &one.is)
			out = append(out, one)
			continue
		}
		var was, now struct {
			Concept, ID, CreatedBy string
			Payload                map[string]any
		}
		read(line.Was, &was)
		read(line.Now, &now)
		one.kind, one.id, one.by, one.was, one.is = now.Concept, now.ID, now.CreatedBy, was.Payload, now.Payload
		if len(line.Now) == 0 {
			one.kind, one.id = was.Concept, was.ID
		}
		if row := r.held[one.id]; row != nil && !one.inPlace {
			one.was = row.fields
		}
		out = append(out, one)
	}
	return out
}

// putBack has the records stand as they did before these changes, and the node read
// them again.
func (r *recordRules) putBack(t *testing.T, changes []change) {
	t.Helper()
	if len(changes) == 0 {
		return
	}
	_, err := r.db.ExecContext(context.Background(), `SELECT put_back(?)`, r.upTo)
	require.NoError(t, err)
	kinds := map[string]bool{}
	for _, one := range changes {
		if !kinds[one.kind] && one.id != "" {
			r.app.engine.InvalidateCacheForConcept(one.kind)
		}
		kinds[one.kind] = true
	}
	if kinds[roleKind] || kinds[rightKind] {
		require.NoError(t, r.app.engine.ReloadCapabilityCatalog(context.Background()))
	}
	for _, p := range r.askers {
		r.app.engine.ForgetSessionAccount(p.sid)
	}
}

// settles waits until the node has done what somebody's write started.
func (r *recordRules) settles(t *testing.T) {
	t.Helper()
	until(t, r.goesOn)
}

// goesOn says what the node still does of what somebody's write started.
func (r *recordRules) goesOn() string {
	still := beingTold()
	maps.DeleteFunc(still, func(id string, _ bool) bool { return r.telling[id] })
	if len(still) > 0 {
		return fmt.Sprintf("the node is still telling somebody of a change: %v", slices.Collect(maps.Keys(still)))
	}
	return ""
}

// tellsWhatStartedIt shows that what is left of a node's own writes goes by what has
// started them. One automation writes the same each time. It is left where something that
// somebody did has started it, at once or through another automation, and not where a
// clock has. And nothing has settled while the node is telling somebody of a write.
func (r *recordRules) tellsWhatStartedIt(t *testing.T) {
	const nodes, automation = "v1:cluster:node", "pruneStaleClusterNodes"
	ctx, node := context.Background(), 0
	scheduler := r.app.automationScheduler
	clock := automations.NewExecutor(automations.ExecutorOptions{Engine: r.app.engine, StepRegistry: r.app.stepRegistry, Logger: r.app.Logger})
	defer clock.Close()
	for _, one := range []struct {
		by    string
		start func() (*automations.AutomationExecution, error)
		left  bool
	}{
		{"an event", func() (*automations.AutomationExecution, error) {
			return scheduler.TriggerAutomationWithEvent(ctx, automation, &events.Event{Topic: events.TopicGraphNodeUpdated})
		}, true},
		{"another automation", func() (*automations.AutomationExecution, error) {
			return scheduler.TriggerAutomation(ctx, automation)
		}, true},
		{"a clock", func() (*automations.AutomationExecution, error) {
			return clock.Execute(ctx, scheduler.LookupAutomation(automation), automations.TriggeredBySchedule)
		}, false},
	} {
		// The node's own clock starts the same one now and then, and may come first.
		assert.Empty(t, within(patient, func() string {
			node++
			gone := fmt.Sprintf("gone%d", node)
			_, err := r.app.engine.Execute(standingWriter(), bareInsert(t, nodes, gone, map[string]any{
				"nodeType": "bff", "address": gone + ":9090", "health": "healthy", "lastSeen": time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339),
			}))
			require.NoError(t, err)
			done, err := one.start()
			require.NoError(t, err)
			require.Equal(t, "completed", done.Status, done.Error)
			require.Equal(t, "stopped", r.stored(t, nodes)[nodes+":"+gone]["health"])
			changes := r.left(t)
			r.putBack(t, changes)
			if left := slices.ContainsFunc(changes, func(one change) bool { return one.id == nodes+":"+gone && one.is["health"] == "stopped" }); left != one.left {
				return fmt.Sprintf("what %s has started is left: %t: %v", one.by, left, changes)
			}
			return ""
		}))
	}

	hears, may := make(chan struct{}), make(chan struct{})
	defer r.app.eventBus.Subscribe("test.told", func(events.Event) { close(hears); <-may })()
	r.app.eventBus.Publish(events.Event{Topic: "test.told"})
	<-hears
	assert.NotEmpty(t, r.goesOn(), "somebody is being told, and it says that nobody is")
	close(may)
	r.settles(t)
}

// beingTold are the goroutines in which a node's bus tells somebody of something, and the
// one in which the node reads its roles again when one of them has changed. The bus has
// one for everybody it tells, and an automation that a write starts runs in the one in
// which it is told.
func beingTold() map[string]bool {
	stacks := make([]byte, 1<<20)
	for {
		length := runtime.Stack(stacks, true)
		if length < len(stacks) {
			stacks = stacks[:length]
			break
		}
		stacks = make([]byte, 2*len(stacks))
	}
	out := map[string]bool{}
	for _, one := range strings.Split(string(stacks), "\n\n") {
		if strings.Contains(one, "created by github.com/MemQL/Engine/component/events.(*Bus).Publish") ||
			strings.Contains(one, "created by github.com/MemQL/Engine/component/memql.(*coalescedReloader).request") {
			id, _, _ := strings.Cut(one, " [")
			out[id] = true
		}
	}
	return out
}

// behind is the person whom a name stands for that a version is written in, or that a
// row has for somebody: their id, in the long or the short form, or their address.
func (r *recordRules) behind(name string) string {
	if long := personKind + ":" + memqlengine.BareShortId(name); r.held[long] != nil {
		return long
	}
	for id, row := range r.held {
		if name != "" && row.kind.Name == personKind && row.at("primaryEmail") == name {
			return id
		}
	}
	return ""
}
