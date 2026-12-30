package memql

// account_assignment_write.go -- the statements the assignment of existing rows
// writes with (account_assignment.go): the account stamped into a row's newest
// version in place, the account lists held to the row's own account, and the
// conflicts recorded with their candidates. The governed move (account_move.go)
// and the job's follow and re-apply rules write a row's account through the
// same stamp statement, so every in-place account write, and every compressed
// chunk it reaches, is handled one way.
//
// # In place, guarded, and silent
//
// The stamp updates rows by primary key, (id, "createdAt"), so only the version
// the batch judged is touched, and it is guarded on the row still holding the
// account it was read with (assignmentWrite.From: none, for the assignment), so
// a write that changed the row's account since the batch read it is never
// overwritten. The list trim is the one statement that touches older versions
// (trimAccountLists), because every version of a row travels with it. Both are
// updates in place: they append no version and publish no event. Any error
// fails the batch. Both go through a batch day by day where its rows are old
// (database.PortionsByAge), and name the time in the statement, so that a
// compressed kind is not unpacked whole. Their transactions lift the limit on
// what may be unpacked.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lib/pq"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/database"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// assignmentWrite is one row's write: its key, the account to stamp, and the
// account the row must still hold for the stamp to land (From, bare; "" for
// none). The
// assignment writes with From "": it only ever gives an account to a row that
// has none. The move and the job's follow and re-apply rules write with the
// account they read the row in, so a row whose account changed since that read
// is left as it is: the same statement, guarded on what was read, for every
// in-place account write.
type assignmentWrite struct {
	ID      string `json:"id"`
	At      string `json:"at"`
	Account string `json:"account"`
	From    string `json:"held"`
}

type assignmentConflict struct {
	ID, Kind, Detail string
	// Candidates are the accounts the row could belong to, bare.
	Candidates []string
}

// applyAssignmentPlan writes a batch's decisions and returns its counts and
// whether any row changed: an account written, a list trimmed. fullPass says
// the batch belongs to a full pass, the only pass that trims older versions'
// lists (trimAccountLists).
//
// A row the follow rule carried, or the re-apply rule put back, gets a change
// record of its own, so its own followers follow: the record is also the
// request for their kinds' passes, which the job folds in at the start of its
// next call (account_follow.go). No batch writes a progress row of another
// kind.
func applyAssignmentPlan(ctx context.Context, tx bun.Tx, meta *memorynodes.Concept, plan []assignmentDecision, fullPass bool) (assignmentCounts, bool, error) {
	var counts assignmentCounts
	var writes []assignmentWrite
	var conflicts []assignmentConflict
	var placed []string
	for _, d := range plan {
		switch d.outcome {
		case outcomeKept:
			counts.kept++
			placed = append(placed, d.row.ID)
		case outcomeShared, outcomeLeftAlone, outcomeLeftOut, outcomeOwnerUnplaced:
			// The rows the job keeps without an account on purpose. None of
			// them counts as waiting, so none brings a full pass by itself.
			counts.shared++
		case outcomeWaiting:
			counts.waiting++
		case outcomeConflict:
			conflicts = append(conflicts, assignmentConflict{ID: d.row.ID, Kind: d.kind, Detail: d.detail, Candidates: d.candidates})
		}
		if d.outcome == outcomeAssigned {
			writes = append(writes, assignmentWrite{
				ID: d.row.ID, At: versionKey(d.row.At),
				Account: d.account, From: d.from,
			})
		}
	}

	changed, stampedIDs, err := writeAssignments(ctx, tx, meta.Name, writes)
	if err != nil {
		return counts, false, err
	}
	for _, w := range writes {
		if w.Account != "" {
			counts.assigned++
			placed = append(placed, w.ID)
		}
	}
	counts.conflicts = len(conflicts)

	stamped := map[string]bool{}
	for _, id := range stampedIDs {
		stamped[id] = true
	}
	for _, d := range plan {
		if !d.carried || !stamped[d.row.ID] {
			continue
		}
		if err := EnqueueAccountFollow(ctx, tx, AccountRowRef{Concept: meta.Name, ID: d.row.ID}, d.from, d.account); err != nil {
			return counts, false, err
		}
	}

	if fullPass && conceptDeclaresField(meta, accountListField) {
		trimmed, err := trimAccountLists(ctx, tx, meta.Name, listTrimsFor(plan, writes))
		if err != nil {
			return counts, false, err
		}
		changed += trimmed
	}

	if err := recordAssignmentConflicts(ctx, tx, meta.Name, conflicts); err != nil {
		return counts, false, err
	}
	if err := resolveAssignmentConflicts(ctx, tx, meta.Name, placed); err != nil {
		return counts, false, err
	}
	return counts, changed > 0, nil
}

// listTrim is a row whose every version's list is held to its own account, or one such version.
type listTrim struct {
	ID      string `json:"id"`
	At      string `json:"at"` // of the version, once listTrimsNeeded has found it
	Account string `json:"account"`
}

// listTrimsFor is the rows of a batch whose lists the job holds to their
// account: those that have one (kept, or assigned now) and tombstones, which
// are decided by their newest version like any row. A row with no account yet
// (waiting, left alone, shared, in conflict, an owner in no account) is left as
// it is until it gets one: trimming it now would empty a list that may still be
// what files it.
func listTrimsFor(plan []assignmentDecision, writes []assignmentWrite) []listTrim {
	assigned := map[string]string{}
	for _, w := range writes {
		if w.Account != "" {
			assigned[w.ID] = w.Account
		}
	}
	var out []listTrim
	for _, d := range plan {
		switch {
		case d.outcome == outcomeKept:
			out = append(out, listTrim{ID: d.row.ID, Account: bareAccount(d.row.Payload[accountField])})
		case d.outcome == outcomeAssigned && assigned[d.row.ID] != "":
			out = append(out, listTrim{ID: d.row.ID, Account: assigned[d.row.ID]})
		case d.outcome == outcomeSkip:
			out = append(out, listTrim{ID: d.row.ID, Account: bareAccount(d.row.Payload[accountField])})
		}
	}
	return out
}

// trimAccountLists holds the list of EVERY version of each row to the row's own
// account: the account when the list names it (either spelling), otherwise
// empty. Older versions too, because every version of a row travels with it and
// no file may carry another account's id through a list. In place, like the
// stamp, and guarded on the list not already being as the rule leaves it, so
// running it twice changes nothing.
func trimAccountLists(ctx context.Context, tx bun.Tx, concept string, trims []listTrim) (int, error) {
	needed, err := listTrimsNeeded(ctx, tx, concept, trims)
	if err != nil {
		return 0, err
	}
	changed := 0
	for _, portion := range database.PortionsByAge(needed, func(t listTrim) time.Time { return versionTime(t.At) }) {
		n, err := trimPortion(ctx, tx, concept, portion)
		if err != nil {
			return 0, err
		}
		changed += n
	}
	return changed, nil
}

func trimPortion(ctx context.Context, tx bun.Tx, concept string, portion database.AgePortion[listTrim]) (int, error) {
	raw, err := json.Marshal(portion.Rows)
	if err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE "MemoryNodes" AS n
		   SET payload = jsonb_set(n.payload, '{accountIds}',
		         CASE WHEN k.account <> '' AND (jsonb_exists(n.payload->'accountIds', k.account)
		                                    OR jsonb_exists(n.payload->'accountIds', ? || k.account))
		              THEN jsonb_build_array(k.account) ELSE '[]'::jsonb END)
		  FROM jsonb_to_recordset(?::jsonb) AS k(id text, at timestamptz, account text)
		 WHERE n.concept = ? AND n.id = k.id AND n."createdAt" = k.at
		   AND n."createdAt" BETWEEN ? AND ?
		   AND jsonb_typeof(n.payload->'accountIds') = 'array'
		   AND n.payload->'accountIds' <> '[]'::jsonb
		   AND n.payload->'accountIds' <> jsonb_build_array(k.account)`,
		accountCanonicalPrefix, string(raw), concept, portion.From, portion.To)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// listTrimsNeeded narrows a batch's trims to the versions whose list is neither
// empty nor the row's own account: one array-shaped read for the batch, so the
// write touches only versions that need it, each by its full key, and a row
// already as the rule leaves it costs no write.
func listTrimsNeeded(ctx context.Context, tx bun.Tx, concept string, trims []listTrim) ([]listTrim, error) {
	if len(trims) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(trims))
	accounts := make([]string, 0, len(trims))
	byID := make(map[string]listTrim, len(trims))
	for _, t := range trims {
		ids = append(ids, t.ID)
		accounts = append(accounts, t.Account)
		byID[t.ID] = t
	}
	rows, err := tx.Tx.QueryContext(ctx, `SELECT n.id, n."createdAt" FROM "MemoryNodes" n
		  JOIN unnest($2::text[], $3::text[]) AS k(id, account) ON k.id = n.id
		 WHERE n.concept = $1 AND n.id = ANY($2::text[])
		   AND jsonb_typeof(n.payload->'accountIds') = 'array'
		   AND n.payload->'accountIds' <> '[]'::jsonb
		   AND n.payload->'accountIds' <> jsonb_build_array(k.account)`, concept, pq.Array(ids), pq.Array(accounts))
	if err != nil {
		return nil, fmt.Errorf("account assignment: reading the lists of %s: %w", concept, err)
	}
	defer rows.Close()
	var out []listTrim
	for rows.Next() {
		var id string
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		trim := byID[id]
		trim.At = versionKey(at)
		out = append(out, trim)
	}
	return out, rows.Err()
}

// versionKey formats a version's createdAt for the key list writeAssignments
// matches on.
func versionKey(at time.Time) string {
	return at.UTC().Format("2006-01-02T15:04:05.999999Z07:00")
}

// versionTime reads what versionKey wrote.
func versionTime(key string) time.Time {
	at, _ := time.Parse(time.RFC3339Nano, key)
	return at
}

// writeAssignments is the stamp. It returns how many versioned rows it changed,
// and their ids, which is what a write guarded on `held` needs: a row whose
// account changed since it was read is not among them. It reads nothing: the
// rows were chosen by the batch, and FROM names the batch's own key list.
//
// The versioned row is matched by its full key, so only the judged version
// changes. THE LIST GOES WITH THE ACCOUNT, in the same statement: on a kind that
// carries `accountIds`, a list that named any account becomes exactly the new
// one, and an empty list stays empty. The list decides who may read the row, so
// members of the account a row left must stop reading it when it leaves, not at
// the next full pass (trimAccountLists holds the older versions there). A kind
// with no list has no such key, and the CASE leaves it alone.
func writeAssignments(ctx context.Context, tx bun.Tx, concept string, writes []assignmentWrite) (int, []string, error) {
	var stamped []string
	for _, portion := range database.PortionsByAge(writes, func(w assignmentWrite) time.Time { return versionTime(w.At) }) {
		ids, err := writePortion(ctx, tx, concept, portion)
		if err != nil {
			return 0, nil, err
		}
		stamped = append(stamped, ids...)
	}
	return len(stamped), stamped, nil
}

func writePortion(ctx context.Context, tx bun.Tx, concept string, portion database.AgePortion[assignmentWrite]) ([]string, error) {
	raw, err := json.Marshal(portion.Rows)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `UPDATE "MemoryNodes" AS n
		   SET payload = CASE WHEN jsonb_typeof(n.payload->'accountIds') = 'array' AND n.payload->'accountIds' <> '[]'::jsonb
		                 THEN jsonb_set(jsonb_set(n.payload, '{accountId}', to_jsonb(k.account), true), '{accountIds}', jsonb_build_array(k.account))
		                 ELSE jsonb_set(n.payload, '{accountId}', to_jsonb(k.account), true) END
		  FROM jsonb_to_recordset(?::jsonb) AS k(id text, at timestamptz, account text, held text)
		 WHERE k.account <> '' AND n.concept = ? AND n.id = k.id AND n."createdAt" = k.at
		   AND n."createdAt" BETWEEN ? AND ?
		   AND COALESCE(n.payload->>'accountId', '') IN (k.held, CASE WHEN k.held = '' THEN '' ELSE ? || k.held END)
		RETURNING n.id`, string(raw), concept, portion.From, portion.To, accountCanonicalPrefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var stamped []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		stamped = append(stamped, id)
	}
	return stamped, rows.Err()
}

// recordAssignmentConflicts records rows the job will not guess at, with their
// candidates. A conflict found again keeps the time it was first found, takes
// the candidates found now, and is reopened if it had been marked resolved --
// unless an owner left it out, a decision the job never undoes. (The rules
// already leave such a row alone; the guard holds should a left-out row's
// conflict be of another kind than the one found now.)
func recordAssignmentConflicts(ctx context.Context, tx bun.Tx, concept string, conflicts []assignmentConflict) error {
	for _, c := range conflicts {
		candidates := c.Candidates
		if candidates == nil {
			candidates = []string{} // the column is NOT NULL, and a nil array is NULL
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO account_assignment_conflict (concept, row_id, kind, detail, candidates)
			VALUES (?, ?, ?, ?, ?::text[])
			ON CONFLICT (concept, row_id, kind) DO UPDATE
			   SET detail = EXCLUDED.detail, candidates = EXCLUDED.candidates, resolved_at = NULL
			 WHERE account_assignment_conflict.left_out_at IS NULL`,
			concept, c.ID, c.Kind, c.Detail, pq.Array(candidates)); err != nil {
			return fmt.Errorf("account assignment: recording a conflict on %s: %w", c.ID, err)
		}
	}
	return nil
}

// resolveAssignmentConflicts marks the open conflicts of rows that now have an
// account as resolved: somebody placed the row, or what made it ambiguous went
// away and the job assigned it.
func resolveAssignmentConflicts(ctx context.Context, tx bun.Tx, concept string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE account_assignment_conflict SET resolved_at = clock_timestamp()
		WHERE concept = ? AND row_id = ANY(?::text[]) AND resolved_at IS NULL`, concept, pq.Array(ids))
	return err
}
