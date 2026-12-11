-- The tables of account ownership: the job that gives rows their account, the
-- record of every move of a row between accounts, the people the primary
-- account answers for, the outbox of account notices, and the account each
-- sign-in session acts in. Mutable state of the cluster's own; none of it is a
-- versioned graph row. Also the read of one row's newest version.

-- The rows of an account: ((payload->>'accountId'), concept), partial on a
-- present, non-empty account. "Every row of this account, concept by concept"
-- is this index's leading range. Rows with no account are left out: nothing
-- looks a row up by "no account".
CREATE INDEX idx_memorynodes_account ON "MemoryNodes" ((payload->>'accountId'), concept)
 WHERE (payload->>'accountId') IS NOT NULL AND (payload->>'accountId') <> '';

-- THE ASSIGNMENT JOB. One row per engine-managed concept. A call claims one
-- row FOR UPDATE SKIP LOCKED and walks at most 500 of the concept's ids in the
-- same transaction that moves the cursor, so a crash rolls both back and any
-- replica resumes from the last committed batch; the row lock is the lease.
--
--  cursor_id, cursor_at   where the current pass stands. A full pass walks ids
--                         in order (cursor_id); a later pass walks the versions
--                         written since verified_through in ("createdAt", id)
--                         order (both).
--  verified_through       the START of the last finished pass: every row whose
--                         newest version is older was judged. Never the finish
--                         time, which would skip rows written during the pass.
--                         NULL until the first full pass finishes.
--  pass_full              whether the current or next pass walks every id.
--  full_pass_at           the safe point of the last finished full pass: the
--                         earlier of its start and its late-commit horizon,
--                         so everything committed before it was read by that
--                         pass. A full pass is due again a day after it, for
--                         rows that were waiting on a parent; a requested pass
--                         is pending, and a change record unsettled, until a
--                         full pass finishes whose safe point is later.
--  full_pass_requested_at a request for a full pass of the concept, honored at
--                         once when it is newer than the last full pass.
--  full_pass_started_at   when the last finished full pass began. A change
--                         record still unsettled after a full pass that began
--                         after it was held back by a transaction that was
--                         open, and another full pass changes nothing until
--                         that transaction has ended. NULL until a full pass
--                         finishes.
--  pass_horizon_at        the start of the oldest transaction any batch of the
--                         current pass saw open. A row inserted by a
--                         transaction still open is invisible to the pass
--                         reading past it, so at the pass's end
--                         verified_through is the earlier of the pass's start
--                         and this. NULL when no batch saw one; reset when a
--                         pass starts.
--  pass_started_at/_finished_at, next_at
--                         when the current pass began, when the last one ended,
--                         and when the row may next be claimed (a minute after
--                         a pass ends, at once while one is under way).
--  assigned, kept, shared, conflicts
--                         the judgments of the CURRENT pass, reset when a pass
--                         starts, so a finished row reads as its last pass.
--  waiting                rows left waiting on a parent by the last FULL pass
--                         plus any found waiting since; reset only when a full
--                         pass starts. A concept is walked in full again only
--                         while this is above zero, a day after its last full
--                         pass; one with nothing waiting is never re-walked.
--  batch_size             this concept's own bound on a batch, at most 500. A
--                         batch that fails (a deadline, a statement timeout)
--                         halves it, floor 1, and pushes next_at 30 seconds out
--                         so other concepts go on; a batch that succeeds grows
--                         it back by a quarter.
CREATE TABLE account_assignment_progress (
 concept text PRIMARY KEY,
 cursor_at timestamptz,
 cursor_id text,
 verified_through timestamptz,
 pass_full boolean NOT NULL DEFAULT true,
 full_pass_at timestamptz,
 full_pass_requested_at timestamptz,
 full_pass_started_at timestamptz,
 pass_horizon_at timestamptz,
 assigned bigint NOT NULL DEFAULT 0,
 kept bigint NOT NULL DEFAULT 0,
 conflicts bigint NOT NULL DEFAULT 0,
 shared bigint NOT NULL DEFAULT 0,
 waiting bigint NOT NULL DEFAULT 0,
 batch_size integer NOT NULL DEFAULT 500 CHECK (batch_size >= 1),
 pass_started_at timestamptz,
 pass_finished_at timestamptz,
 next_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- The rows the job does not guess at, each left without an account until an
-- owner places it. One row per (concept, row, kind of conflict), so finding the
-- same conflict on a later pass records nothing new. candidates are the
-- accounts the row could belong to, so "does a conflict name this account" is
-- a lookup and not a reading of the prose in detail. left_out_at and
-- left_out_by record an owner's decision that the row stays in no account for
-- good.
CREATE TABLE account_assignment_conflict (
 concept text NOT NULL,
 row_id text NOT NULL,
 kind text NOT NULL,
 detail text NOT NULL DEFAULT '',
 candidates text[] NOT NULL DEFAULT '{}',
 found_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 resolved_at timestamptz,
 left_out_at timestamptz,
 left_out_by text NOT NULL DEFAULT '',
 PRIMARY KEY (concept, row_id, kind)
);

-- WHAT WAS MOVED. One row per root the governed act moved or placed, and one
-- per list row a person re-tagged. A move writes the account on a stored
-- version in place and appends no version, so this table and the audit trail
-- are the only record that it happened. Lines are never deleted: the job reads
-- a row's latest line for as long as the row exists. from_account is empty for
-- a row that was placed (it had no account). followers is the number of rows
-- tied to a placed root that were placed with it in the same call.
CREATE TABLE account_row_moves (
 id bigserial PRIMARY KEY,
 concept text NOT NULL,
 row_id text NOT NULL,
 from_account text NOT NULL DEFAULT '',
 to_account text NOT NULL,
 moved_by text NOT NULL,
 moved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 followers bigint NOT NULL DEFAULT 0,
 note text NOT NULL DEFAULT ''
);
CREATE INDEX account_row_moves_to_idx ON account_row_moves (to_account, moved_at DESC, id);
CREATE INDEX account_row_moves_from_idx ON account_row_moves (from_account, moved_at DESC, id);
-- The job reads a batch of rows' latest lines by concept and id, to put back a
-- row whose newest version names the account it was moved out of.
CREATE INDEX account_row_moves_row_idx ON account_row_moves (concept, row_id, moved_at DESC, id DESC);

-- FOLLOWERS FOLLOW. One change record per row whose recorded account changed
-- from one account to another (a moved root, a re-tagged list row, a kind's own
-- mutation, and each row the job carried): the rows that hang off it in the
-- account it left take the new one.
--
--  parent_concept, parent_id   the row whose account changed.
--  from_account, to_account    the account it left and the one it went to.
--  created_at                  when the record was written, inside the
--                              transaction that changed the row.
--  seen_at                     when the job first read the record, which it can
--                              only do once that transaction has committed.
--                              A record carries the rows that existed before
--                              this moment, and none until it is set.
--  done_at                     set when every kind that can hang off the row
--                              has finished a full pass that could see the
--                              record.
--
-- Records are never deleted: a record is a fact the job may need for as long
-- as the row exists.
CREATE TABLE account_follow_tasks (
 id bigserial PRIMARY KEY,
 parent_concept text NOT NULL,
 parent_id text NOT NULL,
 from_account text NOT NULL DEFAULT '',
 to_account text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 seen_at timestamptz,
 done_at timestamptz
);
-- Records not settled: the job's settling, and the records it has not seen yet.
CREATE INDEX account_follow_tasks_pending_idx ON account_follow_tasks (parent_concept, created_at) WHERE done_at IS NULL;
-- The job reads a batch of parents' records by concept and id.
CREATE INDEX account_follow_tasks_parent_idx ON account_follow_tasks (parent_concept, parent_id);

-- THE ACCOUNT NOTICES OUTBOX. A change to a client account that its people
-- must hear about (its owner replaced or handed on, somebody placed in it)
-- writes its notice here in the same transaction as the change, so a notice
-- exists exactly when the change it announces committed. Nothing is sent by
-- the writer.
--
--   id                 a short id.
--   account_id         the account the notice is about, bare.
--   kind               which notice. The closed set is the engine's, so there
--                      is no CHECK and a later kind needs no migration; an
--                      engine claims only the kinds it has words for.
--   recipient_user_id  the person told, bare. Their name and address are read
--                      from their user row when the notice is claimed, never
--                      stored here.
--   facts              what happened, as JSON.
--   created_at         when the change committed; notices go oldest first.
--   tried_at           when a pass last claimed it. A claim stamps it in the
--                      same statement that takes the row, so two replicas
--                      never take one row, and a notice whose send failed is
--                      left alone for half an hour from it.
--   sent_at            when it was settled; NULL while it is owed.
--   settled            how: 'sent', or 'nobody' when nobody could be told.
CREATE TABLE account_notice (
 id text PRIMARY KEY,
 account_id text NOT NULL,
 kind text NOT NULL,
 recipient_user_id text NOT NULL,
 facts jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 tried_at timestamptz,
 sent_at timestamptz,
 settled text
);
-- The claim: the owed rows, oldest first.
CREATE INDEX account_notice_owed ON account_notice (created_at) WHERE sent_at IS NULL;

-- THE DAY-ONE LIST. Every person belongs to an account. The people in no
-- account when the engine first runs are recorded once, by the required
-- accounts pass; a person in no account who arrives later is not on the list.
--
-- account_required_state  one row. listed_at is set in the transaction that
--                         writes the list, so a pass stopped half way left
--                         nothing and runs again; once set, the pass answers
--                         done and writes nothing.
-- account_required_list   one row per person who was in no account when the
--                         list was recorded, by bare user id. Rows are never
--                         removed.
CREATE TABLE account_required_state (
 id boolean PRIMARY KEY DEFAULT true CHECK (id),
 listed_at timestamptz
);
INSERT INTO account_required_state DEFAULT VALUES;
CREATE TABLE account_required_list (
 user_id text PRIMARY KEY,
 listed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- THE ACCOUNT EACH SIGN-IN SESSION ACTS IN, and each person's last account.
-- Plain tables, not fields of a concept: every token refresh rewrites the
-- session's row, and a node of the previous release refuses to rewrite a row
-- carrying a field its schema does not declare, which would sign people out
-- during a rolling deploy. Neither table travels with an account or is backed
-- up as data: a restored cluster starts each session again from the engine's
-- default rules.
--
-- session_account    one row per sign-in session. session_id is the bare id of
--                    the session row, the access token's sid claim. account_id
--                    is a bare account id, and empty means no account. set_by
--                    says how the account was chosen: default, chosen or door.
-- account_last_used  one row per person: the account they last switched to.
CREATE TABLE session_account (
 session_id text PRIMARY KEY,
 user_id text NOT NULL,
 account_id text NOT NULL DEFAULT '',
 set_by text NOT NULL CHECK (set_by IN ('default', 'chosen', 'door')),
 set_at timestamptz NOT NULL
);
CREATE INDEX session_account_user_idx ON session_account (user_id);
CREATE TABLE account_last_used (
 user_id text PRIMARY KEY,
 account_id text NOT NULL,
 set_at timestamptz NOT NULL
);

-- memql_latest_node is one row's newest version, at or before as_of when one
-- is given: the read of a request that pins one row. STABLE, so its two reads
-- share the calling statement's snapshot: the newest instant of the id, then
-- the version at that instant.
--
-- The first read matches the id with = ANY and sorts by the id first.
-- TimescaleDB's ordered append needs the time column first, so it is ruled
-- out, and PostgreSQL's merge reads each chunk through an index the id leads:
-- one probe per chunk, the id's newest entry from each and no other row's.
-- = ANY keeps PostgreSQL from treating the id as a constant and dropping it
-- from the sort. The second read carries the instant found, so TimescaleDB
-- plans the one chunk that holds it.
--
-- One generic plan for every id, and an invoker function: row admission is the
-- engine caller's.
CREATE FUNCTION memql_latest_node(wanted_id text, as_of timestamptz DEFAULT NULL)
RETURNS SETOF "MemoryNodes"
LANGUAGE plpgsql STABLE
SET plan_cache_mode = force_generic_plan
AS $$
DECLARE
    newest_at timestamptz;
BEGIN
    SELECT "createdAt" INTO newest_at
    FROM "MemoryNodes"
    WHERE id = ANY (ARRAY[wanted_id])
      AND "createdAt" <= coalesce(as_of, 'infinity'::timestamptz)
    ORDER BY id DESC, "createdAt" DESC
    LIMIT 1;
    IF NOT FOUND THEN RETURN; END IF;
    RETURN QUERY EXECUTE
        'SELECT * FROM "MemoryNodes" WHERE id = $1 AND "createdAt" = $2 LIMIT 1'
        USING wanted_id, newest_at;
END
$$;
