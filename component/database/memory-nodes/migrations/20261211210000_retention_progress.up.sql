-- The declared retention sweep's progress: one row per policy, with the
-- cursor it has reached and a fenced lease. Mutable maintenance state, never a
-- versioned graph row. The fence keeps a slow claimant whose lease expired
-- from deleting or advancing the batch of the replica that took over.
CREATE TABLE concept_retention_progress (
    policy text PRIMARY KEY,
    cursor_at timestamptz,
    cursor_id text NOT NULL DEFAULT '',
    generation bigint NOT NULL DEFAULT 0,
    lease_until timestamptz NOT NULL DEFAULT '-infinity'
);

-- The closed-chunk compaction's progress (component/retention/compact.go):
-- one row per closed "MemoryNodes" or "SecretMemoryNodes" chunk the pass has
-- looked at, keyed by the chunk's schema-qualified name. Mutable maintenance
-- state, never a versioned graph row.
--
-- A measurement (the live bytes a full heap scan found) is reused while the
-- chunk's size and its insert/update/delete counter still read what they read
-- when it was taken, so an unchanged chunk is never scanned twice; a retention
-- delete moves the counter and the next pass measures again. The attempt
-- columns hold the last rewrite's outcome and the consecutive failures a chunk
-- backs off by.
CREATE TABLE chunk_compaction_progress (
    chunk text PRIMARY KEY,
    hypertable text NOT NULL DEFAULT '',
    measured_at timestamptz,
    measured_total_bytes bigint,
    measured_index_bytes bigint,
    measured_changes bigint,
    live_bytes bigint,
    live_rows bigint,
    measure_failed_at timestamptz,
    attempted_at timestamptz,
    outcome text NOT NULL DEFAULT '',
    detail text NOT NULL DEFAULT '',
    failures integer NOT NULL DEFAULT 0,
    compacted_at timestamptz
);
