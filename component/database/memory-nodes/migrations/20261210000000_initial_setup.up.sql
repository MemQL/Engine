-- The engine's tables, written new for a brand-new database: the shape the
-- tables have today, with no history behind them. The TimescaleDB extension is
-- created before any migration runs, and the hook after the migrations makes
-- both tables hypertables and gives "MemoryNodes" its chunk width and its
-- compression (timescaledb.go).

-- Every version of every node, append-only: a write is a new row, and the
-- latest row of an id is the node.
CREATE TABLE "MemoryNodes" (
    id TEXT NOT NULL,
    "createdAt" TIMESTAMPTZ NOT NULL,
    "createdBy" TEXT NOT NULL,
    schema JSONB NOT NULL,
    payload JSONB NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}',
    "type" TEXT NOT NULL DEFAULT 'object',
    concept TEXT NOT NULL,
    provenance JSONB NOT NULL DEFAULT '{"kind":"system","name":"migration-bootstrap"}',
    PRIMARY KEY (id, "createdAt")
);

-- One version of an id by time, and the latest version of an id.
CREATE INDEX memory_nodes_id_created_at_desc_idx
    ON "MemoryNodes" (id, "createdAt" DESC);

-- The latest row of every id of one concept, which is what a concept read
-- asks for: SELECT DISTINCT ON (id) ... WHERE concept = $1 ORDER BY id,
-- "createdAt" DESC.
CREATE INDEX memory_nodes_concept_id_created_at_desc_idx
    ON "MemoryNodes" (concept, id, "createdAt" DESC);

CREATE INDEX memory_nodes_concept_idx
    ON "MemoryNodes" (concept);

-- The same shape for nodes whose payload is a secret, kept apart.
CREATE TABLE "SecretMemoryNodes" (
    id TEXT NOT NULL,
    "createdAt" TIMESTAMPTZ NOT NULL,
    "createdBy" TEXT NOT NULL,
    schema JSONB NOT NULL,
    payload JSONB NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}',
    "type" TEXT NOT NULL DEFAULT 'object',
    concept TEXT NOT NULL,
    provenance JSONB NOT NULL DEFAULT '{"kind":"system","name":"migration-bootstrap"}',
    PRIMARY KEY (id, "createdAt")
);

CREATE INDEX secret_memory_nodes_id_created_at_desc_idx
    ON "SecretMemoryNodes" (id, "createdAt" DESC);

CREATE INDEX secret_memory_nodes_concept_idx
    ON "SecretMemoryNodes" (concept);
