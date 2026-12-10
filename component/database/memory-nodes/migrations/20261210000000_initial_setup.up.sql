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

-- Every schema a row was written with, stored once. A schema version is
-- immutable content shared by every row that used it; a row keeps a reference
-- to it beside its $id, so telling a delete from a write needs no join, and a
-- read puts the exact version back (HydrateSchemas in memory-nodes).
CREATE TABLE memory_node_schemas (
    fingerprint text PRIMARY KEY,
    document jsonb NOT NULL
);

-- On every write an inline schema is stored once and replaced by its
-- reference, and a reference that is written must name a stored schema with
-- the same $id.
CREATE FUNCTION memory_node_compact_schema() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    schema_fingerprint text;
    stored jsonb;
BEGIN
    IF left(NEW.schema->>'$ref', 13) = 'memql-schema:' THEN
        schema_fingerprint := substr(NEW.schema->>'$ref', 14);
        SELECT document INTO stored FROM memory_node_schemas s WHERE s.fingerprint = schema_fingerprint;
        IF stored IS NULL OR NEW.schema->>'$id' IS DISTINCT FROM stored->>'$id' THEN
            RAISE EXCEPTION 'missing or mismatched memory-node schema reference %', schema_fingerprint;
        END IF;
        RETURN NEW;
    END IF;
    schema_fingerprint := encode(sha256(convert_to(NEW.schema::text, 'UTF8')), 'hex');
    INSERT INTO memory_node_schemas VALUES (schema_fingerprint, NEW.schema)
        ON CONFLICT DO NOTHING;
    SELECT document INTO stored FROM memory_node_schemas s WHERE s.fingerprint = schema_fingerprint;
    IF stored IS DISTINCT FROM NEW.schema THEN
        RAISE EXCEPTION 'memory-node schema fingerprint collision';
    END IF;
    NEW.schema := jsonb_build_object('$ref', 'memql-schema:' || schema_fingerprint);
    IF stored ? '$id' THEN
        NEW.schema := NEW.schema || jsonb_build_object('$id', stored->'$id');
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER memory_node_shared_schema BEFORE INSERT OR UPDATE OF schema
    ON "MemoryNodes" FOR EACH ROW EXECUTE FUNCTION memory_node_compact_schema();
CREATE TRIGGER secret_memory_node_shared_schema BEFORE INSERT OR UPDATE OF schema
    ON "SecretMemoryNodes" FOR EACH ROW EXECUTE FUNCTION memory_node_compact_schema();
