-- The replacement of the instance's master key: every stored value that the old
-- key opens is sealed again under the new one while the instance goes on
-- working (component/masterkey). One row is one replacement, and one at a time
-- is open. Mutable maintenance state, never a versioned graph row.
--
-- No key stands here. A key is named by its mark, which is made from it and
-- gives nothing of it away.
CREATE TABLE master_key_replacement (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The key that only opens, and the one that takes its place.
    from_mark text NOT NULL,
    to_mark text NOT NULL,
    started_by text NOT NULL,
    started_at timestamptz NOT NULL,
    -- When it ended, and whether that was before its end: somebody has turned the
    -- two keys round, and the next one brings back what this one had done.
    finished_at timestamptz,
    given_up boolean NOT NULL DEFAULT false,
    -- The pass that goes through everything, how many values of the old key it
    -- has found, how many of those it has sealed again, and the last place it is
    -- through with: a table, and in a table of records the end of a chunk's time
    -- range. No table: no pass is under way.
    pass int NOT NULL DEFAULT 0,
    pass_started_at timestamptz,
    pass_found bigint NOT NULL DEFAULT 0,
    pass_sealed bigint NOT NULL DEFAULT 0,
    position_table text,
    position_at timestamptz,
    -- The tables that this pass could not read or change so far, and those in
    -- which it left something because somebody had it in their hands: their names,
    -- one on a line.
    refused_by text,
    left_in text,
    -- The last time that a value of the old key was there, or could have come
    -- without anybody seeing it. The end has to be later.
    last_found_at timestamptz,
    -- How many values all passes have sealed again.
    sealed_again bigint NOT NULL DEFAULT 0,
    -- When the work last got on: a part of what is stored gone through, a value
    -- sealed again, a pass ended. A node that takes the work and comes no further
    -- does not count, nor does a part that was given up, nor a look at what one after
    -- this pass has gone through before: looked is how many parts that were at most.
    got_on_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    looked int NOT NULL DEFAULT 0,
    -- What keeps the old key in use, as the last whole pass and the look after it
    -- have seen it: the names of tables and views, and the nodes that have not held
    -- both keys all that time, one on a line. Behind the name of a table it says so
    -- when that can have rows which the server shows to nobody. While the database is
    -- set for a restore that stands in the place of the names, and nobody looks.
    held_by text,
    held_by_nodes text,
    -- The fenced lease of the node that does the work. The fence keeps a node
    -- whose lease ran out from writing anything after another has taken over.
    -- Between two passes nobody holds it, and it ends when the next may begin.
    generation bigint NOT NULL DEFAULT 0,
    lease_until timestamptz NOT NULL DEFAULT '-infinity'
);

CREATE UNIQUE INDEX master_key_replacement_open_idx
    ON master_key_replacement ((finished_at IS NULL)) WHERE finished_at IS NULL;

-- What stood under the old key: the kind and the id of each record, or the name
-- of a table and what tells its row from the others. Kept until a replacement
-- between other keys starts.
CREATE TABLE master_key_replaced_record (
    replacement bigint NOT NULL REFERENCES master_key_replacement (id) ON DELETE CASCADE,
    concept text NOT NULL,
    record text NOT NULL,
    PRIMARY KEY (replacement, concept, record)
);
