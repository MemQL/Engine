-- Nobody's data is erased while a row has no ended_at (component/memql, erasing_waits.go).
CREATE TABLE erasing_waits (
    since timestamptz PRIMARY KEY,
    why text NOT NULL,
    ended_at timestamptz,
    ended_by text
);
CREATE UNIQUE INDEX erasing_waits_once ON erasing_waits ((true)) WHERE ended_at IS NULL;
