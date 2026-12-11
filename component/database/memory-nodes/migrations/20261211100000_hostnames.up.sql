-- The instance's hostnames: which row of an app answers on each one. One row
-- per name, so two claims on a name cannot both be taken, whatever either
-- writer can see of the other's row.
CREATE TABLE instance_hostnames (
    hostname text PRIMARY KEY,
    holder text NOT NULL,
    claimed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX instance_hostnames_holder_idx ON instance_hostnames (holder);
