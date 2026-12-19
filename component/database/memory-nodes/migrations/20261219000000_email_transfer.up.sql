-- Ephemeral challenges scoped to an existing browser email request. The
-- mailbox link and requesting browser cookie never enter this table.
CREATE TABLE identity_email_transfers (
    request_id text PRIMARY KEY,
    code_hash text NOT NULL,
    remaining smallint NOT NULL CHECK (remaining BETWEEN 0 AND 5),
    expires_at timestamptz NOT NULL
);
CREATE INDEX identity_email_transfers_expiry ON identity_email_transfers (expires_at);
