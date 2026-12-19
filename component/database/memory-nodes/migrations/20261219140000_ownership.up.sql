-- Private handoff and reminder state for the primary organization.
-- The account and identity rows remain authoritative for the two assignments.
CREATE TABLE identity_ownership (
    account_id text PRIMARY KEY,
    state jsonb NOT NULL
);
