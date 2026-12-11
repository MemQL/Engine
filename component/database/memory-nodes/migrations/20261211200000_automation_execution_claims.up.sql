-- Claims of event-triggered automation runs: one row per run key, so of the
-- replicas that hear one event, only the first to insert the row runs it.
CREATE TABLE automation_execution_claims (
    automation_name text NOT NULL,
    dedup_key text NOT NULL,
    claimed_by text NOT NULL,
    claimed_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    PRIMARY KEY (automation_name, dedup_key)
);
CREATE INDEX idx_automation_execution_claims_claimed_at ON automation_execution_claims (claimed_at);
