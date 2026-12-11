-- The tables of sign-in: mutable state of the cluster's own, none of it a
-- versioned graph row.

-- The first owner's enrollment. Enrollment authority is not an identity
-- session: unfinished claims stay durable across replicas, and a verified
-- attestation is kept before any graph write. At most one claim is reserved.
CREATE TABLE identity_bootstrap_enrollment (
    token_hash text PRIMARY KEY,
    payload jsonb NOT NULL,
    reserved boolean NOT NULL DEFAULT false,
    expires_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX identity_bootstrap_single_owner
    ON identity_bootstrap_enrollment (reserved) WHERE reserved;

-- A passkey ceremony's server-side state, for a short time. Internal to
-- sign-in and not a graph concept: it is never queried or broadcast to
-- clients, and DELETE ... RETURNING consumes an entry exactly once.
CREATE TABLE identity_webauthn_challenges (
    handle_hash text PRIMARY KEY,
    payload jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX identity_webauthn_challenges_expiry_idx
    ON identity_webauthn_challenges (expires_at, handle_hash);

-- One throttle claim per recipient of access-request notices, shared by the
-- identity replicas.
CREATE TABLE memql_access_request_notices (
    recipient text PRIMARY KEY,
    claimed_at timestamptz NOT NULL
);
