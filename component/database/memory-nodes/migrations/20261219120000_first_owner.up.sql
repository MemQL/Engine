-- Pending installer handoff. Only a digest of each bearer value is kept.
-- All changes take the same advisory lock as the existing owner ceremony.
CREATE TABLE identity_first_owner (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    origin text NOT NULL,
    state jsonb NOT NULL
);
