-- THE WAYS BACK THAT A MANAGER STARTS (component/memql/way_back.go): a link for the Owner of
-- the instance who cannot sign in, and the instance itself when the Owner is gone.
--
--   kind             'link' or 'instance'.
--   owner_user_id    the Owner whom it is about, and
--   manager_user_id  the Manager who started it. Both by bare id.
--   asked_at         when it was started. A sign-in of the Owner after that ends it.
--   letter_at        when the sender accepted the last letter that tells the Owner, NULL until
--                    one did. One that came back is none. What has counted of 'instance' is
--                    read from its letters (identity_letter).
--   link_id          the link that was made last (v1:identity:enrolmentToken, which has its
--                    hash alone), link_at when it went out, and link_ends_at when it is over.
--   ended_at, ended  when it was over, and how. NULL while it is open.
--
-- Everybody who writes a row holds the lock of all authority. A row that is open may be over
-- all the same: whoever reads it asks (wayBack.over).
CREATE TABLE identity_way_back (
 id text PRIMARY KEY,
 kind text NOT NULL,
 owner_user_id text NOT NULL,
 manager_user_id text NOT NULL,
 asked_at timestamptz NOT NULL,
 letter_at timestamptz,
 link_id text NOT NULL DEFAULT '',
 link_at timestamptz,
 link_ends_at timestamptz,
 ended_at timestamptz,
 ended text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX identity_way_back_open ON identity_way_back (kind) WHERE ended_at IS NULL;
