-- THE LETTERS THAT SOMETHING WAITS FOR (component/memql/identity_letters.go). A letter is
-- written with what it is about, in one transaction, and a sign-in node that sends email takes
-- it from here.
--
--   kind               what it says.
--   about              the row that it is about, and
--   round              which request of that row.
--   recipient_user_id  who gets it. The address is read when it is sent.
--   due_at             when it goes out at the earliest.
--   tries, tried_at    how often a node took it, and when it last did. The more often, the
--                      later it is taken again.
--   settled_at         when it was settled, NULL while it is owed.
--   settled            how: 'sent', 'over' when nothing waits for it any more, or 'bounced' when
--                      it came back. That says something of a letter that was sent before.
--   address            where it goes when that is not the reader's address of the day, and '' for
--                      any other and once it is settled.
--
-- No row holds a link that signs somebody in.
CREATE TABLE identity_letter (
 id text PRIMARY KEY,
 kind text NOT NULL,
 about text NOT NULL,
 round text NOT NULL,
 recipient_user_id text NOT NULL,
 due_at timestamptz NOT NULL,
 tries integer NOT NULL DEFAULT 0,
 tried_at timestamptz,
 settled_at timestamptz,
 settled text,
 address text NOT NULL DEFAULT ''
);
CREATE INDEX identity_letter_owed ON identity_letter (due_at) WHERE settled_at IS NULL;
