# App discovery

A linked app calls `DiscoverySession` in a fresh organization read context.
It needs a signed-in person, the session's current account, the authority
store and a loaded registry. The Engine checks current role and membership
and derives the access revision. The request cannot select a different user
or account. If a session has switched on another connection, its previous
account binding is rejected even when both memberships remain active.
Discovery never writes an initial account choice. Return any read failure before publishing an answer.

`DiscoverableFunction` checks the Engine gates for a named construct. Keep
the registry entry in process. The provider must check its own runtime,
subject, channel and record rules before describing a task. Discovery grants
no authority. Every real call still goes through the normal execution path.

`OwnershipOffers` reads the locked ownership state through the same policy
used by Identity. It returns available actions without delivering invitations,
persisting cleanup, changing roles or acknowledging a reminder.

Run `make test` from the repository root with Docker available. The database
tests check two replicas, bound recipients, invalid sessions and repeated
reads across an expired invitation and a due reminder.
