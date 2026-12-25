# App discovery

A linked app calls `DiscoverySession` in a fresh organization read context.
It needs a signed-in person, the session's current account, the authority
store and a loaded registry. The Engine checks current role and membership
and derives the access revision. The request cannot select a different user
or account. If a session has switched on another connection, its previous
account binding is rejected even when both memberships remain active.
Discovery never writes an initial account choice. Return any read failure before publishing an answer.

An assistant that a person connected (`auth.AssistantSession`) is answered as
that person, in the one account its connection was made for. The answer is what
the person may do, so an app can also say what they can do themselves, signed
in. It does not say what is run for the assistant: a mutation can be in the
answer, and no mutation is (`app/ASSISTANT_DOOR.md`). Ownership is the one
exception. `OwnershipOffers` refuses an assistant.

`DiscoverableFunction` checks the Engine gates for a named construct. Keep
the registry entry in process. The provider must check its own runtime,
subject, channel and record rules before describing a task. Discovery grants
no authority. Every real call still goes through the normal execution path.

The current account has a say in that answer, except where a call asks no
account. There the person's role in the cluster decides, as it does for the call:

- what belongs to the cluster: a construct bound to a kind that is declared
  `@belongsTo(cluster)`, and a builtin that asks for a right over `principal`;
- a query with `@requiresRank` or `@requiresCapability` over a kind whose
  `@rowAuthz` says `gatedQueries`, also where the kind is an account's. Both are
  of one tree: the Engine's domains, or one domain of an app or a mounted folder.
  This covers no mutation.

So someone who only looks on in a client's account is told there of their own
access tokens.

What writes, a mutation or a logic, is told to a role that may create data. Two
mutations are told to a role that only reads as well. With
`scheduleMyAccountDeletion` whoever is signed in as themselves and may read the
cluster's data asks for the deletion of their own account, and with
`cancelMyScheduledDeletion` they call it off. Somebody who came by the link of an
invitation and has not shown their address yet is told of both as well, and is
refused the first one with `address_not_shown`.

A mutation over a kind that the cluster's owner alone writes
(`@rowAuthz(clusterOwner)`) is told to the owner alone, because no row decides
such a write. Once the two owner roles are separate
(`component/identity/FIRST_OWNER.md`), the role that a client's account gave the
cluster's owner decides there too, for a kind that is an account's. The mutation
is told there all the same, and the call may refuse it.

`OwnershipOffers` reads the locked ownership state through the same policy
used by Identity. It returns available actions without delivering invitations,
persisting cleanup, changing roles or acknowledging a reminder.

Run `make test` from the repository root with Docker available. The database
tests check two replicas, bound recipients, invalid sessions and repeated
reads across an expired invitation and a due reminder.
