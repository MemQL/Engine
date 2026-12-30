# Who reads and who writes a record

Each kind of record says above its `concept` who reads its rows and who writes them.
The loader refuses a kind that does not, and tests ask what the loader cannot see.
Look up the code of a refusal in [section 3](#3-what-is-refused-and-when). A code that
is not there is about something else, and its message says what to write. The builtin
`memqlVocabulary` and an editor that knows the language have the full text of each word.

## 1. What a kind says

| Above the concept | Who reads its rows | Who writes them |
|---|---|---|
| `@rowAuthz(owner="ownerUserId")` | The person in that field, nobody else. | That person. The owner of the instance can change them. |
| `@rowAuthz(owner="ownerUserId", clusterOwner)` | That person and the owner of the instance. | The same two. |
| `@rowAuthz(owner="ownerUserId", rankVisible)` | That person, and whoever ranks as high or higher, in any account. No developer reads another's. Only for rows that are part of no account. | That person. The owner of the instance can change them. |
| `@rowAuthz(owner="ownerUserId", rankVisible, rankStrict)` | The same people, and only for the same rows. | That person, and whoever ranks higher. No owner of the instance changes another's. |
| `@serverWritten @rowAuthz(owner="ownerUserId")` | The person in that field, nobody else. | The server. |
| `@rowAuthz(clusterOwner)` | The owner of the instance. | The owner of the instance. |
| `@rowAuthz(clusterOwner, rankFloor="admin")` | That role and those above it. | The owner of the instance. |
| `@serverWritten @rowAuthz(gatedQueries)` | Whoever may call a query that says who may call it. | The server. |
| `@serverWritten @rowAuthz(public, requiresIdentity, reason="A note takes its colour from this list.")` | Everybody who has signed in. | The server. |

Where places decide, nobody but its person changes a row of a personal kind, the owner of the
instance included, and it stays theirs: `v1:identity:account`, `v1:common:attachment`, and a
kind that an app names with `memql.RegisterPersonal`. Of the first two nobody makes a row in
somebody else's name either.

Whoever reads a row can read all of its fields, `@internal` and `@secret` ones too,
unless only a query shows it to them whose `shape` names fewer.

Whoever writes needs a role that may write data as well, except to ask for the deletion
of their own account and to call it off (`scheduleMyAccountDeletion`,
`cancelMyScheduledDeletion`). A mutation that says who may call it can store a new row
in somebody else's name, for a badge at a shared terminal and for a program that runs
for a person too. So take the owner from the caller, `actor.userId`, and from an
argument only where the mutation is there to name somebody else. The row of a bare
insert with a badge is the caller's own, whomever the insert names, and that of a
program is its person's. A kind that everybody reads says in `reason=` what it is for.
Without `requiresIdentity`, whoever has not signed in reads it too, where the instance
lets them ask. Beside `owner=` stand `rankFloor=` and `gatedQueries` too. Beside
`@serverWritten`, `through=` names the mutations that clients write with, and
`clusterOwner` lets the owner of the instance write.

"The server" is Go code that has asked who calls and speaks for the server in the
statement after that (`auth.ContextWithInternalOrigin`), and every automation of a
folder that a node starts with, built in or mounted. An automation asks nobody, even
when a client's change sets it off, so let it check what it was given.

`@belongsTo` says which account the rows are part of, or `cluster` for none. A client's
account is closed to the instance's administrators, developers and owner: no rule above
and no query about other people shows them another person's row there, or lets them
change it, until the account adds them. From then on a rank or a query shows them its
rows as elsewhere, and their place decides only what they may change. The owner keeps
the two forms that begin with `clusterOwner`, and a `public` kind is everybody's.

The account is closed to nobody else, and a role ranks the same in every account. So the
loader refuses what shows the rows of accounts to a role below the administrators:
`rankVisible`, `rankFloor="writer"`, and a query about other people that writers may
call. Say `account="accountId"` instead. In a mounted folder such a kind loads, a writer
of another account reads there what it shows, and the log names it. A right that the
folder gives to writers, or to a role that was made on the instance and ranks below the
administrators, can open a query of the program so, and the log names that query.

`account="accountId"`, beside `owner=` and `@belongsTo(account)`, opens a row to the
people of its account: they read it, and those who may write data change it, whosever it
is. In the instance's own account its administrators and above are among them. Once that
account has an owner of its own
([Independent ownership](../identity/FIRST_OWNER.md#independent-ownership)), of these only
the owner of the instance is, and whom that account took in.

In an app's folder `notes`, beside its `memql.toml`:

```memql
// notes/concepts.memql
@rowAuthz(owner="ownerUserId", gatedQueries)
@belongsTo(cluster)
concept note {
  ownerUserId string!
  text        string!
}
// notes/mutations.memql: a note of the caller's own
@actor
mutation note addMyNote {
  args { text string! }
  insert { accept { text } stamp { ownerUserId: actor.userId } }
}
// notes/queries.memql: the notes of one person, for whoever looks after people.
// userId is the full id, v1:identity:user:...
@requiresCapability("update", "principal")
query note notesOf {
  args { userId string! }
  filter row => row.ownerUserId == args.userId
}
```

## 2. What a query, a logic and a builtin say

One that says nothing answers everybody who may read data (a query, a builtin) or
write data (a logic, as a mutation). These say who may call it instead:
`@requiresCapability("update", "principal")` whoever has that right,
`@requiresRank("admin")` that role and those above it, `@serverOnly` no client. A
builtin takes the first alone, a logic the first two. The lowest role counts as saying
nothing. A right that everybody holds, like `read` on `data`, counts, and shows the rows
to everybody.

Where places decide, a mutation, a logic or a builtin that asks for a right to change
`construct` or `deployment` lends its caller the write of the two kinds of variables, and of
nothing else: no secret, no node, nothing that says who signs in. `lentKinds` in
`running_the_instance.go` is that list, and a new kind is lent when it stands there. That is
how a manager looks after how the instance runs. A rank lends nothing. A variable about
people, whose name begins with `MEMQL_IDENTITY_` or `IDENTITY_`, is the owner's all the same.

- A **query** about other people says one of them, and its kind says `gatedQueries`.
  Then it shows the rows it picks, unless its caller puts a `sort` or a `refine` around
  it. Any other shows its caller what the kind shows them, and its filter says whose
  rows it wants: `row.ownerUserId == actor.userId`.
- **An earlier time** (`asOf`) shows a row to whoever reads it both as it was and as it
  stands now. Who reads it only with a query about other people sees none of its past,
  unless that query takes a time itself: `asOf args.at ?? latest`.
- A **logic** about other people says one of them. What it calls is asked about the
  same caller, so a `@serverOnly` query refuses there too.
- A **builtin** about other people says which right it needs. Nothing in it tells that
  it writes, or whom it is about, so its Go code first asks who calls.

## 3. What is refused, and when

**At loading** a node and a test stop at the tree. The message says what to write. Its
code stands in square brackets at the end, the last two after `contract-gate:`. A folder
mounted from `MEMQL_DSL_PATH` was not built with its node, so there the log tells some
of it and the node starts. A kind that says nothing is open there to whoever may read or
write data.

| Code | What to do | In a mounted folder |
|---|---|---|
| `row_readers_unstated` | Say who reads the kind with a line of section 1. | in the log |
| `row_writers_unstated` | This `@rowAuthz` says nothing of new rows. Add `@serverWritten`. | in the log |
| `row_public_reason_unstated` | Everybody reads the kind. Say what it is for in `reason=`, or let fewer read it. A `rankFloor=` on the lowest role is everybody. | not told |
| `row_shown_across_accounts` | The rows are part of accounts, and a role below the administrators is shown them in any. Say `account="accountId"` for the people of a row's account, or leave the rows to `admin` and above. A query can also compare with `actor.userId`, and a right that your app gives can go from that role to `admin` or above. | in the log, without its code, and so is a query of the program that a right or a role of the folder opens |
| `row_owner_unstated` | The mutation does not say whose row it stores. Write `actor.userId` into the field of `owner=`, leave that of a stored row alone, or say who may call it. | in the log, without its code |
| `server_written_writer_unstated` | The mutation writes a kind of the server's. Name it in `through=`, or mark it `@serverOnly`. | in the log, without its code |
| `gated_query_elsewhere` | The query says who may call it, over a kind with `gatedQueries` that the Engine or another folder declares. Declare it beside the kind, or compare with `actor.userId`. | in the log, without its code |
| `concept_declared_twice` | The kind has two declarations. Take one out, or give it a name of its own. | in the log, without its code, and left out |
| `server_written_through` | `through=` names no mutation of this domain that writes the kind and says which client may call it. | refused |
| `requires_rank_unknown` | `@requiresRank` names no role. The message lists them. A right or a floor that the instance does not know is refused too, without a code. | refused |
| `authz-user-scope` | A query picks rows by a person and does not ask who calls. Compare with `actor.userId`, ask for the rank `admin` or above or for a right over `principal`, mark it `@serverOnly`, or say `@public` with a comment why. | refused |
| `authz-admin-gate` | A condition on `actor.isClusterOwner` holds in one branch only. Join `actor.isClusterOwner == true` to the whole filter with `&&`. | refused |

A role that was made on the instance counts by its rank when the node starts. Move it
below `admin`, and a program that names it in a `rankFloor=` or a `@requiresRank` over
rows of accounts does not start again. The message gives the rank. No role of the
instance stops a start by a right that it holds: there a program is asked about the roles
that it ships, at the ranks that it ships. What the log tells of a folder goes by the
roles and ranks of the instance.

`MEMQL_DSL_ALLOW_SKIPS=1` is for an operator whose node has to start. A kind that says
nothing stays out then, and so does one that shows rows of accounts by `rankVisible`, or
to a role below `admin` that the Engine ships. What else was refused can be there
without its rule.

**At `make check-rules`**, in seconds: all of that for this repository, the lists of
section 4 that are not in `app`, a filter that does not say whose rows it wants
(`TestRowAuthzEnforcementLandGate`) or has a branch for a required argument that is
empty (`TestAQueryHasNoArmForAnEmptyArgumentThatItRequires`), an answer with a digest
or a secret (`TestNoAnswerToAClientShowsADigestOrASecret`), and a public kind without
`requiresIdentity` (`TestAPublicKindIsReadByNobodyWhoHasNotSignedIn`).

**At the image build** `make images` runs `make test` first, which asks a started node
for every kind, query, mutation, logic and builtin, as each role. It asks another whose
organization has an owner of its own, as people with a role there and without one, and
one where places decide, as the Owner, a Manager, a member with nothing ticked and
somebody with a badge.

Somebody can sign in and have no place there: they were taken out of the organization, or
belong to other accounts alone. They read their own row and the accounts they are in, may ask
for their account to be deleted, and are answered `no_place` for everything else
(`memql.OwnThings`). A subscription tells them of their own rows alone. They make no
badge and no token of an account, and end those that they have. A client shows them a page that
says so.

## 4. What to extend when you add something

| You add | The list | The test that asks for it |
|---|---|---|
| a kind | `readByWhom` in `component/memql/rowauthz_kinds_gate_test.go` | `TestEveryKindSaysWhoReadsItAsListed` |
| a kind that the server writes, or a name in `through=` | `writtenByTheServer` in `component/memql/server_written_kinds_gate_test.go` | `TestEveryKindTheServerWritesIsOnTheList` |
| a kind whose rows say who may do what, which nobody changes with a badge, through a program that runs for them, before their address is shown or with a credential that no longer stands | `authorityKinds` in `component/memql/authority_changes.go`, and any other kind `noAuthority` in `component/memql/authority_changes_gate_test.go` | `TestEveryKindSaysWhoMayDoWhatOrDoesNot` says "put it into authorityKinds" |
| a builtin that changes a row of one | `authorityOperations` in `component/memql/authority_changes.go` | `TestEveryOperationThatChangesWhoMayDoWhatIsListed` says "Add it to authorityOperations, so that its caller is asked about before it does anything" |
| a builtin that asks for no right | why it needs none: `builtinsWithoutARight` in `component/memql/builtin_rights_gate_test.go` | `TestEveryBuiltinWithoutARightSaysWhyItNeedsNone` |
| a field of a person | whether it goes out with their row: the list in the test. If it does not, `keptOnServer` in `component/memql/kept_on_server.go` | `TestEveryFieldOfAPersonGoesOutOrIsKept` |
| a query about other people | who may call it, whose rows and which fields it shows: `Reads` and `Shapes` in `component/memql/rowauthztest/reads.go` | `TestEveryQueryThatDecidesWhoReadsAKindIsListed` |
| a query that leaves it to the kind whose rows it shows | `tierDecidesTheRead` in `component/memql/rowauthz_enforce_gate_test.go` | `TestRowAuthzEnforcementLandGate` |
| a logic or a builtin that does not answer everybody who may call it by what stands above it (a logic that says nothing is one), or not a badge, or that answers about anybody | `answersOnly`, `notWithABadge` and `asksOfAnybody` in `app/record_rules_calls_db_test.go` | `TestWhatElseAClientCallsKeepsToTheRules` |
| one that shows more of a row than its kind does | `toldBesides` in `app/record_rules_accounts_test.go` | the same |
| one that changes a field which is not listed, or writes a kind that has no rule there | `mayChange` and `notTheirs` in `app/record_rules_effects_test.go` | the same |
| one that answers others where the organization has an owner of its own | `answersWithTwoOwners` in `app/record_rules_two_owners_db_test.go` | `TestWhatElseAClientCallsKeepsToTheRulesWithTwoOwners` |
| a kind, and a query that does not answer everybody: whom they are for where places decide | `readByPlace` and `callsByPlace` in `app/record_rules_by_place_db_test.go` | `TestARecordIsReadByWhomTheTableNamesWherePlacesDecide` |
| a mutation, or a kind that is written with none: who writes with it there | `writtenByPlace` and `insertedByPlace` in `app/record_rules_by_place_db_test.go` | `TestARecordIsWrittenByWhomTheTableNamesWherePlacesDecide` |
| a logic or a builtin that does not answer everybody there, or that writes or tells something | `answeredByPlace`, `leftByPlace` and `toldByPlace` in `app/record_rules_by_place_db_test.go` | `TestACallAnswersWhomTheTableNamesWherePlacesDecide` |
| a Go function that goes by somebody's place in an account. With a badge the caller's own counts for no more than the terminal's own role stands for, which is a Viewer's for one that the instance made for itself | `whosePlace`, or for the caller's own `answersByTheCallers`, in `component/memql/account_place_gate_test.go`, and then the question that it answers in `placeQuestions` in `component/memql/account_place_badge_db_test.go` | `TestWhoeverReadsAPlaceInAnAccountSaysWhose` says "read it through callerAccountRoles" |
| a Go package that speaks for the server | `speaksForTheServer` in `tests/repo/call_origin_conformance_test.go` | `TestOnlyTheseSpeakForTheServer` |

`make check-rules` runs these tests, and `make test` those in `app` too. The lists are
this repository's. An app outside it is held by the loader and by its own tests, one of
which can give `memql.CheckBuiltinRights` its builtins and a list of its own. A builtin that
`memql.RegisterOpenByPlace` names is there for everybody with a place, where places decide,
and counts there as one that asks for no right: its handler asks first. Called
with a badge, by a program that runs for a person, for somebody whose address nobody has
shown, or with a credential that no longer stands, a builtin of its own stores no row
that says who may do what.

## 5. What no check sees

- Whether a `reason=` is a good one, and whether the right that is asked for fits.
- Whom a right is given to while the instance runs. A query about other people that asks
  for it shows somebody below the administrators the rows that it picks of every account.
- What an app's own Go code, logics and automations do. Its own tests ask them.
- A kind with `via=` loads, and no answer shows anybody a row of it. Take another form.
- A number that counts rows which are not the caller's, and an id in an answer.
- News that a call publishes by itself, and an entry that is missing in the trail.
- What the other messages of the client stream do, beside statements, calls and
  subscriptions. Which of them a badge does not send, and for which everybody else is
  asked whether their sign-in still holds, stands in `component/grpc/message_kinds.go`.

## 6. Going back to where roles decide

`MEMQL_PLACES=off` on every node is the way back, and what is stored needs no change. After a
hand-over the new Owner owns the instance, its organization and the accounts of whoever was
the owner before, there too. After a hand-over by roles and then one by places the client
accounts of an owner from before both stay theirs, until the owner of the instance transfers
them.

Stored roles, grants and groups count again, also for somebody whom the owner left with less
where places decide. Whoever came in meanwhile has the role viewer, and permissions that were
ticked count for nothing. So look at who is there before the setting changes.

The addresses of people who were removed stay held there: nobody new gets one of them, and nobody
is erased, so that does not end by itself. Bring back whom you want to let in again before the
setting changes.

An instance that was set up or opened where places decide needs `owner-roles separate` with
`off`, and before an earlier version takes over, or nobody can hand it on. What to do when the
setting changes in the middle of a setup is in
[FIRST_OWNER.md](../identity/FIRST_OWNER.md#one-owner).

One more thing is left to do by hand. Where places decide, the owner of a client's account is deleted
like anybody else, because nobody could hand the account on. Where roles decide again, an
account whose owner is gone is refused every edit with `account_owner_required`, until the
owner of the instance transfers it to somebody who is active.

## 7. Whoever is removed

Somebody who is removed or leaves loses all access at once. For 30 days they can be brought
back, and nobody else gets their address. Then the sign-in nodes erase them: of their row the id
and the name stay, their keys, sign-ins, invitations and personal rows are deleted in every
version, and their address goes from every row of the Engine's kinds. Settings stay as they are:
the instance's own, variables and accounts. `personRemoveCheck` and the entry `person_erased` name
those that hold an address of theirs. That can't be undone.

- `MEMQL_ERASE_REMOVED_PEOPLE=off` on every sign-in node keeps everything. A node erases nobody
  in its first hour.
- Nobody is erased who has a place, who belongs to a client's account or owns one, or who was
  taken out before the day of a removal was kept.
- The days go by clocks. While the clock of a node went more than five minutes further or less
  than the node ran, that node erases nobody. A host that slept for less than a day does not
  count, if its clock is the database's. Where a node starts and the newest entry of the
  log from more than an hour before is older than a day, the store is a backup or the instance
  stood still, and all nodes wait until the Owner says that it goes on (`erasingGoOn`; `peopleRemoved` shows it, and nothing else tells them). So does a quiet instance that is
  started anew after a day without an entry. A removal whose
  day is before what was stored of the person before it, or in the future, counts for nobody's
  days. Each pass with somebody who is due says in the log of the program why it erased nobody,
  and `peopleRemoved` says it of whoever is three hours past their day (`overdue`).
- An older store can have rows of kinds that no program declares any more. `kindsOfBefore` in
  `person_erasing.go` has them, and the question that finds them. It counts only for what nothing
  on the node declares.
- What becomes of each kind and each table stands in `person_erasing.go`, and a test fails for
  one that is missing there. An app answers with `memql.RegisterErasing` for each of its kinds,
  also for one that holds nothing about a person, and for the files of what somebody uploaded.
  `Tables` in it names the app's own tables in the same way. While the store has rows of a kind
  or in a table without an answer, nobody is erased, and the log of the program names it. A
  sign-in node that starts names such tables too, also those that are empty. It looks in the
  schemas of its search path and in those that an answer names.
- A table that is left from before keeps everybody from being erased too, while it has rows.
  `peopleRemoved` names it once somebody is three hours past their day. Look at what it holds:
  then drop it, or have an app answer for it. The check does not see a table that the node may
  not read, a materialized view, a foreign table, or a schema that is in neither place. Who has
  such a thing looks after it themselves. Rows of kinds that are personal (`memql.RegisterPersonal`) go without
  an answer.
- `Names` in that answer says which settings of the app have an address of somebody in what they
  say now. They stay as they are, and `personRemoveCheck` and `person_erased` name them with the
  Engine's own. Earlier versions of them are for the app's `Erases`.
- An app says with `memql.RegisterGoesOn` what goes on through somebody who is about to be
  removed. Its function gets the database of the node that asks, and only reads there.
