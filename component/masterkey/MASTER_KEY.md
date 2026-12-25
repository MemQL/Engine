# Replacing the master key

`MEMQL_MASTER_KEY` seals the secrets that an instance stores: credentials of
other services, and whatever else its apps keep sealed. Nobody signs in with
it, and no other record or file depends on it. It can be replaced while the
instance runs. Nobody is signed out, and no secret is entered again.

For that time every node holds two keys. The first, `MEMQL_MASTER_KEY`, seals
and opens. The second, `MEMQL_MASTER_KEY_SECOND`, only opens. A key is 64
hexadecimal characters from `openssl rand -hex 32` and is never shown. It goes
by its mark: twelve characters that tell keys apart and give nothing away.

## Four steps

| Step | Every node holds | On a local instance |
|---|---|---|
| 1 | the old key first, the new one second | `make local-key-new` |
| 2 | the new key first, the old one second | the same command goes on to this |
| 3 | the same: an owner starts, and the nodes seal everything again | the page `/master-key` |
| 4 | the new key alone | `make local-key-drop` |

A cluster does this with its own means. First every node needs a release that
knows two keys: an older one starts as one more node when it is asked for the
status below, and that one ends only with its pod. Before step 1 note the mark
that the status has for each node: that is the old key. Put the new one
straight into the place where its secrets are kept, never on a command line,
and under a name of its own. From then on each step changes only which setting
takes which of the two, so none writes over a key. Every deployment that has
the first setting gets the second. Restart the nodes one after the other, and
go on when the status names each of them with the keys of that step. Without
step 1 a node would seal what the next one cannot open.

Only an owner starts step 3. No command does. They open the page `/master-key`
on the host where people sign in, and touch their passkey there. The page says
where it stands, and once every node holds both keys it has the button that
starts. It shows how the work goes on and, at the end, what stood under the old
key, and whoever closes it stops nothing.

The work takes some minutes at least and goes on by itself after a stop. From
its start to its end no node goes back to an older release: that knows one key
only, and the instance may not notice.

## Where it stands

```
kubectl exec deployment/api -- /proc/1/exe master-key status
kubectl exec deployment/api -- /proc/1/exe master-key check
```

For a local instance add `--kubeconfig` with the file in its state directory,
and `--namespace` with what the file `namespace` beside it says. Both run the
node's own program once more beside it, and only read. `status` answers with
the `state`, and in `next` with what to do. `page` is the address of the
owner's page, which shows the same. `from` is the mark of the key that goes,
`to` of the one that stays, and `nodes` has those of each node. `check` looks
through all that is stored. Only when it says `The second key opens nothing
here.` and ends with 0 is there nothing left. An answer without a word was cut
off, whatever it ends with.

| `state` | What it means |
|---|---|
| `one_key` | The instance holds one key. To replace it, begin with step 1. Or `next` says that this key was replaced before: then somebody has deployed former settings, and what was stored before does not open. Give every node the key that `next` names as its first and this one as its second. Then start again, for what this one has sealed meanwhile. |
| `not_ready` | Not every node holds both keys in the same order, and `heldBy` names the others. Or the nodes hold one key each, and not the same one: then one cannot open what another has sealed, and every node needs both. A node that ended without a word still counts: a sign-in node for two minutes after its last report, any other for up to 30, and longer while other nodes are being restarted. |
| `ready` | Every node holds both. It says so after step 1 too. An owner starts only when `to` is the new key. The page names both above its button. |
| `running` | Everything is being sealed again. When the answer has `quietSince`, the work has made no progress since then, and the log of the nodes says why. |
| `held` | Something still needs the old key, and `heldBy` names it. A table: let the nodes change the row, or delete it. A view that keeps rows: refresh it. A node: give it both keys. While none holds both, none works, and no log says why. If `gone` has it too, it is not in service any more. When `next` says that the database is still set for a restore, nothing is sealed again until whoever restores it runs `SELECT timescaledb_post_restore()` there. Then the work goes on by itself. |
| `done` | The old key opens nothing here any more. When `heldBy` names nodes, those do not hold both keys, and another start would wait for them. |

**Which key is the new one?** The one whose mark you did not note before step 1.
When `sealedAgain` is 0 at the end, the second key had sealed nothing here. If
that is the old one, there was nothing to seal again, and it can go. If it is
the new one, step 2 was left out: let the two change places and start again, and
take neither away before. `sealedAgain` counts what every replacement between
these two keys has sealed, so it does not go back to 0 when somebody looks
again.

## Back, before the last step

After step 1 alone, take the new key away again. Nothing is sealed with it. On a
local instance the command that was stopped there first comes to its end, and
then this is the way back from step 2.

From step 2 on, let the two keys change places again on every node
(`make local-key-swap`), and start again. That start is needed: what was stored
since step 2 is sealed with the new key.

## Before the old key goes

It goes only when both say so: `status` says `done`, and `check`, run right
then, that it opens nothing. Wait a day at least before you ask. A transaction
that began before the start can still store something old, and only a later look
sees it. What the server keeps of a changed row goes with its next vacuum, and
`VACUUM (ANALYZE)` makes that happen at once.

Keep the old key, switched off, as long as there are backups from before.

## A backup from before

Rows that come back after the end are sealed with the old key. If that is gone,
give it to every node again as the second one first: with one key the state is
`one_key`, and `check` has no key to look for. With both the state is `done`,
as before. After a backup of the whole instance it is `ready`, because what it
knew of the replacement is from then too. Either way only `check` finds the
rows. A restore that began with `timescaledb_pre_restore()` has to be ended
with `SELECT timescaledb_post_restore()` first: until then the server does not
show all rows, and `check` ends with 1 and says so. Then start again: the page
has the button "Look again" once every node holds both keys, and until then it
names those that do not.

On a local instance it is the last word of its line in `retired-master-keys`.
Add it to `node.env` as `MEMQL_MASTER_KEY_SECOND=` and run `make local-up`. Then
restart the nodes, with the two options from above:
`kubectl rollout restart deployment/identity deployment/api`.

## After a theft

A new key protects what is stored from now on. Whoever had the old one and a
copy of the data could read what was sealed in it. So change the secrets
themselves, where they come from. In the status `credentials` names them, and
`counted` has the number of all other records and rows. The page shows both too.
They stay when the old key is taken away and when somebody looks again. Finish
them before you add another key: from then on the status tells of that one, and
a start with it deletes the names.

A credential goes by the first slot of its kind's `@displayCard`. Without a card
it goes by its `label`, or else by its `name`, and without any of these by its id.

## A lost key

What it sealed cannot be opened by anybody. The instance does not have to be
installed again. Give every node a new key as its only one, and enter the
secrets again.

## What this does not cover

- The other keys of an instance: for sign-in, its operator, its nodes and the
  server that holds its tables.
- Backups, and files outside the tables.
- Large objects, rows of a foreign table, and a value that an app keeps in a
  decoded form. `check` does not see those either.
- A chunk that somebody has taken out of its table with `detach_chunk`. Nothing
  reads it where it then is, `check` neither. Attach it again, or move it into
  another schema, before the start.
- A table whose old rows are compressed over and over, without any pause. Each
  pass leaves it for the next one, so the state stays `held`, and `heldBy`
  names it until the table is quiet. Compressing on a schedule is no trouble.
- A node that comes back after a crash and whose first report is lost. For up
  to a minute it counts with the keys it had before. What it seals with the old
  key meanwhile, `check` finds.
- Two programs under one name. The status goes by the one that reported last,
  and for up to a minute after one has stopped it can miss the other. Here too
  `check` finds what was sealed with the old key.

## The local commands

The state directory (`LOCAL_STATE`) holds the keys: those in use in `node.env`,
those taken away in `retired-master-keys`, one a line, with its time and mark.
`make local-down` removes both together with a database in the cluster, and asks
nothing. The secrets in a dump that is kept elsewhere open only with these keys:
put them away first, and not beside the dump. When the database is a shared one,
both files stay. `namespace` beside them says where in the cluster the instance
is, and the commands go by it.

An owner starts in a browser, at the address where people sign in, the
`LOCAL_IDENTITY_ORIGIN` of `make local-up`. On a local instance nothing serves
that by itself: put a proxy there, with a certificate that the browser trusts.
It keeps the name of the host, adds `X-Forwarded-Proto: https`, and passes
everything on to the port that this opens, with the two options from above:
`kubectl port-forward service/identity 8080`.

Each command says which node it waits for, and refuses when something is not as
it has to be. Each can be stopped at any moment, and the same command then goes
on from there. A key is in its next file before it leaves the one it is in.

`make local-key-drop` asks for `status` and `check` itself, and says where it
stands until the old key can go. When it goes on after a stop, it asks for
`check` again. If something has come back that needs the key, every node gets it
again. When no node holds it any more, nobody can look, and it says so. When
`sealedAgain` is 0 it shows both marks, and which key was made last. Whoever is
sure names the one that goes: `make local-key-drop KEY=<mark>`.

A state directory can be older than its instance: put back from a backup, or a
second copy. Then a key in use can be in the cluster's secret alone. These
commands look for that first, name the key, and change nothing. So do
`make local-up`, and `make local-down` when the database is a shared one.
`make local-key-fetch` brings the keys of the cluster into `node.env`, or all
its settings when that has none, and shows no key. What `node.env` had for them
is kept in `retired-master-keys`. If something does not open after that, it can
be sealed with the kept one, as when somebody has changed the secret by hand.
Give that to every node as the second key, as for a backup from before, and
`check` shows whether it opens what is stored.

So the cluster of a shared database has to run before `make local-down` removes
it. `k3d cluster start <name>` starts one that was stopped. One that does not
start any more has to be deleted by hand: `k3d cluster delete <name>`, and then
`make local-down` again. What is sealed with a key that only that cluster had is
lost then. The command says which keys the two files have.

By its file `owner` the directory says that the cluster is yours, and without
it no command goes on. When the whole directory is lost, make a new one with
that file alone: what belongs into it is the label `io.memql.local.install` of
the container `k3d-<name>-server-0`. Then `make local-key-fetch` brings back
the keys that the cluster has. Those in `retired-master-keys` went with the
directory, and the secrets in a backup from before open only with them. The key
for sign-in went too: the next `make local-up` makes a new one, and everybody
signs in again.

## Tests

`make test` runs them: those of the work itself are beside this page, and
`scripts/local_key_test.go` stops the commands wherever they can be stopped, and
puts each older state directory under each later cluster. Those need jq and
Perl, as the commands do.
