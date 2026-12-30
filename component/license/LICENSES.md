# Licenses

An instance can name a licensor. Then it has its core apps, its own, and those that a signed
license names for this day, for everybody there, the Owner included. Without a licensor every
app is there, and nothing of this page costs a query.

## Settings

| Setting | What it is |
|---|---|
| `MEMQL_LICENSOR_URL` | The licensor's address, with https. The node adds `/licenses/v1/` and the id. |
| `MEMQL_LICENSE_INSTANCE` | The random id that the licensor gave this instance: 22 to 64 letters, digits, `-` and `_`. |
| `MEMQL_LICENSE_KEYS` | The licensor's public Ed25519 keys, `name:base64, name:base64`. Two of them while a key is replaced. |
| `MEMQL_LICENSE_ONLY_TELL` | `on`: nothing closes, and each node logs what would, once an hour for each thing. |

The first three are all set or none is, alike on every node, and places decide (`MEMQL_PLACES`).
Otherwise a node says why it does not start.

## The text

`license.Sign` writes it and `license.Read` reads it: `memql-license-v1`, one line of JSON
(licensor, instance, number, time zone, stages, name of the key), the signature over both. The
signature is checked before anything is read. A stage begins at 00:00 of its first day, in the
license's time zone, and lasts until the next one. One without apps leaves the core.

## What a program says

- Each app says with its permissions how an instance comes by it: `auth.Core`, `auth.Licensed`
  or `auth.Own` (`auth.RegisterPermissions`).
- One that is `auth.Licensed` says in which bundle it is (`auth.RegisterBundle`). A license
  names bundles. A name that no program here knows is kept and opens nothing.
- One whose folder of DSL has another name says so (`auth.RegisterAppFolder`).

A node with a licensor does not start while an app has not said it (`memql.CheckLicensedApps`).
A folder that is mounted at run time is the instance's own.

## What closes

`auth.InstanceHas` is asked before a permission and before anybody's place: for a right of the
app, for each row of its kinds, whichever way it is read or written, and in the name that a kept
answer has. The refusal is `not_licensed` (`memql.NotLicensed`). Nothing is deleted, and it says
so where an earlier stage of the license named the app.

It is asked of people, also when a program or a schedule works in their name. Work of the server
in nobody's name asks `auth.AppNow` itself: `AppOff` is stop, `AppUndecided` is that no license
had the time to come yet, so stop nothing for good.

The Engine asks for the app of a right, a permission or a kind. A builtin that needs no right, or
that is open by place (`memql.RegisterOpenByPlace`), names none of them: whoever writes one asks
`auth.InstanceHas` in it. So does a route.

What day it is, the database says each time a node reads the row, and the node counts on from
there. So all nodes agree, and the clock of a node does not matter.

## Where it comes from

One API node, which holds a lease, fetches: from its start until it worked once, then every hour at a
minute of the instance's own. It takes no redirect and waits 10 seconds. It says the number
of the license that the instance has (`Memql-License-Number`), so that a licensor restored from a backup
sees a higher one than it knows. The text and how it
went are in the one row of `v1:cluster:license`, which the server alone writes. Every node reads
it when it changes and every 20 seconds, checks the signature itself, and keeps the highest
number that it has read. So a licensor that is away changes nothing, and neither does a damaged
row. An instance that never had a license has the core; its work in nobody's name is
undecided for the first hour of asking. Where the last of several stages has begun, it is so too
after a start, until the licensor answered once or an hour passed: a newer license may have come
out meanwhile.
`MemQLEngine.InstanceLicense` has the license and how the last fetch went, for a page.
