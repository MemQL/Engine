# First owner by invitation

For a fresh hosted installation, set `MEMQL_IDENTITY_FIRST_OWNER=invitation`
on every Identity and Sites replica. Keep that selection consistent across
restarts. An installation that already has its owner opens its ownership page
[first](#an-installation-that-already-has-its-owner). A completed enrollment,
an existing owner or contradictory setup history blocks a new invitation.

## Requirements

Use the installation's own logical database, including the
`identity_first_owner` migration, and direct PostgreSQL connections for the
shared bootstrap lock. Use HTTPS for the Identity and OS origins. Configure
the normal signing key, hosted deployment provider, brand, bootstrap domain,
`invite_only` registration and exact shell origin in the CORS allowlist.
Leave all bootstrap owner fields empty. Supply the dedicated TLS sender
through `MEMQL_IDENTITY_BOOTSTRAP_SMTP_` settings `ADDR`, `FROM`, `USERNAME`,
`PASSWORD` and optionally `CA_FILE`. Keep those credentials on Identity.

This claim mailbox serves the first owner. Later invitations to an owner
role go out through the sender of the sign-in emails when it writes them
([magiclink](magiclink/README.md)), and through the claim mailbox otherwise.
An installation that has its owner and such a sender can remove all five
settings. A part of them is refused.

## Private installer

Set `MEMQL_IDENTITY_SETUP_SOCKET` on one Identity replica to an absolute
Unix socket path in an installer-controlled directory with mode 0700.
Access to the socket grants installer authority. Never publish or proxy it.
Use empty HTTP POSTs with no query string or Origin header.

| Path | Result |
|---|---|
| `/issue` | Returns a single JSON `invitation` URL. Invalidates an earlier invitation, browser session and unproved enrollment. |
| `/revoke` | Withdraws setup before a passkey proof exists. |
| `/resume` | Finishes only a previously attested, interrupted enrollment. Cannot change the owner or start a browser session. |

Authorize the recipient for this specific installation first. Deliver the
URL privately. Whoever obtains it before redemption can choose the mailbox.
Keep responses, fragments, cookies and request bodies out of logs. Revoke
and replace a lost link before registration. Never clone an active handoff
to another installation or reopen a completed claim.

## Lifecycle and testing

The invitation lasts 30 minutes. A browser exchanges it once and has up to
20 minutes to finish. The latest email link lasts up to 10 minutes, capped
by the session. Each handoff allows five sends with a 30 second delay,
and five attempts per message. Verification alone grants no session.
The browser needs both secure cookies to register its passkey. A durable
proof freezes the owner details before the first account write. Keep the
reserved enrollment after completion. Normal access starts with a separate
passkey sign-in. If a claim was interrupted after proof, the original
browser can resume it, or the installer can complete that same claim.

Run `make test` with the disposable database image. The HTTP tests exercise
two replicas, competing browsers, failed delivery, replay, expiry,
revocation and interruption. The default and local setup paths remain
separate.

## One Owner

An instance has one Owner, who has everything in it. Whoever sets it up is the
Owner until they hand it on at the ownership page, all of it at once. They
confirm with their passkey, and whoever takes over opens the link of a letter
and accepts with theirs. Until that moment nothing changes, and a link that is
canceled or expired gives nothing.

That page is open on every instance where places decide, also without
`MEMQL_IDENTITY_FIRST_OWNER`. Then `POST /auth/ownership` takes `read`, `invite`,
`cancel`, `review` and `accept` alone. The setup of a first owner and its links stay
behind that setting. Where no mailbox sends the letter, `invite` answers `invitation_not_sent`.

`MEMQL_IDENTITY_ORGANIZATION_OWNER_EMAIL`, set on every Identity replica before
the first claim, names whom the page proposes. That is all it does: the Owner
can invite another address, and the installer's own may be the one it names.

The Owner ticks who is their own team as they send the invitation. Whoever accepts
says what becomes of the former Owner: the Manager, a member with at least one role,
or gone. Where there is a Manager already they say the same of them, and one of the two is
the Manager at most. Without these answers nothing is handed on. What each of them chose
is in what their passkey signs. The team that was ticked is brought in by the
former Owner from then on, if they are the Manager. Everybody else whom they
brought in is the new Owner's and stays. So are the invitations that they sent, which
end when they are gone.

For that `POST /auth/ownership` takes `team` with `invite`, a list of people. `review`
answers who the former Owner and the Manager are, the ticked `team`, whom the
Manager `broughtIn`, the `roles` to choose from, and a `revision`. Each person has
`suspended` where they are, and `goesOn` where something of an app goes on through
them. `daysToBringBack` and `erasedAfterDays` say how long somebody who is gone can be brought
back, and when their data is erased; the second is left out where that is off. `accept`
takes that `revision`, and `former` and `manager` with `is` (`manager`, `member`
or `gone`), the `roles` of a member, and `keep` of a Manager who stops, as
in [The Manager](#the-manager). It refuses with `handover_answer_missing`,
`handover_manager_missing`, `manager_there`, and with `roles_look_again`
when something of it has changed. `handover_own_team` refuses a list with somebody
who is no member.

While more than one active person has the role of the Owner nothing is handed on, and every
action answers `owners_several`: to each of them, and to whoever has the letter. A page says
that whoever runs the server names the one Owner, with os-deploy or the program for owners.
A badge or a program gets `person_session_required`.

The roles and permissions of the former Owner, the new one and a Manager who stops
end, the money too, and the former Owner's recovery keys. What the store keeps for an
instance where roles decide goes over in the same write: the primary account names the
new Owner, and so does
each client account that named the one before them or a second owner. An
instance may have a second owner in its store. They are a member like everybody
else, or a Manager, and the page says nothing of them.

An invitation gives what it said when it was sent. One that is open while
`MEMQL_PLACES` changes is refused from then on, and so is an invitation to
everything by an earlier version, which knows the two roles alone. The Owner
sends another after such a change.

`MEMQL_PLACES` changes on every node together. Before the setup is over, finish
it with the setting that the nodes have now: `/resume` takes up an interrupted
claim, and the instance then has the owners of that setting. With `off` the
address that `MEMQL_IDENTITY_ORGANIZATION_OWNER_EMAIL` names has to be another
than the installer's. After the setup, places go on from whatever roles have
stored. The other way round, run `owner-roles separate`
[with `off`](#an-installation-that-already-has-its-owner) before anybody hands
anything on, and invite the named address by hand.

A hand-over by roles moves no client account, and one of everything moves those
of the Owner before it and of a second owner alone. So after one by roles and
then one by places, an owner from before both keeps theirs, unless the store
still names them as the second owner. With `off` those accounts are theirs
again, until the Instance Owner transfers them.

What follows about passkeys, letters, answers and ways in holds here too.

## The Manager

Where places decide, the Owner names one Manager, who does everything but what is the
Owner's alone. While there is one, or somebody is invited, nobody else is
(`component/memql/manager.go`). All of it is `POST /auth/manager` from the instance's own
page, with an `action`:

- `invite` with an `email`, of somebody of the team or somebody new. A letter goes to that
  address with a link that works for a day and once. `withdraw` takes it back, and so does
  the removal of the passkey that the Owner touched, or another Owner. When the letter
  cannot be sent there is no invitation (`invitation_not_sent`).
- `accept` with the `key` of the link and no sign-in. Somebody new says their `name` and
  makes a passkey. They are the Manager from the first moment, and a letter tells the Owner.
- `end`, by the Owner: the Manager is a member with the `roles` that it names, one at
  least, or is taken off the team with `remove`. `keep` lists whom of the people that they
  brought in the Owner keeps, and the others go at once. Without `keep` they have seven days.
- `read` tells the Owner who it is.

`rbac.personRemove` takes no Manager off the team (`removal_by_passkey`): that is `end`.

`invite`, `accept` and `end` take three calls: what it comes to with a `revision`, the same
with that revision for a challenge, and the same with the passkey's answer. `end` shows in
`goesOn` what of an app goes on through the Manager and through each of `broughtIn`, and the
days as at a hand-over. All three show in `permissionsEnd` what ends of the person's own, as
`{says, money}`. The passkey is
good for exactly what was shown and chosen, and `roles_look_again` says that it is another by now.

Whoever becomes the Manager loses their roles and every permission of their own, the money
too, and signs in anew. So does a Manager who becomes a member. What others made to sign in
as somebody ends when they become the Manager. The invitations that a Manager
sent end with their place. The Owner may open the money to either anew. A Manager can
leave at any time, as everybody can (`POST /auth/leave`). The log has `manager_invited`,
`manager_invitation_ended`, `manager_named` and `manager_stopped`.

## Independent ownership

This is how it is with `MEMQL_PLACES=off`, where one person can own the instance
and another one its organization.

A fresh invitation setup with the ownership migration starts with one
Instance Owner, who can do everything in the primary organization too, before
it has an Organization Owner and afterwards. A self-managed installer
can explicitly take both assignments. For a managed installation, set
`MEMQL_IDENTITY_ORGANIZATION_OWNER_EMAIL` to the client's verified contact
on **every Identity replica before the first claim**. The initial technical
recipient must use a different address. The database retains the recipient
binding, so later changes to an environment variable cannot reopen the claim.
Each installation needs its own logical database.

Identity serves `POST /auth/ownership` on the invitation-enabled issuer.
It requires the exact shell origin and a current personal session for
settings. Each handoff concerns one role. The sender confirms with a fresh
passkey assertion. A recipient opens a one-use email link valid for 24
hours, then explicitly accepts using an existing or newly registered
passkey. Only the acceptance changes the assignment. A canceled or expired
link grants nothing. There can be one pending handoff at a time. An
invitation whose email cannot be sent is withdrawn: the owner is told, the
audit log keeps it, and the mail sender logs the reason. Nobody gets either
role while the link of an invitation is all that let them in
([The page of an invitation](ASSISTANTS.md)): whoever had that link may be who
answers. Inviting them and accepting are both refused with `address_not_shown`
until they have signed in once by email or through the directory. That ends
their passkeys from before, so they add one before they accept. An invitation
that was sent already stays good meanwhile. Account access hands
on client accounts only: its `transfer` answers `ownership_page_required` for
the primary account, whoever asks.

The cluster role identifies the Instance Owner and the primary account
names its Organization Owner. The private ownership row holds the original
binding, outstanding invitation digest and reminder schedule. Engine writes
the assignments, membership changes and audit event together under its
authority lock. Reassigning the instance changes the cluster roles and
revocation epochs. Reassigning the organization alone keeps the instance
operator and existing account ID. A role given in the organization leaves
the person's instance role as it is, so its Organization Owner can give one
to anybody on the instance, the Instance Owner included.

The Instance Owner sees and changes in the organization whatever its Organization
Owner does, whatever role they were given there, if any. They cannot take the
organization from its owner, nor give its owner another role. With a badge at a
shared terminal both owners do there what the terminal's own role allows, and no
more. What the Instance Owner is in the organization ends with the instance role.
Whoever hands it on leaves the organization too, unless they own it, and its owner
can give them a role there again. No other instance role gives anybody a place in
the organization: not while they hold it, and not afterwards.
A Viewer of the organization reads its records and does not change them, whatever
their instance role is, and the tools that count, list and move its records at once
need a higher role there than a Viewer's. Explicit business permissions, given
to a person or to their group, and any additional application policy still apply.
A Viewer gives others only the permissions they hold in the organization
themselves, unless their instance role is Admin or higher.

Where the two roles are separate, also while nobody has the Organization Owner's
yet, an instance role of Admin or Developer does not make anybody a manager of the
organization. They need the role of Admin or higher in it as well to change its
name and contact, to manage its groups or list its people, and to give or deny one
of its people or groups a permission by name. About a person, their role in it has
to be higher than that person's. The Instance Owner needs none, and nobody else
denies the Organization Owner anything, by name or through a group that they are in.
The Instance Owner is denied nothing at all, on the instance or in the organization.

While two people hold the two roles, only the Instance Owner acts on the
Organization Owner's account, whatever that person's instance role is. That is a
way to sign in as them (a link that adds a passkey, a recovery key, a badge, or
sign-in letters turned back on), the end of their sign-ins, tokens and badges,
their profile and their instance role. Anybody else who manages people is
refused with `organization_owner`, and with `organization_owner_unreadable`
when who the owner is could not be read. What is the Organization Owner's own
stays theirs to change. They are suspended by nobody while they own the
organization.

A handover of either role ends what somebody else made earlier for whoever
takes it over, together with the change of owner or not at all: each open link
that adds a passkey, each badge and each recovery key. The audit log has an
entry for each, with who made it. What they made for themselves stays, and so
do their passkeys, also one that somebody else's link added. Whoever came by the
link of an invitation has none of either from before they showed their address
(above). A sign-in already made with a badge ends by itself, after an hour at the
latest. A handover of the instance also ends the recovery keys of whoever hands it
on. An Instance Owner who is left without a recovery key gets one right after
the handover, and when that fails, when Identity starts next.

What somebody else is making for them at that moment ends with the rest, or it is
not stored: whoever asked for it is refused with `became_owner`. When who the
owners are could not be read, the answer is `owner_unreadable`, and they can try
again.

Whoever accepts reads 403 when the invitation is not good or not theirs, and 503
with `ownership_not_changed` when something could not be read or stored: the role
is where it was, and they can try again. When the commit gives an error, Identity
looks what is stored before it answers. If it cannot tell, the answer is 503 with
`ownership_uncertain`: look who holds the role before anybody tries again. The log
of the node has the cause of both.

The migration creates storage and changes no assignment. Do not replay the
first-owner setup on a claimed installation. Run `make test` with a local
test database to exercise both modes and concurrent replicas.

## A passkey that somebody no longer has

At `/passkeys` on the sign-in address a person sees which passkeys let them in,
and removes one. The page is there without assistants too, and works like the
[page of a person's connections](ASSISTANTS.md): a touch with the `purpose`
`passkeys` shows the list, signs nobody in, and leaves a ticket that is good for
five minutes. `POST /passkeys/remove` takes the ticket and the id of a passkey.

A passkey that was removed opens nothing any more, on any node. What was opened
with it ends in the same write: sessions, an assistant's connections, and the
codes, tickets and approvals that were still to be used. So do the links for
another passkey that its person made for themselves and nobody used yet. An open
invitation to an owner role that was sent with it is canceled. Its row stays, so
the device that still holds it cannot register it again.

Only what the person opened with another passkey that they still have goes on: a
lost device may be signed in by email as well. So with somebody's last passkey
every sign-in of theirs ends, and so it is when the Instance Owner removes one of
somebody else's. An assistant's connections that were made with another passkey go
on in each case. Personal tokens, badges and a recovery key stay. So when somebody
else had the passkey, end the tokens and badges that its person does not know
(`RevokeUserToken`, `RevokeBadge`), and an owner gets a new recovery key.

A window that is still open with a sign-in that has ended cannot change who may do
what. Otherwise it goes on until its node checks the sign-in again, within five
minutes.

Nobody removes their own last way in (`last_way_in`). What lets them in again is
another passkey, a sign-in email while the instance sends them and theirs are on,
or the directory that they have come by. An address that was verified once does
not, and neither does a recovery key.

The Instance Owner finds somebody else's passkeys on the same page by the address
(`POST /passkeys/find`) and removes any of them, the last one too, because they
can give that person a new way in. Nobody else does, whatever their role
(`instance_owner_required`). The audit log has `passkey_removed`, with whose it
was and who removed it, and `passkeys_refused` for every refusal.

Whoever has a passkey of the Instance Owner can do what the Instance Owner does,
until it is removed: remove their other passkeys, get a new recovery key, hand the
instance on. Nobody but the Instance Owner can remove it. So they remove one that
is lost at once, after signing in with another passkey or by email, and then get a
new recovery key.

## When the Instance Owner cannot sign in

A recovery key registers one new passkey for its person, once. An instance makes
one for its Instance Owner by itself and shows it to nobody, so they fetch one
while they can still sign in (`RotateRecoveryKey`): once they have a passkey, within
five minutes of signing in, as for [another passkey](ASSISTANTS.md). That ends every
older key of theirs, and a key that was used is replaced by one that has to be
fetched again.

With no way in left, a key opens at once. A way in is what lets somebody remove a
passkey (above). While one is on record nobody here can know that it is lost, so
the key opens a day after somebody first came with it. The day is stored with the
key: it is the same at every node, and coming again neither begins another nor
makes it shorter. Whether it is over goes by the clock of the node that is asked.

The person of the key and both owners are written to ([README.md](magiclink/README.md)).
A letter is stored with the request, and one that did not go is sent again after a
minute, then after two and so on up to half an hour, for as long as the key waits
(`component/memql/identity_letters.go`). Where roles decide the day does not wait for
the letters. Where places decide it begins once the sender accepted the one to the
person of the key, so nobody gains a day by keeping letters from going out. Whether it
arrived nobody here knows. An instance with nothing to send email with, and a person
without an address, go by the time of the request. Where email is set up and doesn't
work, no day begins. While the key waits only the Owner
changes the connection ([below](#what-the-letters-need-stays-as-it-is)), so whoever
installed the instance starts the sign-in nodes without email, and then the next request
begins the day at once. As long as the key waits,
`accounts.myAccounts` has `recoveryKey` for the same people, so a screen says it
wherever they are signed in. Neither names anybody, only the role that the person of
the key has. `myAccounts` also tells the Instance Owner while they have fetched no
key, or none since they used one.

A sign-in of the person calls it off: with a passkey, at whichever page, by a
sign-in email or through the directory. An open session, a connection, a badge or a
token does not. Whoever comes with the key after that waits another day, and so they
do when the person was suspended meanwhile, who could not have called it off. A new
key ends the request, and so does a handover of the instance.

Using the key ends every passkey, session, connection, token and badge of the
person and registers the new passkey, together or not at all. A sign-in at the same
moment either calls it off first or is refused. Another passkey, a link for one, a
token or a badge that they are just making from an older sign-in is refused too, and
so is a device that they approved before. An open invitation to an owner role that was
sent in their name is canceled. An open window goes on as after a removal (above).
What has no row to end ends by itself: a sign-in already made with a badge after an
hour at the latest, and the run of an app with its token. What was done in their name
for other people stays: open invitations, roles and rights. So they look through the
people of the organization, where an open invitation is listed, and through the audit
log, which has every change of a role or a right.

They bring the key to `/recover` on the sign-in address, in a browser that can make a
passkey. The page is on the issuer's host alone, to which passkeys belong, and is there
without assistants too. It sends the key as `Authorization: Recovery KEY` to
`POST /auth/webauthn/register/begin`, which answers `recovery_waits` with `opensAt`,
or with `letterOwed` while the day has not begun, and with `calledOffAt` when a sign-in
called off the request before. The audit log has `recovery_key_asked`,
`recovery_key_day_began` with the letter, `recovery_key_called_off` and `recovery_key_used`, and
`recovery_key_revoked` when a handover ended the key.

## When the Manager helps the Owner back in

Where places decide, the Manager can start a way back for an Owner who cannot sign in
and has no recovery key at hand (`component/memql/way_back.go`):
`POST /auth/way-back` with `{"action": "start", "kind": "link"}`, from the instance's own
page and in the Manager's own session. The Owner is written to at once. A day after the
sender accepted that letter, a link that adds a passkey goes to the Owner's address and
works for a day. The Manager reads when, and never the link or where it went: it is made
as its letter is sent, and only its hash is stored.

Any sign-in of the Owner ends it, and so does either of the two with `end`. It is over as
well when the Manager is one no more or the instance has another Owner. The next one
starts a day after the last letter at the earliest. `read`, and `waysBack` in
`accounts.myAccounts`, tell the two how it stands. The link adds a passkey and ends
nothing else: the Owner removes the one that is lost afterwards.

As long as a letter that is due has not gone out they read `letterOwed`, and nothing
goes on. The Manager
ends the way, repairs what sends the letters, and starts anew. While a sign-in node of an
older version runs, whose sign-ins end no way, `start` refuses with `way_back_older_node`. A
node says which it is a minute after its start, so finish the update of all of them first, and
don't go back to an older version while a way is open: end it first. An instance that sends no
email refuses with `way_back_no_letters`. Then the recovery key remains, and whoever
installed the instance.

## When the Owner is gone

Where places decide, the Manager can ask for the instance with a passkey:
`POST /auth/way-back` with `{"action": "start", "kind": "instance"}`. The first call
answers a challenge, and the same call with it and the credential does it. The Owner
gets a letter at once and one each week, one more at the moment that it is ready, and one
once the instance is the Manager's, at the address that they had then.

Each letter that went out counts for the days until the next one, seven at most. So the
days between the time that a letter was due and the time that it went out don't count.
`read` answers `days` of `needed`, and `letterOwed` while nothing counts. Once thirty
have counted it says `ready`, and the Manager becomes the Owner with
`{"action": "finish", "kind": "instance"}` and one more passkey, within two weeks
(`readyUntil`). After that it is over, and whoever asks again begins at nothing. That is the change that
a handover by hand makes ([One Owner](#one-owner)): the former Owner is the
Manager then, without the money, until the new Owner decides otherwise. Their recovery key
ends, and client accounts go along. Whom they brought in stays, and is the new Owner's. The new Owner
sees what the instance sells from then on. What people keep to themselves stays theirs.

A sign-in of the Owner ends it, also on the last day, and so does either of the two with
`end`. While somebody came with the Owner's recovery key, and for a day after it opens,
nobody finishes (`way_back_owner_returns`).

An Owner who works in an open window ends it too: a session of theirs in a browser that was
renewed since the Manager asked. So a window that nobody looks at delays it until that
session is over. The session of an agent provider or of a program doesn't count. For a link
an open window ends nothing: they can be signed in and have no passkey left.

A letter that came back counts for nothing, also when that is heard later: the days are
taken back, and the next letter goes a day after it at the earliest. A way to a link whose
link is out is over then. The day of a recovery key begins anew in the same way, so an Owner
whose mailbox is gone for good needs whoever installed the instance. The program that sends
the letters says so by the id of the letter (`IdentityLetterID`, `IdentityLetterBounced` in
`component/memql/identity_letters.go`).

Where no letter goes out this never completes. Then the recovery key remains, and whoever
installed the instance.

## What the letters need stays as it is

While the recovery key of the Owner waits, or a way back that the Manager started, nobody
but the Owner changes what the letters depend on: a secret or a variable whose name begins
with `EMAIL_ACS_`, and the Owner's address. Such a write is refused with `way_back_waits`,
also one by the server or with the operator's key (`component/memql/way_back_letters.go`).
It holds until the way is over. A Manager whose letters don't go out ends their way,
repairs the connection and starts anew. Who the letters are from, and which connection the
sign-in nodes use, are settings of those nodes: whoever installed the instance has them.

## An installation that already has its owner

An installation claimed before owner invitations has one owner of both the
instance and its organization. The ownership page hands on one role at a time
and is the only way to hand on either, so nobody takes over from that owner
before the page is open. Where places decide it is open already ([One Owner](#one-owner)),
and these steps are only for the invitations to a first owner. Open it once, in this order:

1. Run this version on every node, with `MEMQL_IDENTITY_FIRST_OWNER` still
   unset. Earlier versions refuse to change an organization with separate
   owners.
2. Run the Identity program once more beside the running one, with its
   settings: `kubectl exec deployment/identity -- /node owner-roles separate`.
3. Remove the bootstrap owner fields and set
   `MEMQL_IDENTITY_FIRST_OWNER=invitation` on Identity. Set it on Sites once
   Identity is ready.

The command records which address the claim belongs to and opens the page,
together or not at all, with an audit event that names the installer. Who owns
what stays as it is. It needs exactly one active owner of both, a completed claim
and settings that can take invitations. It exits 0 when done, 1 when refused
and 2 for a wrong command line. A refusal changes nothing. After a lost
connection, run it again: it says when the page is already open. No
request reaches it. Other nodes follow within a minute.

With `MEMQL_PLACES=off` the command gives the one owner both roles, separately.
Give it the setting that the nodes have. An instance that was set up, or whose
page was opened, where places decide needs the command again with that setting,
before anybody hands one role on. An invitation that is still open from there ends
with it. Run it with this version, before an earlier one takes over: an earlier
version hands on nothing of such an instance as it is, and its own command
refuses a claim that names its address.
Whoever opened the organization by their instance role keeps that role in it,
recorded as the owner's approval. Everybody else in it has the role there that
their instance role names, and a Viewer's if theirs is one that was made on the
instance, until the Organization Owner gives them another. From then on the
[rules above](#independent-ownership) hold: a new Developer or Admin of the
instance needs a role in the organization to open its content. Work nobody is
signed in for keeps running for the organization.

With the setting on before the command, or beside bootstrap owner fields,
Identity does not start and says what to do. The replicas already running
keep serving.

`owner-roles undo` closes the page, and makes two roles that are separate one
again, which an earlier version needs. It does both whatever `MEMQL_PLACES` was
when the page was opened, and `separate` opens it again afterwards, also after an
undo by an earlier version, which can leave the page open without its address:

1. Unset the setting on Sites, then on Identity, and wait for every replica.
   An undone claim with the setting on would shut everybody out. In the same
   change put the bootstrap owner fields back or remove all five settings of
   the claim mailbox: Identity does not start with the mailbox alone.
2. Run `owner-roles undo` as above. It needs that no invitation is open. For
   separate roles it needs one person in both as well, and nobody who is an
   Admin or Developer of the organization but not of the instance. With the two
   roles one, everybody is in the organization what their instance role is, so
   theirs would end. That goes by the roles that are stored, also where places
   decide. A role in the organization is changed where roles decide, so for such
   a refusal set `MEMQL_PLACES=off` first.

After a handover of one role the way back is closed until one person has both.
