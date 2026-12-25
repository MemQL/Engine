# Assistants

An instance may accept named assistants. Nothing is accepted by default.

This part holds the settings and their checks: which clients are assistants,
and the one address, the door, that they work at. When an instance may set them,
and what it does before it goes back to an older release, is under "Switching
assistants on and off". This part also holds the page on which a person answers
an assistant (see "The connect page"), what their yes gives it (see "The
approval"), what the assistant gets for that (see "The exchange"), the kind of
access token it is (see "The token"), what is kept of a connection (see "The
connection") and the page on which a person ends one (see "The page of a
person's connections"). The authorization server metadata says
`client_id_metadata_document_supported` when the door is set and an assistant's
client id is an https address. The address is never fetched: it is matched as
written, and so are its callbacks.

## What it needs

Two settings:

- `MEMQL_ASSISTANT_DOOR_URL`, the door, for example
  `https://api.example.test/mcp`. It has a plain path outside `/memql`, and no
  user, query or fragment. It names one host, in lowercase and without the
  default port: what a client asks for is compared with it exactly. The sign-in
  node and the API node both read it, and it has to be the same on both.
- `MEMQL_ASSISTANT_CLIENTS` on the sign-in node, the list of the assistants. An
  entry is a registered client with a label, `assistant`:

```json
[{"clientId": "https://assistant.example/client.json",
  "redirectURIs": ["https://assistant.example/callback"],
  "name": "Helper",
  "assistant": "helper"}]
```

A label is a lowercase letter followed by at most 31 lowercase letters, digits
or hyphens. The door and every callback use https; http is allowed only on
`localhost`, `127.0.0.1` and `[::1]`, for an instance on one machine. A callback
has no user and no fragment. One on those three hosts that is listed without a
port may be asked for with any. A setting that breaks these rules stops the node
from starting.

An instance on one machine that is reached over http needs one setting more,
`MEMQL_IDENTITY_ALLOW_INSECURE_PAIR=1` on the sign-in node. Without it the
connect page opens, and every approval is refused with `insecure_transport`.
The setting is neither for this page alone nor for those three hosts. With it
the node takes over http every way to sign in, a new passkey, and the claim or
the change of an instance's owner, on any host and from whoever reaches it. So
it belongs on a machine of one's own, and on no instance that others reach.

An assistant is listed there and nowhere else. Every other client is listed in
`MEMQL_IDENTITY_REGISTERED_CLIENTS` or
`MEMQL_IDENTITY_EXTRA_REGISTERED_CLIENTS`. A node of an older release reads
those two and knows no labels: whoever is listed there is an ordinary client to
it. It does not know the list of the assistants. So the sign-in node does not
start when an entry of those two has a label, when a client id stands both there
and in `MEMQL_ASSISTANT_CLIENTS`, or when an entry of `MEMQL_ASSISTANT_CLIENTS`
has no label. The message names the client and the setting.

One client id is one client, with one label. Two entries of
`MEMQL_ASSISTANT_CLIENTS` for one id are not merged: the first one counts, and
two different labels stop the node.

A self-registered client is never an assistant. The discovery document offers
native programs a client id to sign in with, and never an assistant's, unless
`MEMQL_DISCOVERY_CLIENT_ID` names it.

## Switching assistants on and off

The two settings together switch assistants on. Switching them off takes both
out, the address on both nodes. The sign-in node connects no assistant and
renews no connection once one of the two is missing. The API node reads the
address alone: as long as it has one there is a door, and a token that is out
works there until it expires.

While assistants are on, every answer on a client's callback names the issuer as
`iss`, beside the `code` and the `state` (RFC 9207). That holds for every client
of the instance and not for the assistant alone, and the metadata announces it as
`authorization_response_iss_parameter_supported`. A program that accepts only the
two values it knows has to accept the third before assistants are switched on.
With assistants off no answer has an `iss`, and the metadata does not name it.

Switch assistants on only once every node of the instance runs this release. An
older node knows no assistant and refuses one, so connecting it and using it
fail whenever a request comes to that node. And an older node cannot end a
connection: its "sign out everywhere" says that it worked, and the connection
goes on.

An instance goes back to an older release in three steps, in this order. First
people end their connections, on the page at `/connections`, which is there only
while assistants are on. Then take both settings out, on every node. The older
release comes last. Between the second step and the third, ending a connection
takes a program: one that the person signs in to ends it from the list of their
sessions, alone or with all the others, and an administrator's ends it with
`revokeUserSession`.

A connection that nobody ended only rests. An older node answers its refresh with
`invalid_client`, and an assistant may take that for the end of the connection
and ask the person to connect it again. After the next update, once assistants
are on again, the connection renews and works, unless it has expired by then.

## The connect page

An assistant sends the person's browser to `GET /authorize` on the sign-in
node, as OAuth 2.0 has it: for a `code`, with a PKCE challenge (`S256`), and
with the address it was given as the `resource`. The node checks the request
and draws a page itself (`web/`). The page says which assistant wants to connect
to which instance, what it may do there and which host the browser goes back
to. "Cancel" goes back with `access_denied`. "Approve with your passkey" does
what "The approval" says. Whatever goes back names the issuer as `iss`, letter
by letter as the metadata does, because one assistant may be connected to many
instances.

An assistant gets the page only while the instance accepts assistants. The same
address has a page of its own for a tool on the person's own computer, on every
instance ([LOCAL_TOOLS.md](LOCAL_TOOLS.md)). A content security policy lets a
page load the node's own files alone, from `/assistant/static/`, so nothing in
it is inline.

A passkey belongs to one domain, so each door has its page on the host its
people sign in on:

- The instance's door, `MEMQL_ASSISTANT_DOOR_URL`: the host of
  `MEMQL_IDENTITY_BASE_URL`. A request without a `resource` means this door.
- The door of an account's live front door, `https://api.<reserved name>` with
  the same path: `id.<reserved name>`. The query `accountFrontDoorsOpen` says
  which front doors are live. An app declares it, and without it none is. The
  node asks as itself and not for a person, so the concept of the doors says
  `@rowAuthz(clusterOwner)`, or `@serverWritten` and `@rowAuthz(gatedQueries)`,
  with `@serverOnly` on the query. The second works for a query in the same
  domain as the concept, and for no other. People sign in on the host of a live
  door, so under both rules only the server writes one, and under the first a
  cluster owner too. Under a rule that keeps the node out the list is empty, with
  no error, and no front door is live. The query also needs
  `sort "row.createdAt", "asc"` and no `paginate`. The page then finds the first
  500 doors, as many as one read gives. Before a connection is refused for its
  door, the list is read to its end. A door that is written between two of those
  reads, new or changed, must not fall between them. In this order it comes
  after all that were read. Without an order the page finds 50 doors, and the
  node cannot read the rest.

A request that came to the other one's host is sent on with the same query. The
two may be one host, which then has the page for either door. Any other host
gets a 404.

What the page refuses:

- A client that the settings name neither as an assistant nor as a tool, or a
  callback they do not list for it, gets a 400 page. So does a request with two
  of either. The browser is never sent to an address the settings do not list.
- The rest goes back to the callback, with the `state` that came: a parameter
  that comes twice as `invalid_request`, a response type other than `code` as
  `unsupported_response_type`, a missing challenge or another method as
  `invalid_request`, and a `resource` that is no door of this instance, or more
  than one, as `invalid_target`.

Each refusal is one line on the node's log. It names the client and what was
wrong, and never the `state` or the challenge. Of a long value it keeps the
start. The 400 page shows the line's reference.

The node reads which front doors are live at most once a minute. Until it knows a
new one, a `resource` that names it is refused with `invalid_target` and its
sign-in host gets the 404, also when the door itself is there already. The page
does not read the list again before it says no: anybody can ask it, for any
address.

While the node cannot read which front doors are live, it goes by the list it
had. A host or a `resource` that would be a front door's and is not on that list
is not refused. The person gets a 500 page that asks them to try again, with the
reference of its line on the log, and the assistant is told nothing. What is the
instance's own, its door and its sign-in host, needs no list.

## The approval

A person approves an assistant by touching their passkey on the connect page.
The page uses the routes that begin and finish any sign-in with a passkey,
`POST /auth/webauthn/login/begin` and `/finish`. For an assistant this is no
sign-in (`http/assistant_connect.go`): it starts no session and sets no cookie.
The assistant gets a code on its callback instead. The code works once, within a
minute, and is for one account of the person's:

- Through the door of an account's front door, it is for that account. The
  person has to be in it.
- Through the instance's door, it is for the one account the person is in. A
  person in several is asked which: finish answers with the accounts and a
  ticket, and the page sends the ticket and the picked account to
  `POST /authorize/approve`. Where the names of two accounts look the same, the
  page shows their ids beside them. The ticket works once, within five minutes,
  on the sign-in host it was made on. A person who leaves the page instead has
  connected nothing.

The engine says which accounts a person is in, as it does for every client. It
is asked again when one is picked, and so are the settings.

The touch counts only on the connect page of the door the assistant asked for,
because no other page says what is approved. The page's origin is part of what
the passkey signs, and is read from there. It names the host, and not the page
on it. So no page on a sign-in host may ever start a passkey prompt with options
that were handed to it from outside, in its address or by another window: the
person would sign for whoever wrote them. A page asks the node for the options
itself, for what it says on the page (`web/static/page.js`).

What a touch is for names its challenge (`webauthn/login.go`): a sign-in has one
name, an approval another, and each `purpose` its own. The sign-in nodes of an
instance share the challenges, and while it is updated they may be of two
releases. One that knows neither approvals nor purposes finds no challenge for
such a touch. It answers `challenge_not_found` and signs nobody in, and the page
asks for another try.

The passkey is the only way in. These routes refuse an assistant's client id
with `unauthorized_client`: `POST /auth/magic-link`, `GET /auth/oidc/start`,
`POST /device/code`, the device grant at `POST /oauth/token`, and passkey
registration, `POST /auth/webauthn/register/begin` and `/finish`. The page tells
whoever used no passkey to ask an administrator for a link that adds one
(`IssueEnrolmentLink`), in case they have none.

Whoever has a passkey adds another one within five minutes of signing in with
it, or with a sign-in letter (`identity.MayAddAnotherPasskey`). From any other
session the registration routes answer `fresh_sign_in_required`, and so does
`IssueEnrolmentLink` when a person asks for a link for themselves. A first
passkey is added from any session. A link from an administrator needs none.

What else is refused, by the code the page gets:

- `invalid_client`, `challenge_required` and `invalid_target`: the connect page
  would refuse the request too, as the settings are now.
- `assistant_elsewhere`: the passkey was touched on another page.
- `person_inactive`: the person is no longer active.
- `no_account`: the person is in no account.
- `not_in_account`: the person is not in the front door's account, or not in the
  one they picked.
- `invalid_ticket`: the ticket is unknown, used, expired, for something else or
  from another sign-in host.

With `lookup_failed`, and a 500, nobody is refused: the node could not read
something, such as the person's accounts or which front doors are live. Nothing
was approved. The page asks for another try, and a ticket still works. On the
trail it is a failure.

Each approval is on the audit trail as `assistant_connect_approved`, and each of
these refusals as `assistant_connect_refused`, with its reason. A passkey that
is not accepted at all is there as it is for any sign-in. Once the node begins
to write the code, closing the page does not stop the approval, and it is on the
trail like any other.

## The exchange

An assistant posts its code to `POST /oauth/token` on the sign-in node, and gets
a session of its own (`http/assistant_token.go`): an access token, how long that
lives, and a refresh token. It never gets the person's own session, and nothing
here sets a cookie.

The approval may be a minute old, and another node may have taken it. So all of
it is asked again before the code is used up: that the settings still name the
client and its callback, that the address is still a door of the account, that
the person is active, and that they are still in the account. The code is good
only for the client and the callback it was made for, with the PKCE verifier.
The request may name a `resource`, and then it has to be the code's. Of any
number of requests with one code, at the same moment and on different nodes, one
gets the session.

The session is written once, with its refresh token on it. When the node fails
before the code is used up, the code still works. When it fails after that,
there is no new session, and the person connects the assistant again. A
connection may have ended by then to make room, and the audit trail says so.

From the moment the code is being used up the exchange goes to its end, also
when the assistant hangs up. The connection is then on the trail and in the
person's list like any other, though nobody got its tokens.

`grant_type=refresh_token` gives the assistant the same again (`refresh/`), for
the same person, account, door and session. The person's name and role are read
anew each time. The assistant has to send its `client_id`, in the body. A
refresh is refused once the session has ended, the settings no longer name the
client as an assistant, the address is no longer a door of the account, or the
person is no longer active or no longer in the account. The rest is as for a
person's session: the lifetimes, a new refresh token each time, the one before
it good for another 30 seconds, and the end of the session when an older one
comes back. `POST /auth/refresh` is for a browser and refuses an assistant's
token.

An assistant refreshes one at a time: two refreshes at the same moment are both
answered, and only the refresh token that the node wrote last goes on.

An assistant that the settings no longer name is refused at its next refresh, and
its last access token works until it expires, 15 minutes unless the instance says
otherwise. Ending the connection stops that token at once.

A door of the account is the instance's own door, or the live front door of that
very account. An assistant sends its tokens to the address, and once that is
somebody else's, they would get them. So when `MEMQL_ASSISTANT_DOOR_URL`
changes, every connection made at the old address has to be made again.

A node keeps its list of the front doors for a minute, and longer while it
cannot read it again. A connection whose door is on that list goes on. Before
the node refuses one whose door is not, it reads the list once more, to its end.
When it cannot, or when the query gives only a part of the doors, it answers
with a 500, and the assistant tries again.

An assistant holds no session of a person's own. From the moment the settings
name a client as an assistant, a refresh refuses it every such session, also one
that it got before, as an ordinary client. The session is not ended by that.

A session that was ended stays ended, also when a refresh of it runs at the same
moment.

What the assistant reads when it gets nothing:

- `invalid_grant`: the code or the refresh token gives nothing, whatever the
  reason. The person has to connect the assistant again.
- `invalid_target`: the request named another address than the code's.
- `invalid_client`: the client is not registered, or not with that callback.
- `invalid_request`: the request is not complete, for example without the
  `client_id` in its body. That says nothing about the connection, and is on no
  trail. For a refresh without it, the node's own log names the session.
- `internal_error`, with a 500: the node could not read or write something. That
  says nothing about the connection.

Each new connection is on the audit trail as `session_created`, and each refused
code as `auth_code_redemption_blocked`, or `auth_code_replay` when it had been
used. They name the client and its label, and a refusal its reason. Refreshes
are on the person's sign-in activity, as those of any session are. The digest
that a refresh leaves there is what a copy of the older token is known by. So an
event is written whether or not its sender still waits for the answer, on either
log (`audit.go`).

The notice of a new sign-in is sent for a new connection too, with the
assistant's name in it, by a server that has a `SignInNotifier`. The nodes of
this repository have none.

## The token

An assistant has a kind of access token of its own: its `class` is `assistant`,
and it is for an audience of its own, the instance's with `/assistant` after it.
A node holds the two to each other: a token of this class for the instance's
audience is no good, and neither is any other token for the assistant's. So a
node that does not know the class refuses the token by its audience.

It names the person the assistant works for and the session of the connection,
and it stops when that session does. It also names the door, the label, and the
one account the connection works in. It lives for the access token lifetime the
sign-in node is configured with, 15 minutes by default.

It is not the person signed in. Wherever a node asks for any other access token,
it refuses this one with the code `caller_class_rejected`:

- a request over HTTP gets a 401 with it;
- a stream opened with the token ends with it, the one between two nodes too;
- an open stream that is handed the token as its next one answers with it, and
  stays open on the credential it has.

An API node gives a token of a class it does not know the same answer: a newer
sign-in node signed it, and what it may do is not known there.

The node's log says whose connection it was. The sign-in node writes it to the
audit trail too, as `assistant_token_refused`. Only `VerifyAssistant` in
`verifier/` accepts the token, and only the door calls that
(`app/ASSISTANT_DOOR.md`).

## The connection

A person connects an assistant by approving it with their passkey, for one
account. `assistant_store.go` writes three kinds of row for that:

- **The code** the approval issues (`v1:identity:authCode`). It names the
  account and the address the assistant was approved for.
- **The session** the code is exchanged for (`v1:identity:authSession`, with
  the source `assistant`). It names the client, the label, the account and the
  address. Whatever ends all of a person's sessions ends it too, and the
  person's own list of sessions shows it with its label. A sign-out ends what
  the person is signed in with, and not a connection: whoever sends one of its
  tokens to `POST /auth/logout` is answered as if they had sent none.
- **The ticket** that keeps a page's place between two requests
  (`v1:identity:connectTicket`). It lives five minutes. A `connect` ticket
  finishes one approval and works once. A `connections` ticket lets the person
  end their connections until it expires. The page where an owner replaces the
  master key, which has nothing to do with an assistant, keeps a ticket of the
  same kind for its own purpose (`http/master_key.go`).

Each row keeps a SHA-256 digest, never the code, the token or the ticket.

All three kinds are the server's own, an assistant's rows and everybody else's.
Each says so of itself, in `dsl/identity/concepts.memql`. No client writes one,
whatever the role of the person signed in to it. A code and a ticket are read by
the server alone. A person reads their own sessions and nobody else's.

The approval writes the code and the `connect` ticket, the page of a person's
connections the `connections` ticket, and the exchange the session.

A person has at most five live sessions of one client of an assistant, or as
many as the client's `maxActiveSessions` in the settings. One connection more
ends the oldest, with the reason `replaced`, also when two are made at once. The
audit trail has it as `assistant_connection_replaced`. The person's own sign-ins
with the same client are counted apart, and neither count ends the other's.

A person can end a connection from the list of their own sessions too, alone or
with all the others. That goes to its end though they close the tab, and the audit
trail has it once, as `session_revoked`.

An administrator sees another person's sessions in one list,
`sessionsForSubjectAdmin`. It names the client and the label, not the account
or the address. `revokeUserSession` ends one of them, a suspended person's too.
Like every change to a person, that takes a role above theirs, or the owner's.

## The page of a person's connections

At `/connections` a person sees which assistants can act as them, and ends any
of them. It is on every host that has the connect page, and needs nothing but
their passkey. Removing a connector in an assistant does not end the connection
here. This page does: it ends the session, and the assistant's token stops with
it.

The page has the person touch their passkey. The touch is begun with the
`purpose` `connections`, for no client, and counts only on this node's own page
of that host. It is no sign-in (`http/assistant_connections.go`): it makes no
code, starts no session and sets no cookie. Finish answers with the person's
connections and a ticket. `POST /connections/end` takes the ticket and the id of
one connection, ends it and answers with the ones that are left. The page keeps
the ticket in its memory. It ends any number of them, on the host it was made
on, until it expires after five minutes.

While an instance is updated, a page may meet a node of another release. A node
that does not know the purpose refuses it with `unknown_purpose`, by begin and
by finish. One that knows no purposes finds no challenge for it (see "The
approval"). The list is in the answer also when it is empty, and the page takes
an answer without one for a failure.

Whose connections these are is what the passkey said, and nothing that the
browser sends. Every request asks again whether the person is active.

Each connection is shown with:

- the assistant, by the name the person approved it under;
- the account: its name, with its id where the name of another account of the
  person looks the same, or its id alone when the name is not known;
- the host of the door it works at;
- when the person connected it, and when it was last used, if that is another
  time. It is when the assistant last got an access token: first when it was
  connected, and then about once in the life of one for as long as it is at
  work.

What is refused, by the code the page gets:

- `assistant_elsewhere`: the passkey was touched on another page.
- `person_inactive`: the person is no longer active.
- `invalid_ticket`: the ticket is unknown, expired, for something else or from
  another sign-in host.
- `unknown_connection`: the person has no such connection. The page learns no
  more of a session of somebody else's, or of a sign-in of their own.

`lookup_failed` means here what it means for an approval.

Each connection that is ended is on the audit trail once, as
`assistant_connection_ended`, also when two pages end it at the same moment, or
when the person closes the page right after "End". One that had ended already
stays as it ended, with when and why. Each of these refusals is there as
`assistant_connections_refused`, with its reason.

The requests of this page and of the connect page count as passkey sign-ins:
one address has 240 of them an hour, or `MEMQL_IDENTITY_PASSKEY_LOGIN_PER_HOUR`.
After that the page says that there were too many attempts, and to try again
later. The node goes by the first address in `X-Forwarded-For`. So the count
holds behind a front that writes the caller's address there itself, in place of
what the caller sent.

## Names on the pages

A person goes by names on both pages, and most of them were chosen by somebody
else. A page writes each as text, apart from its own words, so that a name that
runs from right to left turns none of them. The characters that turn the
direction of text are left out, and a name that shows nothing counts as none
(`names.go`).

Two names look the same when they differ only in white space, or in characters
that show nothing. Different letters that look alike are not found, and neither
is one letter that is written with other characters, such as an accent apart.

## Tests

`make test` runs them with the rest of the repository.

- The settings: `assistant_test.go`, `config_domain_extras_test.go` and
  `oauth_metadata_test.go`. That a sign-in node stops at a wrong list:
  `app/assistant_clients_start_test.go`. That no script and no page lists an
  assistant as an ordinary client: `tests/repo/assistant_setting_test.go`.
- Which address is a door: `assistant_test.go`, `frontdoor_test.go` and, over a
  database, `frontdoor_db_test.go`.
- The connect page: `web/authorize_test.go`, `web/static_test.go` and, on a
  started sign-in node, `app/connect_page_db_test.go`.
- The approval: `http/assistant_connect_test.go` and, on two nodes over one
  database, `http/assistant_connect_db_test.go`.
- The exchange and the refresh, on two nodes over one database:
  `http/assistant_token_test.go`, `refresh/assistant_rotate_db_test.go` and
  `refresh/rotate_db_test.go`. What stands after an exchange that broke off:
  `http/assistant_token_failure_test.go`. What is on the trails when the sender
  hangs up: `http/trail_test.go`.
- The token: `assistant_token_test.go`. That it opens nothing is tested where it
  is refused: `verifier/assistant_test.go`, and `assistant_refused_test.go` or
  `assistant_refused_db_test.go` in `http/`, `component/auth`, `component/grpc`
  and `app`.
- The rows of a connection, over a database: `assistant_store_db_test.go`,
  `read_then_write_db_test.go` and `http/session_row_db_test.go`. That codes and
  sessions are the server's own: `app/sign_in_rows_db_test.go`, over a node's
  stream and over HTTP. That tickets are too, and who writes and reads every
  other kind: `record_rules_writes_db_test.go` and
  `record_rules_reads_db_test.go` in `app`.
- The page of a person's connections: `web/connections_test.go`,
  `web/static_test.go` and, on a started sign-in node,
  `app/connect_page_db_test.go`. What it asks the node for:
  `http/assistant_connections_test.go`.
- Ending one from the list of a person's sessions:
  `component/grpc/revoke_handlers_db_test.go`. That a sign-out leaves it and
  signing out everywhere does not, on started nodes:
  `app/assistant_sign_out_db_test.go`.
- The names on the pages: `names_test.go`.
- One connection from the approval to its end, on started nodes:
  `app/nodes_start_db_test.go`. The whole way of an assistant, from the address
  of a door on: `app/assistant_flow_db_test.go`.
- That what an assistant holds is worth nothing away from its door:
  `app/assistant_sweep_db_test.go` shows it to everything both nodes serve, and
  `assistant_token_test.go` names every place that takes a token.
  `app/ASSISTANT_DOOR.md` says what the sweep does not reach.
