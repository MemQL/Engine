# The door for assistants

The door is the one address of an instance that outside assistants call, for
example `https://api.example.test/mcp`. An app outside the Engine answers
there. The Engine says where the door is, and lets in an assistant whose
session was issued for exactly that address. Nobody else gets in: not a person,
not a service account, and not an assistant whose session is for another
address. The session opens the door's route and no other route of the node.

## What it needs

- `MEMQL_ASSISTANT_DOOR_URL` on the API node, which reads it once, when it
  starts. `component/identity/ASSISTANTS.md` has its rules, and says when an
  instance may set it. Without it there is no door.
- The public address of the sign-in node, for the document below:
  `MEMQL_IDENTITY_BASE_URL`, or else `https://identity.` with the domain in the
  instance's settings.
- For an account's front door to be a door as well: an app that declares the
  query `accountFrontDoorsOpen`. It returns the `reservedName`, `accountId` and
  `status` of each, and one whose status is `live` counts. The Engine does not
  declare it, and without it only the instance's own address is a door.
- An app that serves the path, with a route of the `AssistantDoor` surface:

```go
app.RegisterWiring("notices", func(w *app.Wiring) error {
	path, on := w.DoorPath()
	if !on {
		return nil
	}
	return w.Handle(app.Route{Pattern: "POST " + path, Surface: app.AssistantDoor, Handler: notices})
})
```

`DoorPath` is false on an app's own node, and on an API node with no door. The
handler learns whom it answers from `app.AssistantFrom(r.Context())`: the
person, the session, the assistant's label and the account.

A call may take 15 seconds, or what `MEMQL_SERVER_WRITE_TIMEOUT_MS` says. After
that the client gets no answer, and the handler is not told. A handler that
needs longer moves the deadline of its own answer, with
`http.NewResponseController(w).SetWriteDeadline`.

The API node does not start with an address that breaks the rules, or whose
path it already uses: another route answers there, or the path is one the node
leaves open, such as `/healthz`, or lies under one. With authentication
switched off there is no door, because nothing could check who is calling.

## Who gets in

A request that has all of these:

- It arrives at the host of the door's address, or at the `api.` host of an
  account's live front door. Such a host is a door with an address of its own:
  `https://`, the host, and the same path.
- It carries the access token in its `Authorization` header. A token in a
  cookie, in the URL or in a WebSocket offer is not looked at.
- The token was issued for that address, has not expired, and its session still
  stands. A change of the person's role ends the tokens issued before it.
- At an account's front door, the session works in that account.
- It is from no page, or from one that may ask. A browser names the page's origin
  in the `Origin` header, and a program sends no such header. A page of the
  door's own origin may ask, and one of an origin that the node's CORS rule
  allows: those in `MEMQL_SERVER_ALLOWED_ORIGINS`, or every one while that is not
  set. The origin `null`, which names no page, is one like the others. A node that
  starts with a door and lets every page ask has a warning of it on its log.

| The request | The answer |
|---|---|
| has all of these | the app's |
| arrives at a host that is no door | 404 |
| arrives at a host that may be a front door's, while the node cannot read which are live | 503 `door_check_unavailable`, with `Retry-After` |
| is from a page that may not ask, whatever its token | 403 `origin_not_allowed` |
| has a session that cannot be looked up just now | 503, with `Retry-After` |
| is a browser's `OPTIONS`, as on every route | 204, from the server |
| is any other | 401, with the pointer |

A 401 does not say why. The reason is on one line of the node's log, under the
answer's `error_id`, with the session and the person once they are known. The
token is never logged.

The node reads which front doors are live at most once a minute. One that closes
still counts as a door for so long, and one that goes live is not found until then.
The sign-in node keeps a list of its own in the same way. Until a new door is on
that one too, the connect page answers `invalid_target` for it, also when the door
itself is there already.

While the node cannot read them, the list it had stands. A host that would be a
front door's and is not on that list gets the 503 then. A client may take a 404 for
a door that is gone.

## Running a call

Behind the door an app has no power of its own. It runs calls for the person
the assistant works for, with the `CallerQuery` it asks for while it is wired.
There it names the builtins and queries its door runs:

```go
calls, err := w.CallerQuery("noticesOpen", "noticeAnswer")
```

```go
answer, err := calls.Run(r, "noticeAnswer", map[string]any{"noticeId": id, "text": text}, "")
```

`Run` takes the request the door let in, one of those operations and its
arguments. It writes the call, which goes down the stream that
`POST /memql/query` uses, with the credential the request came in with. So it
can do no more than the person could do themselves:

- It has the role the person has when it starts. After a change of role no further
  call runs with a token from before it (`token_revoked`), and with a new one the
  assistant has the new role.
- What it is shown, and what it changes, goes by the kind of record, as it does
  for the person: each kind says who reads its rows and who writes them
  (`@rowAuthz`, `@serverWritten`). The app says it of its own kinds too, or the
  node does not start.
- It runs in the account the connection was made for, whichever one the person
  is working in, and it cannot switch to another. Once the person is not in
  that account, no call runs, and no other account of theirs is tried.
- That account is what a new row records and what a provider reads with
  `auth.SessionAccountFromContext`. It is not a filter: a query shows what the
  person may see in any account, unless the call or its provider keeps to one.
- It is still not the person. A builtin that insists on their own session
  (`auth.RequirePersonSession`) refuses it. One that lets assistants in learns
  from `auth.AssistantSession` which connection asks.
- It changes something only through a builtin, because only a builtin's handler
  can ask that. A door cannot name a mutation, or a logic, which counts as a
  write even when it only reads. The stream refuses an assistant both as well,
  whatever the person may do.
- As the stream opens it is asked whether the connection and its person still stand,
  and whether the person's role has changed since the token was issued. Both are
  asked again where the call changes who may do what
  (`component/memql/RECORD_RULES.md`). So a connection that has ended by then changes
  none of that, and neither does a token from before a change of role. An app's
  builtin is asked at its first such change, and the answer holds for what it stores
  itself until it returns. An operation of the Engine's that makes one, such as
  `roleCreate`, is asked before it begins, also when an app's builtin calls it for
  the person.

The app never sees the token. The request its handler is given has no
`Authorization` header, and what a builtin's handler runs under does not give
the token either. `Run` alone finds it, for a request that came in at the door.
For any other request nothing is sent, and nothing for one that carries such a
header again, whatever is in it. The token opens the stream only on a line
inside the node's own process: at the stream's address it is refused, as it is
everywhere else.

A door runs the operations its app named, and no other. `CallerQuery` checks
the names while the node starts, when every definition is loaded. It is an error
to give none, to give one twice, or to give one an assistant cannot have run: a
name the node does not know, a mutation, a logic, one that is server-only or
disabled, or one that its call would not reach. The wiring returns that error,
and the node does not start. From then on the list is fixed, and nothing in a
request adds to it. An admin's assistant cannot have the Engine's own
`roleCreate` run unless the app named it, and an app that does takes it on
itself: most of the Engine's builtins go by the person's role and do not ask who
is calling.

A call does not reach an operation whose name the language keeps for itself,
such as `first`, `event` or `concat`: written after `builtin` or `query`, that
name is the language's. Most of these names are the app's again when it gives
them the longer way, as in `notices.event`. There the language keeps `shape` and
the names of its collection methods, so `notices.count` and `notices.sum` are
not the app's. The language keeps five names of arguments too: `now`, `actor`,
`partition`, `config` and `trace`. An operation that needs an argument of such a
name is refused as well. One that can do without it is taken, and is run without
it.

A builtin whose plug-in is not on the node is taken, because a plug-in may be
left out on purpose. The log has a warning with its name, and every call of it
fails.

An app's own test can make `CallerQuery`'s check with no node, on an engine that
has the definitions: `app.CheckDoorOperations(engine, "noticesOpen",
"noticeAnswer")` returns what would stop the node. It says nothing of a missing
plug-in.

The operation is its name exactly as the app gave it. Every argument is one the
operation declares and a call can give it, and each one it needs is there.
Anything else is a mistake of the app's. So is a value that a call cannot carry,
such as a text that is not UTF-8, and so is a cursor for a builtin. `Run` then
sends nothing. Its error names the operation or the argument, and never shows a
value.

A text arrives in the handler as it was given, whatever it holds: a quote, a
bracket or a second call in it is a part of the text. `Run` does not check that
a value is of the type the operation declares. A query with a wrong one is
refused before it runs. A builtin's handler is given it as it is, and checks it.
A query that looks for a text with a zero byte in it fails with 500, and has
changed nothing: the database holds no such text.

`Rows` are the answer's rows as `POST /memql/query` gives them. A row of a
builtin is what it answered, without the node around it. `Cursor`, when there
is one, fetches the next page of the same call, by the rules in
`component/grpc/HTTP_PAGINATION.md`. A builtin's answer is one page, and has
none.

A call that is refused or fails is a `*app.QueryRefusal`: a code, the HTTP
status that goes with it, and a reference. What went wrong is on the line of the
node's log under that reference, and the app is not told it.

| Status | Code | What happened | Changed anything? |
|---|---|---|---|
| 400 | `INVALID_ARGUMENT`, `UNKNOWN_FUNCTION` | The call is wrong as it was given, such as a value of the wrong type, or a cursor that cannot be read or is of another order. | no |
| 403 | `capability_not_held`, `PermissionDenied` | The person may not do this, or is no longer in the account. | no |
| 403 | `person_session_required` | Only the person themselves may do this, signed in. | no |
| 400, 403, 404 | the builtin's own, such as `session_not_found` | The builtin refused the call, for a reason that has a code of its own. | no |
| 503 | `Unavailable`, `session_check_unavailable` | The call did nothing, and can be asked again. | no |
| 401 | the reason, such as `session_revoked` or `token_revoked` | The connection ended, the person was suspended or their role changed, after the door let the request in. After a change of role (`token_revoked`) the assistant goes on with a new token. | perhaps |
| 500 | `RESULT_TOO_LARGE` | The call ran. Its answer is too large to give. | as when it works |
| 500 | `Unknown` | The answer was lost. The call may have run. | perhaps |
| 500 | `Internal`, and any other | The call failed, perhaps halfway. | perhaps |

A call lasts no longer than the request's context, and `Run` sets no limit of
its own. When the context ends first, the error is the context's and no refusal,
and something may have been changed. To give a call less time, pass a copy of
the request with a context made from its own.

### How a builtin refuses

That a refusal changed nothing is for the builtin's handler to keep. It refuses
before it changes anything, with an error of its own that wraps one of these:

| The error | The app is told |
|---|---|
| `memql.ErrInvalidArgument` | 400 `INVALID_ARGUMENT` |
| `memql.ErrCapabilityNotHeld` | 403 `capability_not_held` |
| what `auth.RequirePersonSession` returned | 403 `person_session_required` |
| what `auth.CredentialStands` returned | 401 with the reason, such as `session_revoked`, or 503 `session_check_unavailable` |
| a `*memql.BuiltinRefusal` | the code it names: with 400 for the status `InvalidArgument` or `FailedPrecondition`, 403 for `PermissionDenied` and 404 for `NotFound` |

The last is for a reason that whoever asked can do something about. Its status is
one of those four. With another, or with none, the call has failed, and the app is
not told the code. Its sentence is on the node's log and nowhere else.

```go
return nil, &memql.BuiltinRefusal{Status: int32(codes.NotFound), Code: "notice_not_found", Sentence: "no open notice has this id: " + id}
```

`capability_not_held`, and a handler's own refusal with the status
`PermissionDenied`, say that the person may not do this. When a read of their
rights failed during the call, nobody can say so. The app is told 503
`session_check_unavailable` then, and can ask again.

With any other error the call has failed, and it is logged as a failure of the
node's. So it is when a call that the handler makes is refused and the handler
hands that error on, in whatever words: by then the handler was at work, and may
have changed something. If it has not, and means to refuse, it says so itself:

```go
return nil, fmt.Errorf("%w: %v", memql.ErrInvalidArgument, err)
```

The Engine knows a handler's calls by the context they are made with, which is
the one the handler was given or one made from it.

A handler that takes the `*memql.BuiltinRefusal` out of such an error, with
`errors.As`, and returns it refuses by itself too. The app is told that nothing was
changed, so a handler that has changed something by then returns the error as it
is.

## Asking a person to approve something

An app may want a person's own yes before it does something: for what their
assistant asks, or for a device that has no credential yet. It asks for
`Approvals` while it is wired:

```go
approvals, err := w.Approvals()
```

```go
asked, err := approvals.Ask(r, app.ApprovalAsk{
	Says:    `Lend "Ana's Mac" to Ben`,
	Details: []string{"Until tomorrow at 18:00"},
	Digest:  digest, // the SHA-256 of the call as it is to run
	Subject: "notices.noticeLend",
})
```

`asked.URL` is a page of the sign-in node, `https://<sign-in host>/approve` with
the request's id. There the person reads what is asked and touches their passkey,
or declines. Nothing happens by that alone. The app asks what became of the
request with `Take`, and does what was approved when the answer is `approved`:

```go
state, err := approvals.Take(r, asked.ID, digest)
```

What was approved for an assistant runs with the approval, so that an operation of
the Engine which asks for one has it, such as `personInvite`:

```go
result, err := query.Run(approvals.With(r, asked.ID), "personInvite", args, "")
```

`With` marks the request only when `Take` answered `approved` for that id, on this
node, for the same connection, and until a minute after the ten of the request: an
approval that was taken in the last second is used up, so its change can still run.
Any other request it gives back without a mark. A handler sees the mark as
`Approval` in what `auth.AssistantSession` answers. Nothing that an app, its caller
or an input says can set it.

`personInvite` invites somebody into the account of the connection. Its answer says who
has the link and never has it: `given` is `page` when the person finds it on the page
where they approved, and `email` when it was sent to the address. So say in your own page
where the link is. With `page` a sign-in node that sends email also mails it, right after
the answer: `deliveryState` of the invitation is `sent` once it has. Somebody in their own session approves nothing and has no such page: a
sign-in node emails the invitation while they wait, a few seconds, and when none does they
are told `invitation_not_delivered` and nobody is invited. It takes an approval whose `Says` or `Details` have the whole address
and the role (`member`) in them, each as one word, and refuses any other. It compares
nothing else, such as the group, with what the person read: that your app runs what they
approved is for its digest to hold. It uses the approval up, so one touch invites one
person.

Where places decide, `Details` have the lines that `personInviteCheck` answers as `approval`,
each unchanged, instead of the word `member`: they say every role with all that it gives. If a
role was changed since, `personInvite` refuses the approval, and the person reads and approves
the new lines.

Run `personInviteCheck` with the same inputs before you ask for the approval, so nobody
touches their passkey for an invitation that cannot be made. It refuses with the codes of
`personInvite`, and writes and uses nothing. Somebody who is on the instance already is not
invited: into the primary account both say so (`address_in_use`, `account_suspended`). Into a
client's account only `personInvite` does, with `address_not_possible` and without a reason.
That refusal uses the approval up, so through your app one touch asks about one address.
Do not guess at the reason in your own words.

Where places decide, the operations about the team run the same way: `roleSave`,
`roleReset`, `roleDelete`, `personRolesSet`, `personPermissionsSet`, `personRemove`,
`peopleKeep` and `personBringBack`. Put the lines that `roleCheck`, `personRolesCheck`,
`personPermissionsCheck` and `personRemoveCheck` answer as `approval` into `Details`, each
unchanged, and for the last two those of `peopleRemoved`, which each person there has. A line says
the operation and the person or role with its id. Without such an approval, given out to this
connection in the organization's own account and not used yet, they refuse with
`person_session_required`. So they do for one with a line of the Engine's about another change
beside its own, and once the passkey that approved it was removed. It is used up in the
transaction of the change, and stays unused when the change is refused. Which roles or
permissions somebody gets is for your app's digest to hold, and the `revision` holds what the
person saw. An approval gives no right: the operations refuse
whom they refuse in their own session. `needsApproval` in `rolesList`, `personPermissions` and
`permissionsOffered` is true through a connection.

Somebody who came by the link of an invitation themselves invites nobody until they have
shown their address. Both operations refuse them with `address_not_shown`, before an approval
is used. So does every operation that changes somebody's access, but that they may leave a
group or an account themselves, and call an invitation off. Say that they sign in once by
email or through the directory first.

An operation of your own app that gives something which goes on after its caller's session,
such as a key, or a code that a machine gets one for, sets `Outlasts` in its
`memql.IntegrationCapability`. The Engine then asks about the caller before your handler runs:
it refuses them with the same code, and it gives nothing to a badge or to a program that runs
for a person (`person_session_required`), nor to a session that has ended (`session_revoked`).

Before you offer to invite anybody, read `invites` in what `accountAccess` answers: the
roles that this person may invite somebody at there. It is absent for whoever may invite
nobody, and where the instance has no page that takes an invitation.

`personInvitationCallOff` calls an open invitation off, and needs no approval.

| State | What it means |
|---|---|
| `waiting` | Nobody has answered yet. |
| `approved` | A person approved it. This is said exactly once, so an answer that gets lost is lost: the person is asked again. |
| `declined` | A person declined it, or typed the number of the device wrong five times. The digest does not matter here. |
| `ended` | There is nothing to go by, and never will be: the request is unknown, over after ten minutes, used, of somebody else, or for another digest, or the connection no longer stands. Which of them is on the node's log, when it could be a mistake of the app's. |

An error is no answer. The request is as it was, unless the error came while the
approval was being used up: then the next answer may be `ended`. `Take` is an error also
while the Engine cannot read what the person may do, because it would refuse the change
then: ask again a little later, with the same request.

- `Ask` is for the assistant whose request the door let in. Only its person can
  approve, and only the same session, in the same account, can take it. `Take` asks
  again whether the person is active and the connection still stands: an app may wait
  for the answer with a request that came in before the person ended it, or before
  their role changed.
- `AskAnyone` and `TakeAnyone` are for a device. Whoever touches is the person, and
  `TakeAnyone` says who it was, as `Assistant.UserID` names people. Somebody who came by
  the link of an invitation and has not shown their address approves nothing for a device:
  the page tells them what helps, and the request stays `waiting`. Whoever has the
  address can open the page, also somebody whom a stranger sent it to, or whose
  assistant was misled into handing it to them. So give the device a `Number` of six
  random digits, and have the device show them. The page asks the person to type them,
  and nobody touches a passkey before they are right. It does not say them, so leave
  them out of `Says` and `Details`. After five wrong tries the request is over, and
  `TakeAnyone` answers `declined`. This protects a person who does not see the device.
  It does not protect one who is talked into typing the number of a stranger's device,
  so go by something the person did themselves before you act, and say on the page what
  the device gets. There is no session to hold the
  answer to: whoever has the id and the digest can take it. So make the digest of
  something that the device alone knows as well.
- The page is on the host where the person's passkey works. For an assistant that is
  the sign-in host of the door it came in at, where its person approved the connection.
  For a device it is the instance's own, from the settings. Nothing in a request says
  where.

The digest is the app's promise. The page shows `Says` and `Details`, and the
approval counts for `Digest`: make all three from the same call, and make the digest
again, from the call that is about to run, before `Take`. `Says` is at most 300
characters, and `Details` at most sixty lines of 120. A longer text is an error and is
never cut. A name in it was chosen by somebody. The page shows it as text on one line,
without the characters that turn the direction of text. Put a name in quotation marks,
so that it reads as one, and shorten a long one yourself.

`Approvals` works on the API node and on an app's own node, and needs
`MEMQL_ASSISTANT_DOOR_URL` there and the public address of the sign-in node, as "What
it needs" says. The page is on the sign-in node only while the instance accepts
assistants: with no assistant in `MEMQL_ASSISTANT_CLIENTS` a request can be made, and
its page is not found. An app's own node has no door. `Ask` and `Take` refuse every
request there, whatever it says of itself.

What the person sees, and what is kept, is in `component/identity/ASSISTANTS.md`,
under "The page of a request".

## The pointer and the document

Both follow OAuth 2.0 Protected Resource Metadata (RFC 9728). A 401 tells the
client where to read how to get in (section 5.1):

```
WWW-Authenticate: Bearer resource_metadata="https://api.example.test/.well-known/oauth-protected-resource/mcp"
```

The document there says which address to ask a token for, and who issues one:

```json
{"resource": "https://api.example.test/mcp",
 "authorization_servers": ["https://identity.example.test"],
 "bearer_methods_supported": ["header"]}
```

Anybody may read it. It is the only route the door adds to what the API node
answers with no credential, and a node without a door does not have it: the
address gets a 401 there, as every address does that the node does not know. On a
node with a door it is 404 at a host that is none, and for any path but the
door's. It is 503 while the node cannot read which front doors are live and the
host may be one's, and while it does not know the public address of the sign-in
node. Neither the pointer nor the document repeats what the request sent: the
host only chooses among the addresses the node knows.

## Tests

`make test` runs them with the rest of the repository. In this folder,
`assistant_door_test.go` covers the route, the document and the start, and
`assistant_door_db_test.go` covers who gets in, with real sessions and a whole
API node. `component/identity/verifier/assistant_door_test.go` covers the check
of the token. `caller_query_db_test.go` covers the calls an app runs, with the
app in `caller_query_fixture_db_test.go`. In `component/grpc`
`assistant_stream_interceptor_test.go` covers the line they go down and
`gateway_query_test.go` what comes back, and in `component/memql`
`handler_calls_test.go` covers whose refusal a refusal is.

`approvals_test.go` and `approvals_db_test.go` cover who gets an approval, and
`approvals_flow_db_test.go` goes the whole way of one over the sign-in node, the API
node and an app's own node. `approvals_with_db_test.go` covers what runs with one, and
`approvals_invite_db_test.go` an invitation, from the assistant to the link on the page.

`assistant_flow_db_test.go` goes the whole way over both nodes, started as their
programs start them. An assistant that knows the address of a door finds the way
in, is connected by its person, reads for them, refreshes and is ended by them.
The app, the person and the assistant are in `assistant_flow_fixture_db_test.go`.

### The sweep

`assistant_sweep_db_test.go` holds that what an assistant has opens its door and
nothing else. It asks both nodes for everything they serve: as anybody asks, and
then with the assistant's tokens, in each of the eight places where a node looks for
a person's. The two answers have to be the same, except that an assistant is told
`caller_class_rejected` where a person's token is wanted. The routes, the stream
methods and the operations are read from the nodes, so a new one is asked for by
itself.

A request does not find out everything. What the sweep misses is held elsewhere:

- It asks a route with one body, with `x` for a wildcard, and with `GET` and `POST`
  when the pattern names no method. A route that looks at something else before the
  token gives everybody the same answer then, and so does one that looks for a token
  in a ninth place. It asks no listener but the HTTP server, the stream and the
  channel between nodes. There is one more today, the installer's socket on the
  sign-in node, which takes no token. For all of this there is
  `TestWhoeverTakesATokenIsNamed` in `component/identity`. It reads the repository
  and names every function that asks for a token in a way that an assistant's would
  pass. A new one fails it until somebody has seen that it refuses an assistant's,
  and names it there.
- A middleware may answer a path of its own, which is on no list of routes.
  `TestEveryMiddlewareRegistrationIsAccountedFor` has it say which, and the sweep
  asks for that path then.
- A route may be mounted once the node serves. The node stops at it, and
  `TestRoutesRegisterThroughRecordingHelpers` leaves no way round that.
- An app's own node is not started for it. It has no door, and the check in front of
  its routes is the API node's.
