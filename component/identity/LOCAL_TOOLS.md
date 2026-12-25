# Tools on a person's own computer

A tool is a program that a person starts on their own computer, such as one for
the command line. It can sign in as them on an instance whose settings name it.
It opens a page of the sign-in node in their browser, they touch their passkey
there, and the tool gets a session of theirs. It can then do what they can do,
and the page says so.

A tool is no assistant. An assistant works in one account, at one address, and
in the apps that are offered to it ([ASSISTANTS.md](ASSISTANTS.md)).

## What it needs

The settings of the sign-in node name the tool as an ordinary client, in
`MEMQL_IDENTITY_REGISTERED_CLIENTS` or
`MEMQL_IDENTITY_EXTRA_REGISTERED_CLIENTS`:

```json
[{"clientId": "example-tool",
  "redirectURIs": ["http://127.0.0.1:7421/callback"],
  "name": "Example tool"}]
```

The callback is where the tool waits for its answer. It is http on `127.0.0.1`
or `localhost`, with a port, and has no user and no fragment. One that is listed
without a port may be asked for with any. On the page it is otherwise the listed
one to the letter, its query included. The page calls the tool by its `name`, or
by its `clientId` when it has none. A client that registered itself is not in
the settings and gets no page.

Nothing else switches the page on. It is there on every instance that has a web
address to sign in at, `MEMQL_IDENTITY_BASE_URL`, with assistants or without. An
instance on one machine that is reached over http needs
`MEMQL_IDENTITY_ALLOW_INSECURE_PAIR=1` too. When that may be set is in
[ASSISTANTS.md](ASSISTANTS.md#what-it-needs).

## The way in

The tool makes a PKCE secret and a `state` that nobody can guess. It waits at
its callback, and opens `GET /authorize` on the host of
`MEMQL_IDENTITY_BASE_URL` in the person's browser. The address has each of these
once:

| Parameter | Value |
|---|---|
| `client_id` | the tool's `clientId` |
| `redirect_uri` | its callback |
| `response_type` | `code` |
| `response_mode` | `form_post` |
| `state` | the tool's, with no white space at its start or end |
| `code_challenge` | the challenge of its PKCE secret |
| `code_challenge_method` | `S256` |

The page is on that one host. The sign-in host of an account's front door sends
the request on to it.

The page says which tool asks and what a yes means. Nothing happens until the
person presses "Sign in with your passkey" and touches it. The browser then
sends the callback a form, `POST` and `application/x-www-form-urlencoded`:

- `code`, which works once, within a minute.
- `state`, for the tool to compare with its own.
- `iss` while assistants are on, the issuer as the metadata has it. With
  assistants off there is none.

The page tells no other site what its address is. So the form comes with the
`Origin` `null` and without a `Referer`, and the tool knows its answer by the
`state`.

Safari can ask the person before it sends the form, because the form goes from
`https` to `http`: `This is a non-secure form.` The page tells them to press
"Send". Whoever says no stays on the page, and can press its button again some
seconds later. Let the tool say the same before it opens the browser. The minute
of the code runs while the question stands. The page sends the form once the
browser's window for the passkey is gone, because Safari cannot ask while it
stands.

In every browser the page gives its button back three seconds after it sent the
form, if the browser is still on it. So the tool answers the form within that
time. A second form can come all the same, with the same `state` and another
code. The first one that arrives counts.

The tool exchanges the code at `POST /oauth/token`, with the PKCE secret as
`code_verifier`, for a session of the person's own. It answers the form with a
page, or sends the browser on to an address of its own origin. The policy of the
sign-in page names that origin alone, and some browsers go to no other from
there.

The code stands in no address. No address bar, no history and no log on the way
has it, and nobody can be talked into passing on an address that holds it. That
is why the tool has to ask with `form_post`.

The touch signs in the tool, and not the browser: that gets no session and no
cookie. The callback decides this, so it holds too for a tool that keeps a
passkey of its own and signs in without the page.

Somebody who came by the link of an invitation may sign in a tool before their
address is shown. It does no more than they may themselves
([ASSISTANTS.md](ASSISTANTS.md#the-page-of-an-invitation)). The sign-in that shows
the address ends its session with their others.

## What is refused

- A client that is no tool of the settings, or a callback they do not list for
  it, gets a 400 page. So does a request with two of either. The browser is
  never sent to an address the settings do not list.
- The rest goes back in the address of the callback as `error`, with the `state`
  and, while assistants are on, the `iss`:
  - `unsupported_response_type`: a response type other than `code`.
  - `invalid_request`: a parameter that comes twice, another `response_mode` or
    none, no `state` or one with white space around it, or no challenge with
    `S256`. Also a callback on `[::1]`: a browser sends no form from the page to
    an IPv6 address.
  - `invalid_target`: a `resource`. A tool connects to no door.
  - `access_denied`: the person pressed "Cancel".
- What goes wrong after the button stays on the page, and the person can try
  again. The tool is not told of it, nor of a page that was closed. So it has to
  stop waiting on its own.

Each request that the node refuses is one line on its log. The line names the
client and what was wrong, and never the `state` or the challenge. The 400 page
shows its reference.

## Tests

`make test` runs them with the rest of the repository.

- Which client is a tool: `config_redirect_test.go`.
- The page: `web/authorize_test.go`, `web/static_test.go` and, on a started
  sign-in node, `app/connect_page_db_test.go` with assistants and
  `app/hosted_claim_db_test.go` without.
- That a touch signs in the tool alone: `http/passkey_signin_page_test.go`.
- The whole way, from the page to the session, on two nodes over one database:
  `http/local_tool_db_test.go`.
