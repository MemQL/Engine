# Browser email sign-in

The first-party interface can offer a one-use sign-in link alongside passkeys. This path only authenticates existing active users whose policy allows email. It cannot create an account, accept an invitation or claim ownership.

Leave the five browser delivery settings unset to keep it disabled. A deployment needs a bootstrapped instance with HTTPS, a static CORS entry for the interface and a same-site identity origin. Set `MEMQL_IDENTITY_BROWSER_ORIGIN` to the exact HTTPS interface origin without a trailing slash. Supply the separate `MEMQL_IDENTITY_BROWSER_SMTP_ADDR` (host and port for implicit TLS), `MEMQL_IDENTITY_BROWSER_SMTP_FROM`, `MEMQL_IDENTITY_BROWSER_SMTP_USERNAME` and `MEMQL_IDENTITY_BROWSER_SMTP_PASSWORD` via protected runtime configuration. Never reuse owner bootstrap credentials. Partial configuration stops startup. Discovery reflects configuration. A separate delivery test is necessary to check the mailbox.

The interface posts to `/auth/email/methods` before offering email. Request queues delivery with a browser-bound cookie. A link can return to the root or one app path on the configured origin. The interface removes the fragment before loading settings. Only a confirmation posts the token to `/auth/email/complete`. The link lasts at most ten minutes. Cancel drops the cookie and attempts to consume any issued request. Queued delivery can still arrive. No binding means no session.

The session names the letter that opened it. For five minutes a person who has a passkey can add another one from there, as after a touch of that passkey (`identity.MayAddAnotherPasskey`).

Run `make test` with Docker available. The browser tests use a captured mailbox, check malformed destinations and cookie binding, and exercise cancellation, reuse, refresh and session standing across two replicas. Real mail delivery is outside this suite.

For an in-process delivery adapter set the exact HTTPS browser origin,
`MEMQL_IDENTITY_BROWSER_PROVIDER` and `MEMQL_IDENTITY_BROWSER_FROM` on
the sign-in node only. Do not combine these with browser SMTP settings.
The selected plug-in supplies only a sign-in delivery callback. No app
routes, customer lists or campaign jobs run for sign-in. Existing active
accounts subject to their own sign-in policy are eligible. Never log a
request body, cookie, response body or the sign-in URL.

The callback also sends the letters of the connect page, which let the person add
a passkey ([ASSISTANTS.md](../ASSISTANTS.md)). `LetterFor` of its context says
`ForPasskey` for those, so that an adapter with its own words can say so. An
adapter that does not ask sends the words it has.

With owner invitations on, the same sender carries the invitations to the
two owner roles, in their own words: from the browser SMTP mailbox, or from
an adapter that offers `OwnerInvitationDelivery` beside its
`BrowserSignInDelivery`. An adapter without it is never handed one, and the
claim mailbox sends them instead ([FIRST_OWNER.md](../FIRST_OWNER.md)).

Letters about a recovery key that waits go the same way, with owner
invitations on or off. An adapter takes them with `OwnerLetterDelivery`: a
sender, a recipient, a subject and a text without a private link. An instance
that has no mailbox and no such adapter sends none. They wait in a table and are
sent until they go ([FIRST_OWNER.md](../FIRST_OWNER.md#when-the-instance-owner-cannot-sign-in)).
The letters of a way back that the Manager starts go the same way. One of them has a link
for a passkey, so an adapter stores, tracks and logs nothing of such a letter. It may keep
the letter's id (`memql.IdentityLetterID` of the context), to say later that it came back
(`IdentityLetterBounced`).

Whoever is invited as a developer, an admin, a member or a viewer gets the link the way of
the owner invitations, with those on or off (`InvitationLetters`). The claim mailbox sends
none of these.

## Opening the link in another browser

After applying the email transfer migration, discovery can also report `transfer` and the presence of a local pending cookie. This says nothing about delivery or account eligibility. When the mailbox opens elsewhere, the user can explicitly ask for a code. A POST to `/auth/email/generate` with the link token gives that browser an eight-digit code for up to five minutes, bounded by the original link lifetime. It grants no session. Never forward a code or enter one on behalf of someone else.

Only the requesting cookie can redeem the code at `/auth/email/redeem`. The shared challenge holds a request-specific digest and five attempts. Regeneration replaces the prior code without resetting the attempt budget. A successful code or direct confirmation consumes the same request. The sign-in policy and account revision are checked again. Old challenges are pruned in bounded batches on subsequent generation, keeping spent attempt budgets beyond the maximum link lifetime. A blocked or missing cookie requires a new request. Keep request and response bodies out of logs.
