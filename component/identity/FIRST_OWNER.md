# First owner by invitation

For a fresh hosted installation, set `MEMQL_IDENTITY_FIRST_OWNER=invitation`
on every Identity and Sites replica. Keep that selection consistent across
restarts. Leave it unset for existing installations. A completed enrollment,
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

## Independent ownership

A fresh invitation setup with the ownership migration starts with one
Instance Owner. Until the primary organization has an Organization Owner,
its business content stays closed to the operator. A self-managed installer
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
link grants nothing. There can be one pending handoff at a time.

The cluster role identifies the Instance Owner and the primary account
names its Organization Owner. The private ownership row holds the original
binding, outstanding invitation digest and reminder schedule. Engine writes
the assignments, membership changes and audit event together under its
authority lock. Reassigning the instance changes the cluster roles and
revocation epochs. Reassigning the organization alone keeps the instance
operator and existing account ID. Explicit business permissions and any
additional application policy still apply.

The migration creates storage. Older installations keep their assignments
and require a separate reviewed mapping before enabling a split. Do not
replay the first-owner setup on a claimed installation. Run `make test`
with a local test database to exercise both modes and concurrent replicas.
