# Password recovery and email delivery

What the reset flow does, how to turn it on, what fails and how, and what to do when a link or a
mailbox is compromised.

Code: `apps/api/src/password/` (service and routes), `apps/api/src/delivery/email.ts` (delivery
port and transports), `apps/api/src/ui/password-recovery.page.ts` (pages),
`packages/config/src/password-recovery.ts` (configuration and its fail-closed rules). Tests:
`packages/testing/src/password-recovery.integration.test.ts`,
`packages/config/src/password-recovery.test.ts`.

## Deployment prerequisites (blocking)

- **Production starts with recovery enabled only with the `ses` transport.** `IDENTITY_PASSWORD_RESET`
  defaults to `enabled` and `PRODUCTION_EMAIL_TRANSPORTS` is `['ses']`, so with `NODE_ENV=production`
  (which every AWS task definition sets) Identity exits at startup unless the task definition
  either sets `IDENTITY_PASSWORD_RESET=disabled` or configures `ses` completely (below).
- **The SES side exists first.** A verified domain identity with DKIM, a configuration set, the
  account out of the SES sandbox, and a task role allowed to send from `IDENTITY_EMAIL_FROM` only.
  In munaxa-platform that is `identity_email_config` (`infra/aws/stack/identity-email.tf`).
- **Reset links carry the token in the query string.** The request log records only the path,
  but an ALB, CloudFront or other proxy access log on `/api/auth/password/reset` records the full
  URL, so those logs contain live bearer credentials for up to the link TTL. Before enabling
  recovery anywhere: either keep load-balancer and CDN access logging off for this path, or treat
  those logs as secret (restricted access, short retention). The token leaves the URL after the
  first request (it moves into a form field), so only the initial `GET` is exposed.

## The flow

| Route                                        | Does                                                                                                                                                                        | Never                                                                                          |
| -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `GET /api/auth/password/forgot`              | Request form                                                                                                                                                                |                                                                                                |
| `POST /api/auth/password/forgot`             | Ask for a link. `202 {ok:true}` (form: `303` to the "sent" notice)                                                                                                          | Answers differently for a known, unknown or disabled account, or an unknown organisation       |
| `GET /api/auth/password/reset?org=…&token=…` | Inspect a link: renders the new-password form, or "invalid or expired". `Accept: application/json` gets `{valid}`                                                           | Consumes the link                                                                              |
| `POST /api/auth/password/reset`              | `{organisation, token, password}`. Sets the password and signs every device out. `200`, `400 AUTH_RESET_TOKEN_INVALID`, `422 AUTH_PASSWORD_POLICY / AUTH_PASSWORD_BREACHED` | Signs the user in. They sign in normally afterwards, so MFA, when enrolled, is still asked for |

Every route answers `404` when recovery is disabled and `503 AUTH_RESET_UNAVAILABLE` when it is
enabled but cannot deliver.

The rules themselves (token generation, 256-bit tokens hashed at rest with the deployment pepper,
single use by compare-and-swap, binding to the password in force at issue time, only the newest
link valid, policy and breach checks) are Platform's `PasswordResetService`, used unchanged.
Identity adds:

- **Atomic completion.** Platform performs completion as five port calls (claim, password write,
  token-version bump, revoke other links, `onReset`). Identity runs the whole call, plus the
  session and refresh-lineage revocation in `onReset`, inside one PostgreSQL transaction
  (`PrismaService.unitOfWork`): every adapter's `withTenant` joins it. The account row is locked
  `FOR UPDATE` first, so a concurrent password change cannot interleave. If any step fails, or the
  process or its connection dies, PostgreSQL rolls all of it back: the link is still usable and
  the old password and sessions are untouched. There is no state in which a link is spent but the
  password is unchanged, or the password is changed but old sessions still work. Tested by
  injecting a failure at each step and by terminating the transaction's backend mid-way.
- **No enumeration, including by timing.** The request is answered after only the input-shape
  check and the rate limits, both independent of any account. Looking up the organisation and
  account, writing the token and sending the email happen afterwards, off the request path.
- **Links from configuration only.** `IDENTITY_PASSWORD_RESET_URL` plus `?org=&token=`. The
  `Host` and `X-Forwarded-Host` headers are never read.
- **Mail scanners cannot burn links.** `GET` only inspects. The token moves from the URL into a
  hidden form field and is spent by the `POST`.
- **Delivery fails closed.** No transport: recovery is unavailable and writes nothing. A
  transport that refuses a message (after up to three attempts for retryable failures) has the
  token it carried revoked immediately, so no live, undelivered link is ever left behind.
- **Abuse limits, shared.** `POST /forgot`: 5 per hour per client address and 3 per hour per
  (organisation, identifier digest), in the shared Redis cache, keyed the same way whether or not
  the account exists. If Redis cannot be reached the request is refused with `503` (Platform's
  limiter allows on failure; recovery deliberately does not). The `GET`/`POST /reset` routes are
  covered by the edge's Platform baseline rule `password-reset-per-ip` (5 per hour per address).
- **Nothing sensitive is logged.** No token, password, address or link appears in any log line or
  audit payload. The request log records the path without the query string. Every response
  carries `Cache-Control: no-store` and `Referrer-Policy: no-referrer` (the edge's API headers),
  and the reset pages add `<meta name="referrer" content="no-referrer">`.
- **The owner is told.** After a completed reset a "your password was changed" notice is sent,
  best effort.

Audit events (hash-chained trail): `auth.password.reset.requested` (success, or failure with
`reason: delivery-failed`), `auth.password.reset.completed` (success, or failure with
`reason: token-invalid`), `auth.password.policy.rejected`.

## Configuration

| Variable                               | Default   | Meaning                                                                                                                                                                  |
| -------------------------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `IDENTITY_PASSWORD_RESET`              | `enabled` | `disabled` removes every route (404).                                                                                                                                    |
| `IDENTITY_PASSWORD_RESET_URL`          | empty     | Absolute URL of the reset page. Origin must be in `CSRF_TRUSTED_ORIGINS`; https in production; no query, fragment or credentials. Required once a transport is selected. |
| `IDENTITY_PASSWORD_RESET_TTL`          | `30m`     | 1 minute to 1 hour.                                                                                                                                                      |
| `IDENTITY_EMAIL_TRANSPORT`             | `none`    | `none`, `outbox` (development), `ses` (Amazon SES) or `resend` (Resend). Production accepts `ses` and `resend`.                                                          |
| `IDENTITY_EMAIL_FROM`                  | empty     | Sender address; required for any transport other than `none`. For `ses`, an address on the verified domain.                                                              |
| `IDENTITY_EMAIL_FROM_NAME`             | empty     | Optional display name in the From header, e.g. `Munaxa`. Printable ASCII without quotes, angle brackets or backslashes.                                                  |
| `IDENTITY_EMAIL_OUTBOX_DIR`            | empty     | Directory for `outbox`.                                                                                                                                                  |
| `IDENTITY_EMAIL_RESEND_API_KEY`        | empty     | Secret. Resend API key (`re_…`), required for `resend`. A sending-only key for the sending domain. Never logged, redacted from the configuration.                        |
| `IDENTITY_EMAIL_SES_REGION`            | empty     | Region of the SES identity, e.g. `eu-central-1`. Required for `ses`.                                                                                                     |
| `IDENTITY_EMAIL_SES_CONFIGURATION_SET` | empty     | SES configuration set sent with every message. Required for `ses` in production.                                                                                         |

Startup refuses, in production (`NODE_ENV=production`, which the AWS task definitions set):

- `IDENTITY_PASSWORD_RESET=enabled` without a production transport (`ses` or `resend`), `ses`
  without a region, sender or configuration set, or `resend` without a key. This is deliberate: a reset flow that mails nothing is worse than
  none.
- `IDENTITY_EMAIL_TRANSPORT=outbox`, whatever the recovery setting: it writes live links to disk.

In development, `IDENTITY_EMAIL_TRANSPORT=outbox` with `IDENTITY_EMAIL_OUTBOX_DIR=./.outbox` and
`IDENTITY_PASSWORD_RESET_URL=http://localhost:4001/api/auth/password/reset` gives a working flow:
each message is a `0600` JSON file holding the link.

## Email delivery with Resend (Munaxa's choice, owner decision 29 Nov 2026)

`ResendEmailTransport` (`apps/api/src/delivery/email.ts`): one `fetch` to
`POST https://api.resend.com/emails`, no SDK.

- **Key**: `IDENTITY_EMAIL_RESEND_API_KEY`, from the secret bundle. Use a sending-only key limited
  to the sending domain. It is never logged and never part of a delivery result.
- **Sender** from configuration only (`IDENTITY_EMAIL_FROM` on a domain verified in Resend, optional
  `IDENTITY_EMAIL_FROM_NAME`).
- **Idempotency**: the message id is sent as `Idempotency-Key`, so a retry after a timeout that in
  fact succeeded sends nothing twice.
- **Failures**: 429 and 5xx, timeouts (10 s) and network errors are retryable; any other 4xx
  (rejected address, unverified domain, bad or revoked key) is permanent and the link is revoked.
  Only `resend:<status>` is kept: never the response body, which can name the recipient.
- **Bounces and complaints** are handled by Resend's own suppression list.

## Email delivery on AWS (SES, alternative)

`SesEmailTransport` (`apps/api/src/delivery/email.ts`) implements Platform's
`NotificationTransportPort` with Amazon SES v2 `SendEmail` (`@aws-sdk/client-sesv2`):

- **Signed with the ECS task role** through the SDK's default credential chain. No SMTP, no IAM
  user, no access key, nothing secret in configuration.
- **The sender is configuration only** (`IDENTITY_EMAIL_FROM`, optional `IDENTITY_EMAIL_FROM_NAME`);
  a message's metadata never chooses it. The task role allows `ses:SendEmail` on the verified
  identity and the configuration set only, with `ses:FromAddress` pinned to that address.
- **Every message carries the configuration set** (`IDENTITY_EMAIL_SES_CONFIGURATION_SET`):
  account-level suppression of bounced and complaining addresses, and TLS required to the
  receiving server. One SES tag, `template`, names the kind of message; never an address or id.
- **Failures are classified, and leak nothing.** Throttling, SES 5xx, timeouts and network errors
  are `retryable` (`sendEmail` tries up to three times); everything else (rejected or suppressed
  address, unverified sender, sending paused, access denied) is permanent, so the link is revoked
  at once. Only the error _name_ is kept (`ses:MessageRejected`): SES puts recipient addresses in
  some error messages. The SDK's own retries are off so the two layers do not multiply.
- **Timeouts.** 3 s to connect, 10 s per request. Delivery runs off the request path.
- **Network.** Identity's tasks have a public address and egress on 443, so they reach the
  regional SES endpoint without NAT or an interface endpoint.

The AWS resources (domain identity with DKIM, configuration set, task role) are munaxa-platform
`infra/aws/stack/identity-email.tf`. Two things are outside Terraform and done once per account
and domain: publishing the DKIM CNAME records in DNS, and the SES production access request
(the account starts in the sandbox, where it can send only to verified addresses).

`@munaxa/notifications` (Platform's `NotificationService`, with retries, deduplication and a
secret-leak guard) is still not used; `sendEmail` here does bounded retries, and the message
bodies follow Platform's `security.password-reset-requested` and `security.password-changed`
wording.

## Finding the reset page

The sign-in page shows **Forgot your password?** (Arabic: نسيت كلمة المرور؟) whenever recovery is
enabled _and_ can deliver (`availability === 'available'`), linking to
`/api/auth/password/forgot`. When recovery is disabled or has no transport the link is not shown,
so nobody is sent to a page that answers 404 or 503. After a reset the person signs in again from
the product they came from.

## Changing a password while signed in

`POST /api/auth/password/change` with `{currentPassword, newPassword}`, authenticated by the
session cookie (`resolvePrincipal`: verified token, live session, active account, current token
version) and behind the edge's origin allow-list. Platform's `LoginService.changePassword` proves
the current password, applies policy and the breach check, writes the hash and bumps the token
version. In the same transaction (`unitOfWork`, account row locked) Identity revokes every
outstanding reset link and every session and refresh lineage, **including the caller's**, then
clears the cookies: the person signs in again. A failure part-way changes nothing (tested).

Answers: `200 {ok, signedOut}`, `401 AUTH_UNAUTHENTICATED` (no valid session),
`401 AUTH_INVALID_CREDENTIALS` (wrong current password), `422` policy or breach, `429` after 5
attempts per account in 15 minutes (shared cache; `503` if the cache is unreachable), `503` on a
dependency failure. Audit: `auth.password.changed` (success, or failure with
`reason: current-password`).

Not yet: for an account with MFA enrolled, the change asks for the password only. A TOTP step-up
belongs with the recent-reauthentication helper in the MFA work and should be added to this route
when that lands.

## Operational failures

| Symptom                                        | Meaning                                                                                                                                                                                                                                          | Action                                                            |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------- |
| Startup fails naming `IDENTITY_PASSWORD_RESET` | Production with recovery on and no production transport                                                                                                                                                                                          | Set `IDENTITY_PASSWORD_RESET=disabled`, or configure `ses`        |
| Audit `delivery-failed`, log reason `ses:…`    | SES refused the message. `MessageRejected`/`AccountSuspendedException`/`SendingPausedException`: account-level; `AccessDeniedException`: task role or `ses:FromAddress`; a suppressed address: the person's mailbox bounced or complained before | Fix the SES side; the person asks again                           |
| All recovery routes `404`                      | Recovery disabled                                                                                                                                                                                                                                | Expected unless it should be on                                   |
| `503 AUTH_RESET_UNAVAILABLE` on every request  | No transport or no reset URL; or Redis unreachable (log `auth.password_reset.limiter_unavailable`)                                                                                                                                               | Check configuration; check Redis like any login outage            |
| Users get `202` but no email                   | Delivery failing: log `auth.password_reset.request_failed`, audit `auth.password.reset.requested` with `reason: delivery-failed`. The link was revoked                                                                                           | Fix the transport. Users ask again                                |
| `auth.password_reset.backlog_full`             | More than 64 request jobs in flight on one replica; extra requests dropped (still `202`)                                                                                                                                                         | Investigate a flood; the per-address limit should have stopped it |
| Completion returns `503`                       | Database failure during the transaction; nothing changed                                                                                                                                                                                         | The same link works again once the database is healthy            |

## Incident response

**A reset link leaked** (forwarded email, screenshot, compromised mailbox). Until used, the
person can request a new link: only the newest link works. If it was used by someone else, the
account owner's password changed and every session was revoked; treat the account as
compromised: disable it, then follow `revocation.md`.

**A mailbox is compromised.** Recovery trusts the mailbox. Disable the account
(`revocation.md`, which bumps the token version and revokes all sessions) before the attacker
requests a link, then restore access through an administrator once the mailbox is secure. Lost
MFA devices are not recovered by email; see the MFA runbook.

**Suspected mass reset abuse.** Look for `auth.password.reset.requested` volume per organisation
in the audit trail and for `429`s. Setting `IDENTITY_PASSWORD_RESET=disabled` and redeploying
stops the feature at once; outstanding links stay unusable while it is disabled (the routes are
gone) and expire within the TTL.

**The pepper (`IDENTITY_SIGNING_SECRET`) is rotated.** Every outstanding reset link stops working
(as do refresh tokens); users request new ones.

## What remains

- Recovery trusts the mailbox: whoever controls the address can reset the password (MFA, when
  enrolled, is still asked for at the next sign-in).
- Access tokens are stateless JWTs. After a reset, Identity's own routes and refresh refuse the
  old session at once, but an access token already issued stays acceptable to services that only
  verify its signature until it expires (`ACCESS_TOKEN_TTL`, 15 minutes by default).
- `PASSWORD_HISTORY` is not enforced: no password-history store is wired (pre-existing).
- The per-replica job cap means a request can be dropped under a flood; the user sees the normal
  "sent" notice and asks again.
