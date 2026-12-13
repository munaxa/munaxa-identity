# Organisation role administration (contract)

ADR-0009. Lets an organisation's own administrator give and take a product's roles, in their own
organisation only. Munaxa Work's API proxies it for the company administrator
(`/api/v1/identity/members/{platformUserId}/work-roles`, Work ADR-0081), and adds people's
sign-in through the account routes below ("Add employee login", Work walkthrough C-1).

## Calling it

- Base: `https://<identity origin>/api/auth/organisation/products/{product}`. `{product}` is `work`
  today (`ADMINISTERED_PRODUCTS` in `apps/api/src/organisation/organisation-roles.service.ts`).
- `Authorization: Bearer <the administrator's own Identity access token>`. The session cookie is
  **not** read, so a browser cannot call these routes on its own and cannot be ridden into them.
  The edge does not require `Origin` on these paths (server to server), and the routes refuse
  anything a browser sends: a request carrying the session cookie, an `Origin` or
  `Sec-Fetch-Site` is `403 BROWSER_REQUEST_REFUSED` before the token is read.
- `x-munaxa-product-credential: <the product's credential>` when the deployment configured one
  (`IDENTITY_PRODUCT_CREDENTIAL_WORK`; Work sends its `IDENTITY_PRODUCT_CREDENTIAL`). Required in
  production: Identity refuses to start with `IDENTITY_ORGANISATION_API=enabled` and no credential.
  With `IDENTITY_ORGANISATION_API=disabled` every route answers `404 ORGANISATION_API_DISABLED`.
- The token must be live (same check as every Identity route), its `aud` must contain the
  product's audience (`munaxa-work`), the account must hold the product's administration grant
  **now** (`work:identity:membership:manage`, resolved fresh, not from the token, and again under
  the change's lock), and the session must have passed a second factor **whatever `MFA_POLICY`
  says**.
- One account may make 120 calls a minute (`organisation-per-user`), one organisation 600
  (`organisation-per-tenant`, so one customer cannot use up what every other customer shares), and
  at the edge the routes have their own address limit (`organisation-per-ip`, 12,000 a minute),
  sized for a product's egress, which every customer's calls leave from (Work review N-3).
- The credential can be rotated with no outage: `IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT` is accepted
  beside the current value (see "Rotating the product credential" below).
- Scope is the token's organisation. Accounts and roles of another organisation are "not found".
- Only roles whose key starts with the product prefix (`work-`) are listed, given or removed.
- Every answer is `Cache-Control: no-store`.

## What is refused whoever asks

- **Self-assignment.** An administrator cannot give their own account a role it does not hold.
- **Segregation of duties.** No account may end up holding both a pay decision
  (`work:payroll:approve|finalize|payment|reverse`, `work:compensation:approve`) and a grant that
  prepares pay (any other non-read, non-own grant in `payroll` or `compensation`).
- **A privileged role on a stale sign-in.** Giving a role in `MFA_PRIVILEGED_ROLES` needs a session
  that began, or passed `POST /api/auth/reauthenticate`, within `MFA_REAUTH_WINDOW` (5 minutes).
- **The last administrator.** No removal, by the account itself or another administrator, may
  leave the organisation with no active account holding the administration grant.

## How a change is made

One transaction per change, serialised per organisation (`pg_advisory_xact_lock`): the checks
above, the write, the measurement of the account's next session cookie against the written state,
and the chained audit record (`authz.role.assigned` / `authz.role.revoked`, actor the administrator,
correlation id the caller's `x-correlation-id` when it is a valid identifier). If any step fails,
none of it happened and the answer is `503 AUTH_UNAVAILABLE`; a change is never made without its
record. A refused change is recorded afterwards as `authz.policy.denied` with the refusal, best
effort (a failure to record it is logged as `organisation.roles_refusal_audit_failed`).

## Routes

| Method and path                               | Success (200)                                                                       |
| --------------------------------------------- | ----------------------------------------------------------------------------------- |
| `GET /roles`                                  | `{ "roles": [{ "key", "name", "description" \| null, "requiresMfa": boolean }] }`   |
| `GET /members/{accountId}/roles`              | `{ "accountId", "identifier", "status", "roles": [{ "key", "assignedAt" (ISO) }] }` |
| `PUT /members/{accountId}/roles/{roleKey}`    | `{ "accountId", "role", "changed": boolean }` (false: already held)                 |
| `DELETE /members/{accountId}/roles/{roleKey}` | `{ "accountId", "role", "changed": boolean }` (false: was not held)                 |

`accountId` is the Identity account id, which is the token `sub` and Work's `platformUserId`.
`identifier` is the sign-in email address. `requiresMfa` says the role is in
`MFA_PRIVILEGED_ROLES`: the person will be asked to set up two-step verification at their next
sign-in.

## Refusals

Body `{ "code": "<CODE>" }`.

| Status | Code                          | Meaning                                                                               |
| ------ | ----------------------------- | ------------------------------------------------------------------------------------- |
| 400    | `INVALID_REQUEST`             | `accountId` or `roleKey` is not a valid shape                                         |
| 401    | `AUTH_UNAUTHENTICATED`        | no bearer token, or the token or its session is not live                              |
| 403    | `AUTH_FORBIDDEN`              | the token is not for this product, or the account does not administer it              |
| 401    | `PRODUCT_CREDENTIAL_REQUIRED` | the product credential is configured and the request did not carry it                 |
| 403    | `AUTH_MFA_REQUIRED`           | this session did not pass a second factor: sign in again with it                      |
| 403    | `BROWSER_REQUEST_REFUSED`     | the request came from a browser (session cookie, `Origin` or `Sec-Fetch-Site`)        |
| 403    | `SELF_ASSIGNMENT`             | the caller tried to give their own account a role                                     |
| 403    | `REAUTHENTICATION_REQUIRED`   | a privileged role needs a recent step-up: `POST /api/auth/reauthenticate`, then retry |
| 404    | `PRODUCT_NOT_FOUND`           | no such product                                                                       |
| 404    | `ORGANISATION_API_DISABLED`   | `IDENTITY_ORGANISATION_API=disabled`                                                  |
| 404    | `ACCOUNT_NOT_FOUND`           | no such account in the caller's organisation                                          |
| 404    | `ROLE_NOT_FOUND`              | no such role of this product in the organisation (seed it first)                      |
| 409    | `ACCOUNT_DISABLED`            | the account is not active (give only; removal is always allowed)                      |
| 409    | `LAST_ADMINISTRATOR`          | the organisation would be left with no administrator                                  |
| 409    | `SEGREGATION_OF_DUTIES`       | the account would hold both a pay decision and its preparation                        |
| 422    | `ROLE_ASSIGNMENT_TOO_LARGE`   | the account's next session cookie would exceed 4,096 bytes; nothing changed           |
| 429    | `RATE_LIMITED` / (edge)       | this account's limit, or the edge's; retry after `Retry-After`                        |
| 503    | `AUTH_UNAVAILABLE`            | a dependency failed; retry after `Retry-After`                                        |

## Accounts (Work walkthrough C-1)

An administrator adds a person's Munaxa sign-in through the product, with the same caller rules as
roles. Since ADR-0016 (Work walkthrough F5) add, resend and withdraw also accept a caller who holds only
the product's employee-login grant (`work:identity:employee-login:manage`): they may give
`work-employee` and nothing else, link only an unused account holding no other role, resend or
withdraw only a login holding `work-employee`, and give no sign-in number beside an address
(`403 AUTH_FORBIDDEN` otherwise). They may also give a setup code for a login holding only
`work-employee`. Every login and setup code they give is emailed to every active administrator of
the product (who gave it, to which address or number, for which job: `POST /accounts` takes an
optional `job` label, at most 40 letters, digits, spaces and `._/-`, shown only in that email).
Employee numbers, the role routes and the two-step reset stay administrator-only. The read is the exception: any member holding the product's membership read grant
(`work:identity:membership:read`, or the administration grant) may read the directory, without a
second factor, because that is what the product's member list shows them.

| Method and path                           | Caller        | Success                                                                                                                                           |
| ----------------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /accounts`                          | administrator | `201` (made now) or `200`: `{ "accountId", "result", "emailVerified", "created", "role"?: { "key", "changed" } }`                                 |
| `GET /accounts?ids=<id>,<id>`             | reader        | `200`: `{ "accounts": [{ "accountId", "email", "displayName" \| null, "status", "emailVerified", "invitationPending" }] }`, sorted by `accountId` |
| `POST /accounts/{accountId}/invitation`   | administrator | `200`: `{ "accountId", "result": "reinvited" }`                                                                                                   |
| `DELETE /accounts/{accountId}/invitation` | administrator | `200`: `{ "accountId", "revoked": true, "rolesRemoved": [<role key>] }`                                                                           |

`POST /accounts` body: `{ "email", "employeeNumber"?, "displayName"?, "locale"?: "en" | "ar", "role"?: "<product role key>" }` (`email` may be left out when `employeeNumber` is given, ADR-0015).
`result` is one of:

- `invited`: a new account was made with a password nobody knows, and the person was emailed a link
  to choose their own (valid `IDENTITY_OIDC_INVITE_TTL`, 72 hours by default). Using the link marks
  the address checked. Until then the account cannot sign in.
- `reinvited`: the account already existed as an invitation nobody has used; a fresh link was sent
  and the earlier ones stopped working (resend too: one live link per account, review 02 S2-8).
- `already-invited`: an email went to this address in the last 10 minutes; nothing was sent.
- `exists`: the address already signs in here (the person has chosen a password, or an operator
  made the account). It is **linked**, never changed: no email, no password, no status change.
- `company-sign-in`: the address is on a domain this organisation's enabled company sign-in owns.
  The account is bound to that connection and has no password; no email.

With `role`, the role is given **before** any email, through every rule of the role routes
(self-assignment, separation of duties, step-up for a privileged role, cookie size). Self-assignment
is checked first, even when the account already holds the role, and the administrator's own address
is refused outright (`SELF_ASSIGNMENT`, review 02 S2-2). A refused role sends nothing; the account,
if it was just made, stays as an unused invitation that a retry links, and its creation is audited
the moment it is made, before the role is tried (S2-5). Retrying a whole request is safe: the
second call finds the account the first one made.

**A product's unused invitation reserves nothing (S2-1, Addendum 1 A1-3).** Whether an address
"already signs in to another organisation" counts every account there except an invitation a
product made (an OIDC client or an organisation administrator) that nobody has used. So an account
in use (a chosen password, a checked address, a company sign-in), one with no recorded inviter, and
one an operator made, including a new customer's owner from `work-customer-create`, all reserve
the address; the account's status does not matter. A product's invitation nobody has used elsewhere
does not block an add here. Once the address is used in one organisation, the other
organisations' unused invitations for it can no longer choose a password: their links offer to
**join** with the account the person now has (ADR-0010), and choosing a password through them
answers `409 AUTH_JOIN_REQUIRED`. The email names
the inviting organisation (its display name, printable, at most 120 characters, escaped), so an
invitation cannot pass for Munaxa's own.

**A day's allowance (S2-1, S2-4, Addendum 1 A1-1).** At most 200 adds of a new address per
organisation per UTC day through these routes. Every add of an address with no account in this
organisation spends one, **before** anything is checked about other organisations, whether the
answer is an account, a join invitation or a refusal. Once the day is spent every such
add answers `429 NEW_ACCOUNT_LIMIT` and makes nothing, so the answer no longer says whether an
address is in use elsewhere. The first refusal of the day logs `organisation.new_account_limit_reached`
for alerting. Withdrawing, and adding an address whose account here is in use, do not count.

**Emailing an unused invitation again (Addendum 2, L-1).** A resend, or an add of an address that
already has an unused invitation here, asks about other organisations only when an email is
about to go out, through one gate, in this order:

1. the ten-minute window per address: still closed, the add answers `already-invited` and the
   resend `429 INVITED_RECENTLY`, and nothing else is asked or spent;
2. at most 5 emails again per address per organisation per UTC day (`429 INVITED_RECENTLY`);
3. one of the day's allowance above (`429 NEW_ACCOUNT_LIMIT`);
4. whether the address is in use elsewhere, which only chooses the email's wording: an invitation
   to join with the existing account (ADR-0010) instead of one to choose a password.

A refusal
keeps the window closed and is remembered for it: an add or resend inside the same ten minutes
answers that refusal again, with no role, never `already-invited` (Addendum 3, L-C). A refused role
or a failed send gives the window back, so the retry can send.

**Known cost (S2-12, follow-up).** The "elsewhere" check visits each other organisation in turn,
under that organisation's row security, and stops at the first account in use; an add costs
O(organisations). The allowance bounds how many times an organisation can have it run in a day
(200, new addresses and emails again together; a re-add or resend inside the window does not run
it). The planned replacement is one global index of
hashed sign-in addresses for accounts in use, maintained by a trigger, so the check becomes a single
lookup without the runtime role reading any other organisation's rows.

`displayName` (printable, at most 200 characters) and `locale` are filled in only where the account
has none; what the person or an earlier inviter recorded stands. `email` is the sign-in address,
`emailVerified` whether it is known to belong to the person (a used link, an operator's
confirmation, or company sign-in), `invitationPending` that the person has not chosen a password.
Unknown ids, and ids of another organisation, are left out of the directory; at most 100 per call.

`DELETE …/invitation` is for an invitation nobody has used: every outstanding link stops working
first, then the account is read again and, if it is still unused, the product's roles are taken
away (by the role rules, so never the last administrator). A person who used the link in between
keeps their roles and the call answers `ACCOUNT_IN_USE` (S2-7). The account remains, still unable
to sign in, and reserves nothing elsewhere, so a later add here links it instead of making another.

Refusals added for these routes, besides those of the role routes:

| Status | Code                  | Meaning                                                                                                                                                                                                                                                                                                                   |
| ------ | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 400    | `INVALID_EMAIL`       | not an address an invitation can be sent to                                                                                                                                                                                                                                                                               |
| 400    | `INVALID_REQUEST`     | `ids` missing, more than 100, or not id-shaped                                                                                                                                                                                                                                                                            |
| 409    | `ACCOUNT_UNAVAILABLE` | this address cannot be added here: the account here is disabled, **or** another organisation's company sign-in owns its domain. One answer for both, so an administrator learns nothing about another organisation. An address that signs in to another organisation is **not** refused: it is invited to join (ADR-0010) |
| 409    | `ACCOUNT_IN_USE`      | resend or withdraw for an account whose person has chosen a password, or that an operator made                                                                                                                                                                                                                            |
| 403    | `SELF_ASSIGNMENT`     | the address is the administrator's own account                                                                                                                                                                                                                                                                            |
| 429    | `NEW_ACCOUNT_LIMIT`   | this organisation has made its day's allowance of new accounts (200, UTC day); nothing was made                                                                                                                                                                                                                           |
| 429    | `INVITED_RECENTLY`    | resend within 10 minutes of the last email to that address (`Retry-After: 600`), or that address has had 5 emails again today (add or resend)                                                                                                                                                                             |
| 503    | `INVITATION_NOT_SENT` | email cannot be delivered on this deployment (password recovery off or no transport), or the transport failed; the earlier links are already dead, and the ten-minute window is given back so it can be retried at once (Addendum 1 A1-6)                                                                                 |

Every add, resend and withdraw is audited (`config.changed` with `change` `account.created` or
`invitation.withdrawn`, actor the administrator; role changes as `authz.role.*`), and every
refusal as `authz.policy.denied`. The invitation email is fixed wording in the account's language
(Arabic or English, HTML and text, naming the product and the organisation's display name, which
an operator set; `apps/api/src/delivery/messages.ts`): nothing the administrator typed appears in
it.

**Data inventory (S2-13).** The directory read returns each listed member's sign-in address, display
name and status to any holder of the membership read grant, without a second factor: that is the
product's member list. It is personal data shown to readers inside the same organisation only (row
security, ids of another organisation left out), at most 100 per call, and it is listed here as such.

**What it tells an administrator about other organisations.** Since ADR-0010 an address in use
elsewhere is added like any other; the API answer is the same (`201 invited`). The email the person
receives says "join with your existing account", which tells the person, not the administrator.
Nobody can make a second account in a colleague's name: the invitation joins the one account the
address has, only when its owner uses the link, and gives that person only the role this
organisation chose, here.

## Employee numbers and logins with no email address (ADR-0015, 2 Dec 2026)

Staff sign in with their organisation, their employee number and their password. A product sends the
number; Identity keeps it unique per organisation and decides.

| Method and path                             | Caller        | Success                                                                                  |
| ------------------------------------------- | ------------- | ---------------------------------------------------------------------------------------- |
| `POST /accounts` with `employeeNumber`      | administrator | as above, plus `"employeeNumber"`; with no `email`, `"result": "without-email"`          |
| `PUT /accounts/{accountId}/employee-number` | administrator | `200 { "accountId", "employeeNumber" \| null, "changed" }`                               |
| `POST /accounts/{accountId}/setup-code`     | administrator | `200 { "accountId", "code", "expiresAt", "organisation", "employeeNumber" }`, `no-store` |

- **Number shape:** a letter or digit, then up to 63 letters, digits, `.`, `_`, `/`, `-` (never an
  `@`); matched without case. Anything else is `400 INVALID_EMPLOYEE_NUMBER`.
- **`POST /accounts` without `email`** adds a login with no address: identifier
  `employee:<account id>`, a password nobody knows, nothing emailed. A retry with the same number
  answers the same account. A number held by a login with an address, or by another address, is
  `409 EMPLOYEE_NUMBER_TAKEN`; nothing is made.
- **`PUT …/employee-number`** `{ "employeeNumber": "<number>" | null }` sets, changes or removes it.
  A login with no address keeps one always (`409 EMPLOYEE_NUMBER_REQUIRED`).
- **The setup code** is a password reset by the administrator, for the person to choose their own
  password: same caller rules as the two-step reset below (second factor and a fresh confirmation
  spent by this call). Refused for a login with an address (`409 ACCOUNT_HAS_EMAIL`), the caller's own
  (`SELF_ASSIGNMENT`), an administrator, privileged holder or anyone who lost a role in the last 30
  days (`409 PRIVILEGED_ACCOUNT`), more than 100 per organisation per UTC day
  (`429 SETUP_CODE_DAILY_LIMIT`, `retry-after`), or with password reset switched off
  (`503 SETUP_CODE_UNAVAILABLE`). Eight digits, 72 hours, five wrong answers, one live code per
  person; the code is never stored in clear, logged or shown again. The person types it with their
  organisation and number on the sign-in page ("First time? Use a setup code", Munaxa Work only) or
  in the app (`docs/runbooks/native-sign-in.md`).
- The directory answers `"email": null` for a login with no address, and `"employeeNumber"` for
  every login (null when none).

## Two-step reset (lost device, 1 Dec 2026)

A member who lost their phone **and** their recovery codes asks their organisation's administrator,
who resets the member's two-step sign-in through the product. Until this only Munaxa staff could
(`operator-cli mfa-reset`, `docs/runbooks/mfa.md`), and that stays the path for everything below
that is refused.

| Method and path                             | Caller        | Success                                                                                                 |
| ------------------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------- |
| `POST /accounts/{accountId}/two-step-reset` | administrator | `200`: `{ "accountId", "result": "reset", "notified", "sessionsEnded", "requestedBy"? }`                |
|                                             |               | `202`: `{ "accountId", "result": "approval-needed", "expiresAt" }`: a second administrator must ask too |

**Who may ask.** The administrator of the role routes (product credential, own bearer token, the
administration grant now, a session that passed a second factor) **and a fresh confirmation**: a
sign-in or `POST /api/auth/reauthenticate` within `MFA_REAUTH_WINDOW` (5 minutes by default) on
that session, otherwise `403 REAUTHENTICATION_REQUIRED`. One confirmation authorises one request
(a reset or a first request alike): it is claimed under the organisation's lock, so two requests
racing on the same confirmation cannot both pass, and the next request needs a new confirmation.

**Whom.** Only an active account of the administrator's own organisation with a factor:

| Refusal                             | When                                                                                                                                                                    |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `404 ACCOUNT_NOT_FOUND`             | No such account here (another organisation's id included)                                                                                                               |
| `409 ACCOUNT_DISABLED`              | The account is not active                                                                                                                                               |
| `409 MFA_NOT_ENROLLED`              | The person has not set up two-step; nothing to reset                                                                                                                    |
| `403 SELF_RESET`                    | The administrator's own account: change your own factor yourself, or ask another administrator                                                                          |
| `409 ACCOUNT_ELSEWHERE`             | A linked membership, or a person who also belongs to another organisation in any state: their factor guards that one too. Their home organisation, or Munaxa, resets it |
| `429 RESET_DAILY_LIMIT`             | 20 resets in this organisation today (UTC); logs `organisation.two_step_reset_limit_reached`                                                                            |
| `503 TWO_STEP_RESET_UNAVAILABLE`    | No second-factor key ring, or no email transport: the person must be told, so nothing is done                                                                           |
| `403 SECOND_ADMINISTRATOR_REQUIRED` | Either administrator got their role from the other, or has administered for less than 7 days: not two independent people                                                |

`ACCOUNT_ELSEWHERE` tells an administrator that the person is a member elsewhere. That is
deliberate: the product's own screen already shows a linked membership, and the answer names no
other organisation.

**Administrators and privileged roles need two administrators.** When the person holds any
product's administration grant, or a role in `MFA_PRIVILEGED_ROLES`, **or lost any role in the last
30 days** (so "demote, then reset" does not work), the first administrator's request is recorded
(`config.changed`, `two-step-reset.requested`) and answers `202 approval-needed`; the factor stays,
and the person is emailed that a reset was asked for. The waiting request is stored only after its
audit record commits. A **different** administrator making the same request within 24
hours carries it out, and the audit record names both (`requestedBy`, `approvedBy`). Both
administrators must have administered for at least 7 days before the request, and each one's
administration must trace back, through who appointed whom, to set-up or Munaxa staff without
passing the other (`403 SECOND_ADMINISTRATOR_REQUIRED` otherwise). A chain that loops, or runs into
somebody who no longer administers, does not count. So one administrator cannot make an accomplice
account, directly or through others, to ask or to agree, in either order. When this refuses a real
pair (a new organisation, administrators all newer than 7 days, an appointer who has left), Munaxa
resets the factor (`operator-cli mfa-reset`). Each request
spends the administrator's confirmation even when it is refused further on. Asking again
alone does not extend the 24 hours. A request whose first administrator no longer administers is
void, and the next request is a new first one. So one administrator, or one stolen administrator
session, cannot strip another administrator's second factor. An organisation with a single
administrator whose own device is lost goes to Munaxa (`operator-cli mfa-reset`).

**What a reset does**, in one transaction under the organisation's administration lock (shared
with role changes): bumps the token version and revokes every session and refresh lineage of the
account, counts against the day's limit (given back if the transaction rolls back), removes the factor (active and pending) and every recovery code, and writes the chained
`auth.mfa.removed` record (`reason: organisation-admin-recovery`, actor the administrator). If any
of it fails, none of it happened. After the commit, the person's wrong-answer count is cleared and
the person is emailed at their own address, in their language: what happened, when, and a link to
change their password if they did not ask for it. `notified: false` means the email did not leave
(logged `organisation.two_step_reset_notice_failed` for alerting); the reset stands. The password is
never touched. At the next sign-in a person the policy covers is admitted only to setting two-step
up again.

**Before resetting, the administrator checks it is really the person** (in person, or a call to a
number they already had). The product's screen says so. A reset hands the account to whoever knows
the password, which is why the person is emailed and why administrators need a second one.

## Blocking a person's sign-in (leavers, 13 Dec 2026)

Owner decision of 13 Dec 2026: phone apps stay signed in until Sign out, so the organisation needs
its own way to end a leaver's access. Code: `organisation-sign-in-block.service.ts`.

    POST   /api/auth/organisation/products/:product/accounts/:accountId/sign-in-block
           → 200 { accountId, blocked: true, sessionsEnded }
    DELETE /api/auth/organisation/products/:product/accounts/:accountId/sign-in-block
           → 200 { accountId, blocked: false }

- Callers: the setup code's (`employeeLoginOfficer`): the product's administrator, or an
  employee-login caller (HR) for a login holding only the employee role. Second factor, or a
  confirmation within `MFA_REAUTH_WINDOW`.
- Only a login this product made, never the caller's own (`SELF_ASSIGNMENT`), never a privileged
  one (`PRIVILEGED_ACCOUNT`), never a home credential another organisation also uses
  (`ACCOUNT_ELSEWHERE`). A linked membership is blocked in this organisation only.
- Blocking disables the account here, bumps its token version and ends every session, refresh
  token, reset link and setup code (`AccountLockdown.disable`). Both directions are idempotent.
- Unblocking works only on a block this route made (`updated_by` starts `organisation-block:`): a
  Munaxa operator's `account-disable` is the operator's to lift (`ACCOUNT_DISABLED`).

## Joining with an existing account (ADR-0010)

A person has one account (their home: password, second factor) and a linked membership in each
other organisation they joined, with its own id, roles and status. The link of an invitation to an
address already in use offers **Join <organisation>** (`POST /api/auth/password/join`); the person
then signs in there with the password they already have and picks the organisation, or switches
at `/api/auth/organisations`.

- Remove someone from your organisation: disable their account here (or remove their roles). Their
  home and other organisations are untouched.
- Their password, second factor and lost-factor reset belong to the home: `mfa-reset` on a linked
  membership refuses and names the home account to reset instead.
- People who had separate accounts in several organisations before this change keep them until an
  operator merges them with the person's agreement:

  ```
  operator-cli person-duplicates
  operator-cli person-merge --organisation <home key> --account-id <home id> \
    --link-organisation <other key> --link-account-id <other id> --reference <ticket> --apply
  ```

  Both run with `IDENTITY_OPERATOR_DATABASE_URL` (the `identity_operator` role). The merged account
  loses its own password and factor, its sessions end, and it signs in with the home's from then on.

## Rotating the product credential (Work review N-1)

1. Set `IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT` to the new value and roll Identity. Both values are
   accepted, compared in constant time.
2. Give Work the new value (`IDENTITY_PRODUCT_CREDENTIAL`) and roll Work. Identity logs
   `organisation.product_credential` with `credential: "next"` for every call that presents it.
3. When no call has presented the old value for a while, move the new value into
   `IDENTITY_PRODUCT_CREDENTIAL_WORK`, clear `…_NEXT`, and roll Identity again.

Startup refuses `…_NEXT` without a current value, equal to it, or shorter than 32 characters.

## When a change takes effect

- Work: on its next session check for that person (at most `PLATFORM_AUTH_REVOCATION_CACHE_MS`,
  5 s by default). No restart, no new sign-in.
- A role that is privileged for MFA: the person's **next sign-in** asks for the second factor.
  Until then Work refuses their sensitive permissions with `work.mfa_required`.

## Operator equivalents

`operator-cli role-assign` (non-privileged roles only) and `operator-cli role-remove` (any role),
both `--organisation --account-id --role --reference [--apply]`. See ADR-0006.
