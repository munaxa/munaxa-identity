# ADR-0015 — Staff sign in with their organisation and employee number, and a login may have no email address

**Status** Accepted (owner request and decision of 2 Dec 2026) · **Date** 2026-12-02 · **Extends**
ADR-0010 (accounts), ADR-0012 (in-app sign-in form), ADR-0014 (password reset in the app)

Owner request (2 Dec 2026): "the employee should log in to the application or mobile via their
employment number which is connected to their email, work or personal, because not all workplaces
have emails; the employee can enter his organization, then employment number and password."

Owner decision (2 Dec 2026), on how a person with no email gets a first or new password: **a
one-time setup code from their administrator**, valid 3 days and used once; the person then chooses
their own password. The administrator never sets or sees a password.

## Decision

1. **An employee number belongs to one account in one organisation.** `identity_account` gains
   `employee_number` (as the product sent it, shown back to administrators) and
   `employee_number_normalized` (lower-cased, the only form matched). A number is a letter or digit
   followed by up to 63 letters, digits, `.`, `_`, `/` or `-`, so it never contains `@`. A partial
   unique index makes it unique per organisation; the same number in two organisations is two
   people. Database checks hold the shape and the normalised form.
2. **What was typed says what it is.** On every password sign-in with an organisation (the web page
   and `POST /api/auth/native/password`), anything with an `@` is an address; anything else is an
   employee number, looked up only inside the named organisation (row-level security). A number the
   organisation has becomes its account's identifier, so the password check, lockout, rate limits
   and two-step that follow are exactly that account's, whichever way the person signed in. A number
   nobody has becomes `employee-number:<typed>`, which no account's identifier ever equals: Platform
   still spends a real password check on a dummy hash, answers as for a wrong password, and counts
   the attempt. Sign-in without an organisation only ever looks up addresses.
3. **A login may have no email address.** Its identifier is `employee:<account id>`, which no address
   and no number can equal, so it is reachable only through its number. A database check ties that
   identifier to the account id, requires a number, and forbids a linked person (ADR-0010) or a
   company sign-in. `sendEmail` refuses any recipient without `@`, so nothing is ever emailed to it,
   and `email_verified_at` is never set for it.
4. **Products send the number.** `POST …/organisation/products/:product/accounts` takes an optional
   `employeeNumber`; with no `email` it adds a login with no address (`result: "without-email"`).
   `PUT …/accounts/:accountId/employee-number` gives an existing login a number, changes it, or
   (`null`) removes it, except from a login with no address. A number another login holds is
   `409 EMPLOYEE_NUMBER_TAKEN`. Each is audited (`account.created-without-email`,
   `account.employee-number.set` / `.removed`). The directory answers `email: null` and
   `employeeNumber` for such logins.
5. **The setup code (owner decision).** `POST …/accounts/:accountId/setup-code` gives the
   administrator an 8-digit code, shown once (`Cache-Control: no-store`), with the organisation and
   number the person types with it. It is a password reset, so it is guarded like the two-step
   reset: product credential, the administrator's own token, the administration grant now, a second
   factor and a fresh confirmation spent by this request. Only for an active login of the
   administrator's organisation with no address (`ACCOUNT_HAS_EMAIL`), never the caller's own, never
   an administrator or privileged holder or anyone who lost a role in the last 30 days
   (`PRIVILEGED_ACCOUNT`). At most 100 per organisation per UTC day (`SETUP_CODE_DAILY_LIMIT`). The
   code is kept only as an HMAC in the cache under a handle derived from the organisation and the
   number, lasts 72 hours, allows five wrong answers and is then gone, and a new code replaces the
   old one. Every issue and refusal is in the chained audit trail.
6. **The person redeems it in the app or on the web.** `POST /api/auth/native/setup-code` (Work's
   mobile app) and `GET/POST /api/auth/password/setup-code` (the sign-in page, with the browser
   origin check) take the organisation, number and code, and answer as the emailed-code reset does:
   a one-time reset token, then the existing "choose a new password" step. A redeemed code is
   re-checked against the account: still active, still this number, still without an address.
7. **The web page offers it for Munaxa Work and School.** The sign-in page shows "Sign in with your
   employee number" and the setup-code link when the product is `work` or `school`; the
   organisation field is prefilled from the remembered organisation hint. Other products' pages are
   unchanged.
8. **School (OIDC client) too** (owner request, 2 Dec 2026: "the driver does not have work email or
   the office boy"). `POST /api/auth/oidc/accounts` takes `employeeNumber` with no `email` and adds a
   login with no address (`result: "without-email"`, with `sub`); the same client asking again gets
   the same account, another holder of the number is `409 employee_number_taken`, and at most 200 a
   day per client. `POST /api/auth/oidc/accounts/setup-code` (`{sub}`) gives the school's
   administrator a code, only for an account that client created, under the same rules and daily
   limit as rule 5. School checks its own roles first (School ADR-0003). The id token carries
   `email` only when the account has an address (`email_verified: false` otherwise); School matches
   such a person by subject.

## Security review (2 Dec 2026) and what changed

An independent review of identity#64 and work#97 found 0 Critical, 0 High:

- **M-1**: redeeming a setup code now re-checks that the account is not an administrator or other
  privileged holder (the check is late-bound into password recovery; it fails closed when unset).
- **M-2**: failed attempts are counted per typed number. Past `min(5, MUNAXA_LOGIN_MAX_ATTEMPTS - 1)`
  failures in the lockout window a number no longer reaches its account (it becomes the
  `employee-number:<typed>` sentinel), so walking sequential numbers cannot lock people out of their
  address sign-in. Work sends a number with a new login only when it has no email.
- **L-1**: the emailed reset paths skip `employee:` identifiers. **L-2**: unused code removed.
  **L-3** (Work): the flash cookie that carries a code is cleared. **L-5**: a login with no address
  cannot be added with a privileged role.
- **Addendum (same day)**: L-6 the number cap is half the account lockout and its window at least
  15 minutes; L-7 a client's setup code needs the account made by exactly that client; L-10 School
  passes its administrator's id (`requested_by`), recorded in the audit event.
- **L-4** (notify on issue): not done. The person has no address to notify; every issue and
  refusal is in the chained audit trail.

## Why

- Not every workplace gives staff an email address, and the owner asked for organisation, number and
  password. Treating "no `@`" as a number keeps one form with no mode switch at the API, and lets an
  address and a number reach the same account with one lockout.
- Mapping the number to the account's own identifier before Platform's `LoginService` keeps every
  existing protection (lockout, dummy hash, rate limits, two-step) without a second sign-in path.
- The setup code keeps "nobody but the person knows the password" (owner rule of 30 Nov for the
  emailed invitation) for people with no inbox. Guarding it like the two-step reset stops one
  administrator taking over another administrator's sign-in.

## Consequences

- People with an address can also sign in with their number once a product gives them one; their
  password reset stays by email.
- A person with no address who forgets their password asks their administrator for a new code.
- School staff with no email sign in the same way (rule 8).
- Migration `20261204090000_identity_employee_numbers` adds two nullable columns, two checks and a
  partial index; existing rows are untouched.

## Alternatives considered

- **Administrator sets a temporary password:** the administrator would know a password; rejected by
  the owner's decision.
- **A separate "number" sign-in endpoint:** a second path to keep in step with lockout and limits.
- **Numbers unique across all organisations:** employers already have their own numbering.
