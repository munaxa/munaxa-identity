# ADR-0014 — Two-step sign-in is the person's choice, and the apps keep sign-in on their own screens

**Status** Accepted (owner request of 1 Dec 2026) · **Date** 2026-12-01 · **Amends** ADR-0005
(policy), ADR-0009 (H-1), ADR-0012 (what stays in the browser)

Owner request (1 Dec 2026): "MFA should be optional and can be enabled by the user himself, also on
mobile application; when [the user] presses sign in with Microsoft it should write the email inside
the application then open a browser for the password. Also when [the user] presses forgot the
password the reset should be inside the application, not a browser."

## Decision

**1. Two-step is optional.** Who must use a second factor stays `MFA_POLICY` (ADR-0005), and a
deployment that wants nobody forced sets `off`. Nothing else in Identity forces it any more:

- The organisation administrator API (ADR-0009) used to refuse a session without a second factor
  "whatever `MFA_POLICY` says" (security review H-1). It now asks for one only when the
  administrator has turned two-step on, or `MFA_POLICY` covers them
  (`OrganisationRolesService.hasSecondFactor`). Someone who turned it on is asked for it at every
  sign-in anyway, so this only matters for a session made before they turned it on.
- A person turns two-step on and off themselves: on the web, on the "Two-step sign-in" page (the
  recovery-codes page, same address, now with turn on and turn off), and in the apps (below). A
  factor `MFA_POLICY` requires still cannot be turned off by its holder.

**2. Two-step settings in the apps.** Routes for the device's own session (`Authorization: Bearer`,
the session must be one this native client holds, never a cookie), each a second door onto the
web's flow in `MfaFlowService`: `GET /api/auth/native/account/two-step`, `POST …/account/confirm`
(password, plus a code when on), `POST …/account/two-step/setup | confirm | off | recovery-codes`.
Same step-up window, attempt budgets, lock, and revocation of every other session on a change.

**3. Company sign-in from the address typed in the app.** `GET /api/auth/native/authorize` takes
`login_hint` and `sign_in=company`: with no fresh session, the browser goes straight to the
company's Microsoft or Google page with that address (`SsoService.start`, the same binding cookie
and limits as the web page), and back to authorize afterwards. A company that does not use
Microsoft or Google sign-in with Munaxa goes back to the app with
`error=access_denied&error_description=company_sign_in_not_offered`. Coming back still not signed
in (`sso_returned=1`) ends at the app too, never in a loop. The web authorize
(`GET /api/auth/oidc/authorize`) takes the same two parameters with the same answers, for an app
whose product signs it in through its own server (School's teacher and driver apps, which pass
the typed address through School's `/auth/identity/start`).

**4. Forgotten password on the app's screens.** `POST /api/auth/native/password-reset` emails an
eight-digit code instead of a link (`PasswordRecovery.request` with `delivery: code`): the same
uniform answer, request limits (3 an hour per address, per client address), and no lookup on the
request path. The code is kept only as `HMAC-SHA256(pepper, handle ‖ code)` in the shared cache,
under a digest of the client, organisation and address as typed. `POST …/password-reset/code` counts
every guess before comparing; the fifth wrong guess ends the code, and answers the same whether or
not there was one. Codes are also counted per account (3 an hour), whichever way the
organisation was typed. A right code is spent once and
exchanged for Platform's ordinary reset token, which `POST …/password-reset/new-password` spends
exactly as the web page spends a link's: one transaction, every session ended, "password changed"
email. Every route is JSON only and refuses `Sec-Fetch-Site: cross-site`.

## Consequences

- **Security trade-off (owner's choice).** An administrator, payroll officer or HR officer who has
  not turned two-step on is protected by their password alone. A phished or reused password gives
  that person's access, including pay data and member administration. Munaxa's own operator console
  (Control) is outside this ADR: it is protected by `MFA_POLICY` listing the Control operator
  roles, which the deployment keeps (decided separately by the owner).
- The products follow: Work no longer withholds its sensitive permissions from a password session
  by default, and School and Docs no longer refuse an administrator's sign-in without one.
- A reset code is a weaker secret than a link token (8 digits against 256 bits), bounded by five
  guesses per code and three codes an hour per address: at most 15 guesses an hour at one account.
  Anyone who knows an address can spend its current code's guesses (the person asks for a new one).
- The SSO redirect URI is the origin the app reaches Identity on (`<origin>/api/auth/sso/callback`);
  each such origin must be registered with Microsoft and Google, as for the web sign-in.
