# Native app sign-in (contract)

Sign-in for Munaxa's own native apps (first: the Munaxa Work mobile app) by OAuth 2.0 for native
apps (RFC 8252) with PKCE S256 (RFC 7636). **Off by default.** Code:
`apps/api/src/oidc/native-sign-in.service.ts`; configuration:
`packages/config/src/native-clients.ts`; tests: `packages/testing/src/native-sign-in.integration.test.ts`.

## What the app gets

Identity's ordinary access token for the product audience (`aud` contains `munaxa-work`), exactly
what a browser sign-in gets, so Munaxa Work authenticates it, resolves its grants by introspection
and applies MFA and revocation with no change. It lives `ACCESS_TOKEN_TTL` (the deployment's
access-token lifetime). Beside it, a refresh token that **rotates on every use**: presenting one
that was already used ends the whole lineage, the newest token with it (reuse detection).

The device has **its own session**, made at the token exchange with the factors the browser
sign-in used. It appears in the person's sessions, and "sign out everywhere", a password change, an
MFA reset or a disablement end it like any other.

### How long a phone stays signed in (owner, 13 Dec 2026)

A phone's session has **no practical time limit**: ten years without use and ten years from
sign-in (`PHONE_SESSION_IDLE_MS`, `PHONE_SESSION_ABSOLUTE_MS`), set at sign-in and at every refresh,
and the session's live refresh token gets the same deadline (it would otherwise run out
`MUNAXA_REFRESH_TOKEN_TTL` after it was issued). The person types the password again only after:

- Sign out in the app (also "Sign in with my password instead" on the app lock);
- removing and installing the app again (the app forgets its keystore entry on a fresh install);
- "sign out everywhere", or signing this phone out from the device list;
- a password change or reset, an MFA reset, or the account being disabled;
- a used refresh token presented again (reuse detection ends the session).

Browser sessions are unchanged (15 minutes idle, 12 hours absolute). This is above the platform's
ceiling for policy-made sessions (8 hours idle, 30 days) on purpose and only for a registered
native client, whose refresh token is kept in the phone's keystore. Before this (6 Dec 2026) a
phone's session was 8 hours idle and 30 days from sign-in.

## Configuration

| Variable                  | Value                                                                                                                                                     |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `IDENTITY_NATIVE_SIGN_IN` | `enabled` or `disabled` (default). Disabled, every route answers 404.                                                                                     |
| `IDENTITY_NATIVE_CLIENTS` | `work-mobile\|https://work.example.com/app/signed-in` (`;` between clients; spaces between URIs; an optional third part names exchange clients, ADR-0013) |

There is **no client secret**: an app cannot keep one, and pretending otherwise only moves the
secret into every copy of the app. A code is bound to the app by the PKCE verifier only the app
holds and by the redirect URI, compared exactly. Redirect URIs, in order of preference:

1. `https://…`, claimed by the app as a verified Android App Link / iOS Universal Link
   (`assetlinks.json` / `apple-app-site-association` on that host). No other app can claim it.
2. Outside production only: a private-use scheme in reverse-DNS form, one slash:
   `com.munaxa.work:/signed-in` (RFC 8252 §7.1). Another app could register the same scheme, run
   its own PKCE flow and, inside the re-authentication window, receive a code with no prompt, so
   production refuses these at startup (Work security review 02, S2-9).
3. Outside production only: `http://127.0.0.1:<port>/…` for an emulator (RFC 8252 §7.3).

Startup refuses anything else (`http` to a host, a fragment, credentials, `scheme://host`), a client
id that is also an `IDENTITY_OIDC_CLIENTS` id, and `enabled` with no client.

## The flow

1. The app makes a `code_verifier` (43 to 128 characters) and its S256 `code_challenge`, and opens
   the **system browser** (Custom Tabs / `ASWebAuthenticationSession`, never an embedded web view)
   at:

   ```
   GET /api/auth/native/authorize?response_type=code&client_id=work-mobile
       &redirect_uri=<registered URI>&state=<8-512 printable characters>
       &code_challenge=<43 base64url characters>&code_challenge_method=S256
       [&organization=<organisation key>]
   ```

   - An unknown client or redirect URI: an error page, never a redirect.
   - No PKCE S256, no `state`, or `response_type` other than `code`: back to the app with
     `error=invalid_request` (or `unsupported_response_type`), no code.
   - No session, a session that did not sign in within `MFA_REAUTH_WINDOW` (5 minutes), or a
     session in a different organisation from `organization`: the Identity sign-in page, titled
     "Sign in to Munaxa Work", then back here. A phone is never given a session on the strength of
     a browser that has been signed in for a week.
   - Otherwise back to the app: `<redirect_uri>?code=…&state=…&iss=<issuer>`. The code is single
     use and lives `IDENTITY_OIDC_CODE_TTL` (one minute). The app checks `state` and `iss`.

2. The app exchanges the code (form or JSON body, no `Authorization` header, no cookie):

   ```
   POST /api/auth/native/token
   grant_type=authorization_code&client_id=work-mobile&code=…&redirect_uri=…&code_verifier=…
   ```

   `200`: `{ "access_token", "token_type": "Bearer", "expires_in", "refresh_token", "organization" }`.
   The code is spent on first presentation, right or wrong. The account must still be active and
   the browser session still live.

3. Before the access token expires:

   ```
   POST /api/auth/native/token
   grant_type=refresh_token&client_id=work-mobile&refresh_token=…&organization=<from step 2>
   ```

   The same answer, with a new refresh token. Keep only the newest.

4. Signing out on the device: `POST /api/auth/native/revoke` with `access_token` and
   `refresh_token`. Always `200 {}` (RFC 7009); the session and its refresh tokens are ended. An
   app with no access token in memory (after a restart) sends `refresh_token` and `organization`
   instead: the token is redeemed once to find its session, which is then ended (13 Dec 2026).

Errors from the token endpoint: `401 invalid_client` (unknown client, or a `client_secret` was
sent), `400 unsupported_grant_type`, `400 invalid_grant` (everything about a code or a refresh
token, one answer), `503 temporarily_unavailable`. Every answer is `Cache-Control: no-store`.

## The in-app sign-in form (ADR-0012)

For an app that shows its own sign-in screen. JSON bodies, no cookie, `cache-control: no-store`.

1. `POST /api/auth/native/password` `{ client_id, identifier, password, organization? }`
   - `200` tokens, as `/native/token` answers them, or
   - `200 { next: "two_step", challenge, expires_in }`, or
   - `200 { next: "choose_organization", choice, organizations: [{ key, name }], expires_in }`.
   - `400 { error: "invalid_credentials" }` for any wrong address, password or organisation;
     `400 two_step_setup_required` and `400 password_change_required` (the app opens the browser
     flow above); `429 slow_down` with `retry-after`; `503 temporarily_unavailable`.
2. `POST /api/auth/native/organization` `{ client_id, choice, organization }`: tokens or `two_step`.
3. `POST /api/auth/native/two-step` `{ client_id, challenge, code }` (six digits) or
   `{ client_id, challenge, recovery_code }`: tokens; `400 invalid_code`, `400 expired`,
   `429 locked`.

Send `content-type: application/json`; anything else is `415 invalid_request`. A challenge or
choice is finished only by the client that received it and with the same `user-agent` (as on the
web). That keeps apps and devices apart; it is not secret, so the real protection is that each
step is single use, short lived and inside the attempt budgets. Refresh and revoke are unchanged.

## A product that keeps its own session (ADR-0013)

Munaxa School's API accepts only its own session. The School apps sign in with the form above, then
send the access token to School's server **at once**; School exchanges it at
`POST /api/auth/oidc/token` (RFC 8693, School's client secret) for the id token its browser callback
gets, and opens its own session. The exchange works once, only for a sign-in of an app that names
School's client as an exchange client (`IDENTITY_NATIVE_CLIENTS`, third part:
`school-mobile|https://school.example.com/app/signed-in|school-nonprod`), only within the step-up
window, and it ends the app's Identity session. The app keeps School's tokens only.

## What the app must do

- Keep the refresh token in the platform keystore (Android Keystore-backed storage, iOS Keychain
  with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), never in plain preferences or logs.
- Keep the access token in memory.
- Verify `state` and `iss` on the redirect, and use the system browser.
- Send `Authorization: Bearer <access token>` to Munaxa Work's API. Work's routes and grants are
  the same as for the browser.

## The session's client (review 02 S2-10; Addendum 1 A1-4)

- Each native session is bound to the client that redeemed its code, in the cache, for the
  session's absolute lifetime. A refresh by any other client, or with a browser session's refresh
  token, is refused (`invalid_grant`).
- The binding is checked after the refresh token rotated, because the store has no lookup that
  names a token's session without rotating it. Presenting someone else's refresh token therefore
  spends it and signs that session out. Only the holder of the token can do this, so it adds no
  capability.
- One direction only: a native refresh token presented at the browser's refresh route is not
  checked against the binding.
- The binding is in the cache and in the session row (`attributes.nativeClient`, 7 Dec 2026), so
  losing the cache (a flush, eviction, a restart without persistence) no longer signs phones out.

## Enabling it (owner steps)

1. Register the redirect URIs: an App Link / Universal Link host serving `assetlinks.json` and
   `apple-app-site-association` for the app's signing identity, and the reverse-DNS scheme.
2. Set `IDENTITY_NATIVE_CLIENTS` and `IDENTITY_NATIVE_SIGN_IN=enabled` for the environment (Platform
   `identity_native_sign_in` / `identity_native_clients`, defaults off) and roll Identity.
3. Nothing changes in Munaxa Work's API: the tokens are the ones it already accepts.

Rate limits: the three routes are in the sign-in budget per address (`SSO_ROUTES` in
`auth-edge-limits.ts`). Token and revoke skip the origin check (no browser calls them, and neither
reads a cookie).

## Two-step settings, company sign-in and password reset in the app (ADR-0014)

All JSON (`content-type: application/json`, anything else is `415`), `cache-control: no-store`.

**Two-step settings** — the device's own session: `Authorization: Bearer <access token>` and the
app's `client_id` (in the body, or the query for `GET`). A token whose session this client does not
hold (a browser sign-in, another app) is `401 invalid_token`.

| Route                                                   | Body                                              | Answer                                                                           |
| ------------------------------------------------------- | ------------------------------------------------- | -------------------------------------------------------------------------------- |
| `GET  /api/auth/native/account/two-step?client_id=`     |                                                   | `{ available, enabled, required, recovery_codes_left, confirmed, has_password }` |
| `POST /api/auth/native/account/confirm`                 | `password`, and `code` or `recovery_code` when on | `{ ok, expires_in }`; `400 invalid_credentials`; `429 locked`                    |
| `POST /api/auth/native/account/two-step/setup`          |                                                   | `{ secret, uri }` (shown once; `uri` is `otpauth://`)                            |
| `POST /api/auth/native/account/two-step/confirm`        | `code` (six digits)                               | `{ recovery_codes }` (shown once)                                                |
| `POST /api/auth/native/account/two-step/off`            |                                                   | `{ ok }`; `403 required_by_organization`                                         |
| `POST /api/auth/native/account/two-step/recovery-codes` |                                                   | `{ recovery_codes }`                                                             |

`setup`, `off` and `recovery-codes` need `confirmed`: a sign-in or a `confirm` within the step-up
window (5 minutes); otherwise `403 confirm_required`. Turning it on or off ends every other session
of the person.

**My devices and my password** — the same session and `client_id` (owner request, 2 Dec 2026):

| Route                                                    | Body                               | Answer                                                                                                                                   |
| -------------------------------------------------------- | ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `GET  /api/auth/native/account/sessions?client_id=`      |                                    | `{ sessions: [{ id, current, device, signed_in_at, last_active_at }] }`, this device first; `device` is a coarse name, never an address  |
| `POST /api/auth/native/account/sessions/sign-out-others` |                                    | `{ ok, signed_out }`                                                                                                                     |
| `POST /api/auth/native/account/password`                 | `current_password`, `new_password` | `{ ok, signed_out }`; `400 invalid_credentials`; `400 password_rejected { reason, violations }`; `403 confirm_required`; `429 slow_down` |

A password change ends every session of the person, this device's included: the app signs in again
with the new password. With two-step on it needs `confirmed` as above (`confirm` with a code, then
retry). Five wrong current passwords per account per 15 minutes, as on the web.

**Company sign-in with the address typed in the app**: open the system browser at
`/api/auth/native/authorize?…&login_hint=<address>&sign_in=company[&lang=ar]`. It goes straight to
the company's Microsoft or Google page with the address filled in, then back to the app with a
code. `error=access_denied` with `error_description=company_sign_in_not_offered` (the company does
not use it) or `company_sign_in_failed`: the app says so on its own screen.

**Forgotten password**, no session:

1. `POST /api/auth/native/password-reset` `{ client_id, identifier, organization?, lang? }` →
   `200 { ok, expires_in }` whatever the address; `429 slow_down`; `400 reset_not_offered`.
   The person gets an email with an eight-digit code.
2. `POST /api/auth/native/password-reset/code` `{ client_id, identifier, organization?, code }` →
   `200 { reset_token, organization, expires_in }`; `400 invalid_code`; `400 expired` (fifth wrong
   guess: ask for a new code). Send the same `identifier` and `organization` as in step 1.
3. `POST /api/auth/native/password-reset/new-password` `{ client_id, organization, reset_token,
password }` → `200 { ok }`; `400 password_rejected { reason, violations }` (the token stays
   usable, try another password); `400 expired`. Every session of the person ends; sign in again.

Keep `reset_token` in memory only, never in storage or logs.

## Employee number sign-in and setup codes (ADR-0015)

**Sign-in by number:** `POST /api/auth/native/password` with `identifier` set to the employee number
and `organization` set to the organisation's sign-in name. Anything without `@` is treated as a
number in that organisation; the answers are exactly those of an address (`invalid_credentials` for a
wrong number or password, the same lockout and limits, then two-step or tokens). After a few wrong
tries on one number in the lockout window that number stops reaching its account (security review
M-2), so walking numbers cannot lock people out; it clears when the window ends.

**Setup code** (a person with no email address, first password or a forgotten one), no session:

1. `POST /api/auth/native/setup-code` `{ client_id, organization, employee_number, code }` →
   `200 { reset_token, organization, expires_in }`; `400 invalid_code`; `400 expired` (the code ended
   or was guessed wrong five times: ask the administrator for a new one); `400 reset_not_offered`.
2. Then step 3 of the forgotten password above (`password-reset/new-password`) with that token.

The administrator gets the code in the product (Munaxa Work: People, the job's login; School: Users,
"Give setup code", through `POST /api/auth/oidc/accounts/setup-code` with the school's client).
Keep `reset_token` in memory only. An administrator or privileged account can never redeem a code.
