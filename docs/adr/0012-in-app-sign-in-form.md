# ADR-0012 — Munaxa's own apps may sign in on their own screen

**Status** Accepted (owner decision of 1 Dec 2026) · **Date** 2026-12-01

Owner decision (1 Dec 2026, Munaxa Work mobile app): "Why not show the regular mobile app login like
other applications?" The person types their address, password and two-step code on the app's own
screens, not in a browser page. Relates to the native sign-in contract
(`docs/runbooks/native-sign-in.md`) and ADR-0005 (TOTP two-step).

## Context

Munaxa's apps sign in by RFC 8252: the system browser opens Identity's page and returns a code to
the app. RFC 8252 recommends this for third-party apps, because the app never sees the password
and the browser may already be signed in. For Munaxa's **own** first-party apps the owner wants the
login that banking and many company apps show: the form is part of the app.

## Decision

Three JSON routes for registered native clients (`IDENTITY_NATIVE_CLIENTS`), off with the rest of
native sign-in (`IDENTITY_NATIVE_SIGN_IN`):

| Route                                | Body                                                   | Answer                                                   |
| ------------------------------------ | ------------------------------------------------------ | -------------------------------------------------------- |
| `POST /api/auth/native/password`     | `client_id`, `identifier`, `password`, `organization`? | tokens, `next: two_step`, or `next: choose_organization` |
| `POST /api/auth/native/organization` | `client_id`, `choice`, `organization`                  | tokens or `next: two_step`                               |
| `POST /api/auth/native/two-step`     | `client_id`, `challenge`, `code` or `recovery_code`    | tokens                                                   |

They are a second door onto **the same** sign-in, not a second sign-in:

- `AuthService.login`, `AuthService.chooseOrganisation` and `MfaFlowService.verifyChallenge`, as
  the web form calls them: the same password check, account lockout, address lockout scope, two-step
  challenge, attempt budget and account-wide two-step lock.
- The edge limits count `/native/password` as the sign-in route (per identifier, then per address,
  one budget shared with the web form) and `/native/two-step` as a second-factor route (per
  challenge, per address).
- Errors never tell a wrong address from a wrong password (`invalid_credentials`).
- A two-step challenge and an organisation choice are **bound to the client** that started them
  (cache, same lifetime), and finished only by that client on these routes.
- The device's session is bound to the client, as after the browser flow (S2-10), and is the
  person's own session: listed, ended by "sign out everywhere", a password change or disablement.
- No cookie is read or set, so the routes are outside the origin check like `/native/token`. In
  its place they take `application/json` only and refuse `Sec-Fetch-Site: cross-site`, so no web
  page can make its visitors' browsers post passwords or codes to them (a simple form POST needs no
  preflight; a JSON one does). Anything else is `415 invalid_request` before any limit is counted.
- Each sign-in route's per-identifier limit counts the organisation field that route reads
  (`organization` here, `organisation` on the web form), so the other spelling cannot open a fresh
  budget.

What stays in the browser: **setting up** two-step (a QR code; `two_step_setup_required`), a
required password change (`password_change_required`), password recovery, and company sign-in with
Microsoft or Google, whose own pages must be shown. The app opens the existing browser flow for
those.

## Consequences

- The app handles the password in memory for one request. It must never store it, log it, or send
  it anywhere but Identity over TLS; the app's own review checks this.
- A phishing app could imitate the form; it always could imitate a browser page too. The real app
  is identified by its signing key (App Links) and store listing, not by where the form is drawn.
- Every client in `IDENTITY_NATIVE_CLIENTS` can use the form; there is no per-client switch. The
  list holds only Munaxa's own apps, and `IDENTITY_NATIVE_SIGN_IN` turns both doors off together.
- Binding a step to its client and `user-agent` keeps two apps' or devices' steps apart; it is not
  proof of who holds the step, because `client_id` is public. What stops a stolen step is that it
  is single use, short lived and inside the attempt budgets.
- A person signed in on the web is not signed in to the app automatically (no shared browser
  state). That is accepted for an app that keeps its own session for weeks.
