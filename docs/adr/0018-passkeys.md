# ADR-0018 — Passkeys: sign in with a fingerprint, face or screen lock

**Status** Accepted (owner, 14 Dec 2026: "Ok build that", then "Yes, all four rules") · **Date**
2026-12-14 · **Extends** ADR-0010 (one account, many organisations), ADR-0012/0013/0014 (native
sign-in), ADR-0015 (setup codes)

Tamer asked for passkeys in Munaxa: on the websites (Control, Docs, Work, School, all of which sign
in on Identity's pages) and in the Work and School apps on iPhone and Android, with the password
kept by default and a company able to switch passwords off once people have a passkey.

## Decision

1. **WebAuthn on Identity's host only.** The relying party id is Identity's host
   (`id.munaxa.com`, `id.test.munaxa.com`; `IDENTITY_PASSKEY_RP_ID` may name a parent domain, set
   once). Passkeys are discoverable (`residentKey: required`), always with user verification, no
   attestation (`none`). Library: `@simplewebauthn/server`. Off unless `IDENTITY_PASSKEYS=enabled`:
   every route then answers 404 and the sign-in page shows no button. The edge also serves
   Identity's pages on product hosts (`work.munaxa.com/api/auth/*`, the Control operator host);
   those origins are listed in `IDENTITY_PASSKEY_WEB_ORIGINS` and published as WebAuthn related
   origins at `https://<rp id>/.well-known/webauthn`, so the same passkeys work there (Chrome,
   Edge, Safari; a browser without related-origin support shows an error and the password stays).
   The RP id stays Identity's own host because Android reads `assetlinks.json` on it.
2. **Stored on the person's credential**, like the password (ADR-0010 home account):
   `identity_passkey` holds the public key, the counter, transports, the AAGUID (only to name it:
   "iCloud Keychain", "Google Password Manager"), synced or not, and when it was used. At most 20
   per person. A passkey sign-in starts with only the passkey's id, so `identity_passkey_directory`
   (no runtime privilege at all, kept by a trigger) and the security-definer lookup
   `identity_passkey_owner(id)` answer whose it is, only for a live organisation.
3. **A passkey is two-step.** It proves possession (the phone) and the person (fingerprint, face
   or screen lock), so the session is `mfaSatisfied` with `authMethods: ['passkey']`; no code is
   asked, also for Control staff whose policy requires two-step (owner rule 1).
4. **Each organisation's rule for passwords** (owner rule 2), `identity_organisation_sign_in`:
   `everyone` (default: everyone keeps their password), `admins-and-hr` (administrators and anyone
   holding a Work HR, payroll or salary role, or a `MFA_PRIVILEGED_ROLES` role, who has a passkey
   must use it), `passkey-holders` (everyone who has a passkey must use it). Nobody without a
   passkey is ever refused their password, so no rule locks anybody out. The rule is checked only
   after the right password, so it tells a guesser nothing: the right password then answers
   `AUTH_PASSKEY_REQUIRED` (web) / `passkey_required` (app). Set by the product's administrator:
   `GET|PUT /api/auth/organisation/products/:product/sign-in`, confirmed session, audited
   `security.policy.changed`. A person in several organisations is covered if any of them covers
   them, and cannot remove their last passkey while covered.
5. **Lost phone** (owner rule 3). Synced passkeys come back on a new phone by themselves (iCloud
   Keychain, Google Password Manager), and a phone nearby can sign in with the QR code (hybrid).
   Otherwise: an **employee** gets the existing setup code from HR (ADR-0015/0016); redeeming it
   opens a 30-minute window in which their new password signs in, so they add a passkey on the
   new phone (adding one closes the window). Only the reset token that setup code was exchanged
   for may set the password of a covered person. An **administrator or HR person** cannot get a
   setup code (review M-1 of 2 Dec); their path is the existing two-step reset by two
   administrators, which now also removes every passkey, so the person signs in with their
   password and adds a new one. An emailed "Forgot password" link cannot set a password for a
   covered person (`passkey-required`), outside a setup code's window.
6. **Offered once** (owner rule 4): after a password sign-in on the web, a person with no passkey
   sees "Sign in faster next time" with "Add a passkey" or "Not now"; "Not now" is a 30-day cookie
   on that browser.
7. **Adding or removing needs a recent sign-in** (`MFA_REAUTH_WINDOW`), on the web and in the app,
   so a stolen session alone cannot add its thief's passkey. Removing asks first (a pop-up).
8. **Apps.** Android: Credential Manager on the app's own screen, origin
   `android:apk-key-hash:<sha256 of the signing key>`, allowed by `IDENTITY_PASSKEY_ANDROID_APPS`
   and published in `/.well-known/assetlinks.json` (served outside the `api` prefix):
   `POST /api/auth/native/passkey/options`, `POST /api/auth/native/passkey` (then exactly as after
   the password), and the app session's `…/native/account/passkeys` list, options, add and remove.
   iPhone: until Munaxa has an Apple developer account (Associated Domains needs a Team ID), the app
   opens Identity's sign-in page in Apple's sign-in sheet (`/api/auth/native/authorize`), which has
   the passkey button; with the account, the same native routes serve it.

## After the security review (14 Dec 2026, 0 C/H, 1 M, 4 L)

- Every passkey added is emailed to the person ("A passkey was added", M-1).
- Removing a passkey ends every other session of the person, in every organisation (L-2).
- Each ceremony accepts only its own origins: a browser Identity's origin and the related web
  origins; a native client Identity's origin and the signing keys of the Android apps configured
  for that client (`<package>|<fingerprints>|<client id>`) (L-3).
- On the web, passkeys are added and removed only on Identity's own host; a product host that
  serves Identity's pages redirects the Passkeys page there and gets no offer (L-4). Signing in
  with a passkey still works on those hosts.
- Open, the owner's call: whether an emailed password reset should also remove passkeys.

## An emailed reset removes the passkeys (owner, 14 Dec 2026)

Review M-1 follow-up, owner answer "Yes": a password reset by emailed link also removes every
passkey of the person (at their credential home), so a passkey added by somebody who learnt the
password does not outlive the reset. It is audited as `auth.mfa.removed` (method `passkey`, reason
`password-reset-email`), and the "password changed" email says the passkeys went too. A reset
token that came from a setup code (remembered for 24 hours when the code is redeemed) keeps them:
that is how a person adds a passkey on a new phone. People the organisation's rule covers cannot
reset by email at all, so nothing changes for them. A failure to remove is logged and never undoes
the reset.

## School's setting (14 Dec 2026)

School's administrators sign in to School and their roles live in School, so School cannot use the
organisation API (which takes a Work administrator's own token). School reads and sets the rule the
way it already invites staff and issues setup codes: `POST /api/auth/oidc/sign-in-rule` with its
client secret, for the organisation it serves only, by a client in `IDENTITY_OIDC_INVITE_CLIENTS`,
with School's own user id in the audit event. School lets only its school administrators change it.
Identity cannot ask that administrator to confirm it is them; that is accepted because the rule only
ever refuses the password of somebody who already has a passkey, so no setting locks anybody out.
The rule is the organisation's: a company with Work and School sees the same setting in both.

## Not changed

- A password session already signed in stays signed in when a rule is switched on (phones stay
  signed in until Sign out, owner 13 Dec); the rule applies from the next sign-in. HR can end a
  person's sign-ins ("End sign-in") if needed.
- "Confirm it's you" inside a session still takes the password (and code when two-step is on).
- School and Docs administrator roles are not known to Identity by name: "admins and HR" covers
  their product administrators (administration grant) but not other School/Docs roles.
- Company sign-in (Microsoft/Google) is unchanged and not subject to the rule.
