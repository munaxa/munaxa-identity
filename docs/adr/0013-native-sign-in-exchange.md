# ADR-0013 — A product exchanges its app's sign-in once, for the id token its callback gets

**Status** Accepted (owner direction of 1 Dec 2026) · **Date** 2026-12-01

Owner (1 Dec 2026), about the Munaxa apps: "Why not show the regular mobile app login like other
applications?" ADR-0012 gave Munaxa's own apps their own sign-in screen. Munaxa Work's API accepts
Identity's access token itself, so the Work app is done. Munaxa School's API does not: School keeps
its own session, opened at its OIDC callback from Identity's id token (ADR-0008), and its staff apps
(Munaxa Teacher, Munaxa Driver) need a School session, not Identity's tokens.

## Decision

RFC 8693 token exchange at the OIDC token endpoint, for a product's **server**:

```
POST /api/auth/oidc/token               Authorization: Basic <client id:secret>
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<the app's Identity access token>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&nonce=<the server's own, fresh>
[&requested_token_type=urn:ietf:params:oauth:token-type:id_token]
```

`200 { access_token: <id token>, id_token: <same>, issued_token_type: …:id_token, token_type: "N_A",
expires_in }`. The id token is the one the code flow issues (`OidcProviderService.idToken`):
audience the client id, the caller's `nonce`, `email` and `email_verified`, `amr`, `acr=mfa` when the
sign-in used a second factor, `tid` and `org`. The product verifies it exactly as at its callback.

Accepted only when all of these hold; otherwise `invalid_grant` (or `invalid_client`,
`invalid_request` before anything is looked up):

1. The caller is a configured confidential OIDC client, authenticated with its secret.
2. The access token resolves to a live session of an active account (`resolvePrincipal`).
3. The session is a native session (bound to a native client, S2-10) whose app names this caller as
   an **exchange client**: `IDENTITY_NATIVE_CLIENTS` takes an optional third part,
   `school-mobile|<redirect URIs>|<OIDC client ids>`. Startup refuses a name that is no
   `IDENTITY_OIDC_CLIENTS` client.
4. The session's organisation is one the caller serves (`organisationFor`, as the code flow).
5. The session was **created** within the step-up window (`MFA_REAUTH_WINDOW`). A later
   reauthentication of an older session does not count.
6. **Once**: the session's native binding is deleted (one `DEL`) before the token is issued, and
   the session is then ended, with its refresh tokens. The app's Identity tokens stop working; it
   keeps the product's session only.

Once the token is known to be a sign-in of this caller's app, a refusal at 4, 5 or the account
check also deletes the binding and ends the session, and is audited (`auth.login.failed`), so a
refused sign-in does not outlive the attempt if the app never gets to revoke it.

The grant is off unless native sign-in is enabled and some native client names an exchange client.

## Why not something else

- **School accepting Identity's access token directly.** Its `aud` is the deployment's product
  audience (`munaxa-work`), not School; School would have to accept tokens issued for another
  product, and every Work token (the Work app's, the Work web session's) would become a School
  sign-in. The exchange accepts only sign-ins of School's own app, and only from School's server.
- **School's API taking the password and calling Identity itself.** The password would pass through
  a second service, and Identity's per-address limits would see School's address for every person.
- **The browser flow.** Still there, for Microsoft and Google, and for setting two-step up; the
  owner asked for the app's own screens.

## Consequences

- Binding the exchange to the app's client is not proof of who holds the token (`client_id` is
  public, ADR-0012): what makes a stolen token useless is that the exchange needs School's secret,
  is single use and must follow a fresh sign-in, and that School then applies its own rules
  (the school's organisation, a linked or verified account, two-step for administrators).
- Signing out at Identity ("sign out everywhere", a password change) does not end the School session
  the exchange opened; the same is true of the browser flow's, and School's own revocation applies.
- An access token of a native session is accepted by Munaxa Work for the few seconds before the
  app exchanges it, as any Identity access token is. The person is the same; no capability is added.
