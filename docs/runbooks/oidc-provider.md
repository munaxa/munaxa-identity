# Identity as the sign-in provider for Docs and School

How Munaxa Docs and School sign people in through Identity ([ADR-0008](../adr/0008-identity-as-oidc-provider.md)).

## What a person sees

On the Docs sign-in page they enter their work email; Docs sends them to Identity's sign-in page
(organisation already filled in). There they use their Munaxa password, or **Sign in with Microsoft
or Google** if their company has company sign-in (`sso.md`). With MFA if their role requires it.
Then they are back in Docs, signed in.

Identity's pages are drawn in the colours and with the logo of the product that sent the person
(School, Work or Docs, from the client id's first word: `school-…`, `docs-…`), so the step to
Identity looks like part of the app. Name a client `<product>-<anything>` to get its look; any other
id gets the Munaxa Group look. The look decides nothing else.

## Configure a client (once per Docs organisation)

1. Generate a client secret (32 random bytes, base64url), in the secret store, never on a laptop:
   it goes into **two** places, Identity's secret bundle and the Docs provider record.
2. Identity configuration:

   | Variable                       | Example                                                                  |
   | ------------------------------ | ------------------------------------------------------------------------ |
   | `IDENTITY_OIDC_PROVIDER`       | `enabled`                                                                |
   | `IDENTITY_OIDC_CLIENTS`        | `docs-acme\|acme\|https://docs.test.munaxa.com/auth/federation/callback` |
   | `IDENTITY_OIDC_CLIENT_SECRETS` | `docs-acme=<secret>` (secret bundle key, never a plain variable)         |

   `;` separates clients, spaces separate redirect URIs. The middle field is the Identity
   organisation key whose people this client may sign in.

   `IDENTITY_OIDC_CLIENT_SECRETS_EXTRA` takes more `client_id=<secret>` entries and is joined to
   `IDENTITY_OIDC_CLIENT_SECRETS`. Give each relying party its own secret store entry (for example
   School's in one, Docs' in another), so adding a client never needs anybody to read, copy or
   regenerate the others. A client listed in two lists is refused at startup.

   `IDENTITY_OIDC_CLIENT_SECRETS_CLOUD` is a third such list, for the products' own `*` clients that
   make new customers (Work and Docs cloud setup). Its entry is generated inside AWS by the
   platform Terraform and is never written or read by a person.

3. Docs, as that tenant's administrator (`PUT /api/v1/admin/identity-provider`):
   issuer `https://<identity host>`, discovery URL
   `https://<identity host>/api/auth/oidc/.well-known/openid-configuration`, client id and secret as
   above, the company's email domains, claim mapping `sub` / `email` / `email`, JIT off (people are
   created in Docs with their roles first; the first sign-in links them by email). Enable the
   tenant setting `feature.federation`. The Docs outbound allow-list must include the identity host.

## One client per School deployment: each school its own organisation (no restarts)

The way to run School (walkthrough H-1, 29 Nov 2026). One client for the whole School deployment,
with organisation `*`; the schools it serves are rows in `identity_oidc_client_organisation`, so
adding a school changes no configuration and restarts nothing.

| Variable                             | Example                                                                           |
| ------------------------------------ | --------------------------------------------------------------------------------- |
| `IDENTITY_OIDC_CLIENTS`              | `school-nonprod\|*\|https://school.test.munaxa.com/api/v1/auth/identity/callback` |
| `IDENTITY_OIDC_CLIENT_SECRETS`       | `school-nonprod=<secret>` (the same value School holds)                           |
| `IDENTITY_OIDC_ORGANISATION_CLIENTS` | `school-nonprod`: it may create a new school's organisation                       |
| `IDENTITY_OIDC_INVITE_CLIENTS`       | `school-nonprod`: it may invite staff into the organisations it serves            |

- An authorize request from it may name the organisation (`organization=<key>`); every invitation
  does (`"organisation": "<key>"`). An organisation it does not serve, or one another configured
  client is bound to, is refused (`invalid_request`, `403 organisation_not_served` /
  `organisation_shared`). The id token's `org` is that key.
- **No organisation named** (School without a school code, owner 1 Dec 2026): the person signs in
  with their address alone, and the request uses the organisation they are signed in to when this
  client serves it. Signed in to another one but a member of one this client serves: the
  organisation switcher, and a click (ADR-0010 review R-5). A member of none: `access_denied`.
  Under `prompt=none`, `login_required` wherever a page would be needed. The id token's `org` says
  which organisation was used; the product must look it up among its own (School:
  `Tenant.identityOrganisation`) and refuse one it does not know.
- An organisation is served by at most one such client (unique index), so a school's organisation
  is never also another product's through here. One Identity organisation per customer; Munaxa
  Group's own `munaxa-group` is never a customer's.
- Existing single-organisation clients keep working unchanged.

### Create a new customer's organisation

Called by School when Munaxa Control's **New school** reaches it (`munaxa-control` docs, School
`docs/security/identity-sign-in.md`); an operator never needs to.

    POST /api/auth/oidc/organisations
    Authorization: Basic base64(client_id:client_secret)
    {"key": "al-noor", "name": "Al Noor School"}

| Answer                                              | Meaning                                                                                                     |
| --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `201 {"result":"created","organisation":"al-noor"}` | A new, empty organisation (no members, roles or connections), served by this client.                        |
| `200 {"result":"exists","organisation":"al-noor"}`  | This client already serves it (a retry). Nothing changed.                                                   |
| `409 organisation_taken`                            | The key exists and this client does not serve it, or a configured client is bound to it. Never handed over. |
| `403 approval_refused`                              | An `approval` was sent but is not a valid Control approval for this key and this client's product.          |
| `403 organisation_reserved`                         | `munaxa…` and a few words (`root`, `admin`, `system`, `support`, `test`, …) are Munaxa's own.               |
| `403 organisations_not_allowed`                     | Not a `*` client listed in `IDENTITY_OIDC_ORGANISATION_CLIENTS`.                                            |
| `429 too_many_organisations`                        | 20 created by this client in the last hour.                                                                 |
| `400 invalid_organisation`, `401 invalid_client`    | Key not 3-64 of `a-z 0-9 -` (no leading/trailing `-`), name not 1-200 characters; wrong credentials.        |

The runtime role cannot write `identity_tenant` or the grants: the only way in is the database
function `identity_create_organisation` (SECURITY DEFINER, migration `20261129210000`), which only
ever adds. Logs `oidc.organisations.created` / `.taken` / `.reserved`; audit `config.changed` with
`change: organisation.created`.

### A customer that already has an organisation (ADR-0011)

One customer is one organisation, whichever products it uses. When an operator adds School to a
customer that already uses Docs or Work, Munaxa Control signs an approval for that organisation and
School sends it along:

    {"key": "acme", "name": "Acme School", "approval": "<compact JWS from Control>"}

Identity checks it with `IDENTITY_CONTROL_APPROVAL_KEY` (Control's public licence key, SPKI PEM):
ES256 or RS256, `iss` `munaxa-control`, `aud` `munaxa-identity`, `typ`
`munaxa-organisation-approval`, `org` the key, `product` the client id's first word (`school`), at
most 30 days long (Control issues 1 day), 5 minutes of skew; ES256 needs a P-256 key, RS256 a
plain RSA key. With a valid approval the client is granted the existing
organisation (`200 exists`, audit `organisation.granted`) through `identity_use_organisation`
(SECURITY DEFINER, migration `20261203090000`). Each approval grants once: its `jti` is recorded
with the grant and in the audit, and a reuse is `403 approval_refused`. To take a grant back, delete
its row from `identity_oidc_client_organisation` as the database owner. It still refuses Munaxa's own keys, and an
organisation another multi-organisation client already serves (`409 organisation_taken`). Without
the key configured every approval is refused and only new organisations are created.

## A product that needs two-step verification (School administrators)

A client that needs the person signed in with a second factor adds `acr_values=mfa` to the
authorize request (discovery lists `acr_values_supported: ["mfa"]`; the id token then carries
`acr: "mfa"`). When the person's Identity session has no second factor:

| Person                                      | What Identity does                                                                                                                             |
| ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Not set up yet, signed in recently          | Two-step setup page ("Your role needs two-step verification…", QR code, recovery codes to copy or download), then back to the request          |
| Not set up yet, signed in a while ago       | Sign-in first, then the setup page                                                                                                             |
| Set up                                      | Sign-in page ("Please sign in again. You will be asked for the code…"), password and code, then back with `acr: "mfa"`                         |
| Set up, signed in again and still no factor | Back to the client with `error=access_denied&error_description=mfa_required` (no loop; for example a company sign-in whose own MFA is trusted) |

`prompt=none` with no second factor answers `interaction_required`. Logs
`oidc.authorize.step_up`, `oidc.authorize.mfa_unavailable`.

## Invite people from a product (School staff)

A product may create a Munaxa account for a member of **its own** organisation, so a school can add
a teacher without an operator. Off unless `IDENTITY_OIDC_ACCOUNT_INVITES=enabled` and the client is
named in `IDENTITY_OIDC_INVITE_CLIENTS` (comma-separated). Startup refuses a named client that
shares its organisation with any other client: an invited account is checked, and another product
of that organisation (Docs with just-in-time provisioning) would accept it. Give such a school its
own organisation first: one organisation per customer, created empty with

    DIRECT_DATABASE_URL=… node apps/api/scripts/bootstrap-account.mjs \
      --organisation al-noor --organisation-name 'Al Noor School' --organisation-only

(no address, no password; the school then invites its administrator and staff). Invitations also need
`IDENTITY_OIDC_PROVIDER=enabled` and `IDENTITY_PASSWORD_RESET=enabled` with a working email
transport (`password-recovery.md`): the invitation is a recovery link.

    POST /api/auth/oidc/accounts
    Authorization: Basic base64(client_id:client_secret)     (or client_id/client_secret in the body)
    {"email": "teacher@school.example"}

| Answer                                           | Meaning                                                                                                                                                 |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `201 {"result":"invited","sub":…}`               | New account, random password nobody knows; email "You have been invited to Munaxa" with a link (`IDENTITY_OIDC_INVITE_TTL`, default 72h) to choose one. |
| `200 {"result":"reinvited","sub":…}`             | An account an invitation made, whose link nobody used yet: a new link is sent and the old one stops working.                                            |
| `200 {"result":"exists"}`                        | Any other existing account (in use, or made by an operator). Nothing is changed or sent.                                                                |
| `201`/`200 {"result":"company-sign-in","sub":…}` | The domain belongs to this organisation's enabled company sign-in: a password-less account bound at first company sign-in; no email.                    |
| `200 {"result":"disabled"}`                      | The account is disabled. Nothing is changed or sent.                                                                                                    |
| `403 invitations_not_allowed`                    | The client is not in `IDENTITY_OIDC_INVITE_CLIENTS`.                                                                                                    |
| `429 invited_recently`                           | One invitation per address per organisation every 10 minutes.                                                                                           |
| `400 invalid_email`, `401 invalid_client`        | Not an email address; wrong or missing client credentials.                                                                                              |
| `409 domain_belongs_to_another_organisation`     | Another organisation signs in with that domain. Nothing is created.                                                                                     |
| `503 invitation_not_sent`                        | Recovery is unavailable or the email did not leave. A new account is kept and can be invited again.                                                     |

The organisation is always the client's own (`IDENTITY_OIDC_CLIENTS`), or for a `*` client the one
the request names, which it must serve (`400 organisation_required`, `403 organisation_not_served`,
`403 organisation_shared`). No role is granted (the
product decides what the person may do), and no existing password, status or binding is changed.
Using the link sets the password and marks the address checked, so the person's id token carries
`email_verified: true`. Counted per address with the token and company sign-in routes (`SSO_ROUTES`,
`apps/api/src/security/auth-edge-limits.ts`). Logs
`oidc.accounts.invite` (with `result`), `oidc.accounts.invite_not_sent`,
`oidc.accounts.domain_elsewhere`; audit `auth.password.reset.requested` with
`kind: invitation`, or `auth.provider.linked` for a company sign-in account.

## Failures

| Symptom                                     | Cause                                                                                                                                                           |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| "This sign-in link is not valid" (Identity) | Unknown client id, or the redirect URI is not registered exactly.                                                                                               |
| Back at Docs with `login_required`          | `prompt=none` while the session is in another organisation; a normal sign-in offers the switch when the person belongs to the client's organisation (ADR-0010). |
| Back at Docs with `access_denied`           | The person's Identity session is in an organisation the client does not serve, and they are not a member of the client's.                                       |
| Docs: "That sign-in could not be completed" | Token exchange refused: wrong secret (`invalid_client`) or a spent code.                                                                                        |

Logs: `oidc.token.refused` (with a reason), `oidc.token.client_refused`,
`oidc.authorize.organisation_mismatch`. Audit: `auth.token.issued` with `kind: oidc-id-token`.

## Rotation

Add the new secret as the same client's value in Identity's bundle and in Docs at the same time
(one secret per client; there is no overlap window), then roll Identity. Sign-ins in flight during
the change fail once and succeed on retry.
