# Identity as the sign-in provider for Docs and School

How Munaxa Docs and School sign people in through Identity ([ADR-0008](../adr/0008-identity-as-oidc-provider.md)).

## What a person sees

On the Docs sign-in page they enter their work email; Docs sends them to Identity's sign-in page
(organisation already filled in). There they use their Munaxa password, or **Sign in with Microsoft
or Google** if their company has company sign-in (`sso.md`). With MFA if their role requires it.
Then they are back in Docs, signed in.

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

3. Docs, as that tenant's administrator (`PUT /api/v1/admin/identity-provider`):
   issuer `https://<identity host>`, discovery URL
   `https://<identity host>/api/auth/oidc/.well-known/openid-configuration`, client id and secret as
   above, the company's email domains, claim mapping `sub` / `email` / `email`, JIT off (people are
   created in Docs with their roles first; the first sign-in links them by email). Enable the
   tenant setting `feature.federation`. The Docs outbound allow-list must include the identity host.

## Invite people from a product (School staff)

A product may create a Munaxa account for a member of **its own** organisation, so a school can add
a teacher without an operator. Off unless `IDENTITY_OIDC_ACCOUNT_INVITES=enabled`, which also needs
`IDENTITY_OIDC_PROVIDER=enabled` and `IDENTITY_PASSWORD_RESET=enabled` with a working email
transport (`password-recovery.md`): the invitation is a recovery link.

    POST /api/auth/oidc/accounts
    Authorization: Basic base64(client_id:client_secret)     (or client_id/client_secret in the body)
    {"email": "teacher@school.example"}

| Answer                                           | Meaning                                                                                                                                                 |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `201 {"result":"invited","sub":…}`               | New account, random password nobody knows; email "You have been invited to Munaxa" with a link (`IDENTITY_OIDC_INVITE_TTL`, default 72h) to choose one. |
| `200 {"result":"reinvited","sub":…}`             | Account exists but nobody has used a link yet: a new link is sent and the old one stops working.                                                        |
| `200 {"result":"exists","sub":…}`                | The person already has a checked account. Nothing is changed or sent.                                                                                   |
| `201`/`200 {"result":"company-sign-in","sub":…}` | The domain belongs to this organisation's enabled company sign-in: a password-less account bound at first company sign-in; no email.                    |
| `200 {"result":"disabled","sub":…}`              | The account is disabled. Nothing is changed or sent.                                                                                                    |
| `400 invalid_email`, `401 invalid_client`        | Not an email address; wrong or missing client credentials.                                                                                              |
| `409 domain_belongs_to_another_organisation`     | Another organisation signs in with that domain. Nothing is created.                                                                                     |
| `503 invitation_not_sent`                        | Recovery is unavailable or the email did not leave. A new account is kept and can be invited again.                                                     |

The organisation is always the client's own (`IDENTITY_OIDC_CLIENTS`), no role is granted (the
product decides what the person may do), and no existing password, status or binding is changed.
Using the link sets the password and marks the address checked, so the person's id token carries
`email_verified: true`. Counted per address with the token and company sign-in routes (`SSO_ROUTES`,
`apps/api/src/security/auth-edge-limits.ts`). Logs
`oidc.accounts.invite` (with `result`), `oidc.accounts.invite_not_sent`,
`oidc.accounts.domain_elsewhere`; audit `auth.password.reset.requested` with
`kind: invitation`, or `auth.provider.linked` for a company sign-in account.

## Failures

| Symptom                                     | Cause                                                                       |
| ------------------------------------------- | --------------------------------------------------------------------------- |
| "This sign-in link is not valid" (Identity) | Unknown client id, or the redirect URI is not registered exactly.           |
| Back at Docs with `access_denied`           | The person's Identity session is in another organisation than the client's. |
| Docs: "That sign-in could not be completed" | Token exchange refused: wrong secret (`invalid_client`) or a spent code.    |

Logs: `oidc.token.refused` (with a reason), `oidc.token.client_refused`,
`oidc.authorize.organisation_mismatch`. Audit: `auth.token.issued` with `kind: oidc-id-token`.

## Rotation

Add the new secret as the same client's value in Identity's bundle and in Docs at the same time
(one secret per client; there is no overlap window), then roll Identity. Sign-ins in flight during
the change fail once and succeed on retry.
