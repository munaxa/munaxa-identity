# Munaxa Identity

The Munaxa ecosystem's authentication and authorization authority. It owns accounts, credentials,
sessions, refresh lineages, roles and role assignments, and it is the only thing in the ecosystem
that issues an access token.

It implements no cryptography, no password comparison and no token format of its own. Every one of
those is `@munaxa/*` — the shared security platform — and this repository is the adapters, the
wiring and the data those libraries were designed to be given.

## The boundary, in three sentences

**Munaxa Work does not own credentials.** It holds no password, no session, no signing key and no
private key of any kind; it verifies tokens with a configured public key and could not mint one it
would accept.

**Munaxa Identity does not own Work tenant membership.** It knows organisations, accounts and
grants. Which Work tenant somebody may act in is answered by Work's own `tenant_membership`, and
the `tid` claim is deliberately not read there.

**Munaxa Platform owns security primitives, not durable product state.** No database driver appears
in any `@munaxa/*` package, by design. The tables live here because a product owns its data.

## Quick start

```bash
pnpm install                       # needs a token with read:packages on the munaxa org
pnpm keys:generate                 # prints the key pair; private half to your .env, public to Work
createdb identity && psql identity -f prisma/migrations/*/migration.sql
pnpm prisma:generate

IDENTITY_OWNER_EMAIL=you@example IDENTITY_OWNER_PASSWORD='…' \
  pnpm db:bootstrap-account --organisation acme --organisation-name Acme
pnpm db:seed-work-roles --organisation acme
IDENTITY_OWNER_EMAIL=you@example IDENTITY_OWNER_PASSWORD='…' \
  pnpm db:bootstrap-account --organisation acme --role work-org-admin

pnpm --filter @identity/api dev
```

The last command prints the account's `sub`. That value is what Munaxa Work needs:
`pnpm db:bootstrap --platform-user-id <sub>`.

`db:seed-work-roles` always provisions the production Work roles (`work-org-admin`,
`work-hr-admin`, `work-hr-officer`, `work-payroll-admin`, `work-payroll-approver`,
`work-salary-viewer`, `work-manager`, `work-company-doctor`, `work-employee`; `node apps/api/scripts/work-roles.mjs --production` prints them). Give the first
administrator `work-org-admin` with `db:bootstrap-account --role`; after that the organisation's
administrator manages roles through Munaxa Work.

The staging roles (`work-staging-operator`, `work-staging-recruiter`) are seeded only with
`--staging-roles`, behind the same non-production guard as the personas below: staging tooling has
no place in a customer's role catalogue (Work security review M-2).

The eight Testing persona roles (`work-testing-*`: organization administrator, HR records officer,
time and leave officer, payroll preparer, payroll approver, recruiter, approver and manager,
employee) are seeded only on request and never in production. They are defined in
`apps/api/scripts/work-roles.mjs` (`node apps/api/scripts/work-roles.mjs --testing-personas` prints
them) and measured by `packages/testing/src/token-size.integration.test.ts`:

```bash
IDENTITY_BASE_URL=https://id.test.munaxa.com \
  pnpm db:seed-work-roles --organisation acme --testing-personas --environment testing
# Always needs IDENTITY_BASE_URL on a non-production host, whatever NODE_ENV says. Before
# connecting, reads the database URL with pg's own parser and refuses a production host
# (munaxa-prod-*, *.prod.munaxa.internal), a database named for production, a host= parameter, a
# socket, a missing host or database, a raw non-loopback address, and PGHOST/PGDATABASE set.
# A tunnel to production through localhost is caught only by the environment and issuer checks.
```

## The API

|                                                                       |                                                                                                                                                                                                  |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `GET /api/auth/login`                                                 | The sign-in page. A plain form; works without JavaScript.                                                                                                                                        |
| `POST /api/auth/login`                                                | Credentials in, `__Host-mx_session` and `__Secure-mx_refresh` out.                                                                                                                               |
| `GET /api/auth/organisations`                                         | The signed-in person's organisations, one button each, to switch between them (ADR-0010).                                                                                                        |
| `POST /api/auth/organisations/switch`                                 | Moves the session to another organisation the person belongs to; never extends it.                                                                                                               |
| `POST /api/auth/password/join`                                        | From an invitation link: join that organisation with the account the address already has (ADR-0010).                                                                                             |
| `POST /api/auth/refresh`                                              | Rotates both, re-resolves permissions, detects reuse.                                                                                                                                            |
| `POST /api/auth/logout`                                               | Revokes the session and the lineage. Works on an expired token.                                                                                                                                  |
| `GET /api/auth/session`                                               | Subject and expiry. Never a token, never a permission set.                                                                                                                                       |
| `GET /api/auth/introspect`                                            | For products: is this bearer access token's session still live? `?grants=munaxa-work` also answers the session's current Work grants and the account's address with `email_verified` (ADR-0009). |
| `/api/auth/organisation/products/:product/...`                        | An organisation administrator lists, gives and takes the product's roles, and adds people's sign-in by invitation ([contract](./docs/runbooks/organisation-roles.md)).                           |
| `GET /api/auth/sessions`                                              | The caller's live sessions: times, network prefix, device label.                                                                                                                                 |
| `DELETE /api/auth/sessions/:id`                                       | Signs out one of the caller's own sessions, lineage included.                                                                                                                                    |
| `POST /api/auth/sessions/revoke-others`                               | Signs out every session except the one making the request.                                                                                                                                       |
| `POST /api/auth/mfa/verify`                                           | Redeems the `__Host-mx_mfa` challenge with a TOTP or recovery code.                                                                                                                              |
| `GET /api/auth/mfa/status`                                            | Whether a factor is active and how many recovery codes remain.                                                                                                                                   |
| `POST /api/auth/reauthenticate`                                       | Password, plus the factor when enrolled; opens the step-up window.                                                                                                                               |
| `POST /api/auth/mfa/enrollment`                                       | Starts TOTP enrollment (session after step-up, or a challenge).                                                                                                                                  |
| `POST /api/auth/mfa/enrollment/confirm`                               | Confirms it; returns recovery codes once, ends other sessions.                                                                                                                                   |
| `POST /api/auth/mfa/recovery-codes`                                   | Replaces every recovery code. Requires a recent step-up.                                                                                                                                         |
| `DELETE /api/auth/mfa`                                                | Removes the factor. Step-up required; refused when policy needs it.                                                                                                                              |
| `/api/auth/mfa/recovery-codes` (page)                                 | "Two-step sign-in": the person turns it on or off and makes new recovery codes (ADR-0014).                                                                                                       |
| `GET /api/auth/sso`                                                   | Company sign-in page (Microsoft or Google), when enabled.                                                                                                                                        |
| `POST /api/auth/sso/start`                                            | Work email in, redirect to the company's Microsoft or Google out.                                                                                                                                |
| `GET /api/auth/sso/callback`                                          | Back from the provider: session cookies, or the MFA challenge.                                                                                                                                   |
| `GET /api/auth/oidc/authorize`, `POST /api/auth/oidc/token`           | Identity as the OIDC provider for Docs and School (ADR-0008), when enabled.                                                                                                                      |
| `/api/auth/native/{authorize,token,revoke}`                           | Sign-in for Munaxa's native apps with PKCE and no secret, off by default ([contract](./docs/runbooks/native-sign-in.md)).                                                                        |
| `/api/auth/native/account/...`, `/api/auth/native/password-reset/...` | Two-step settings and a forgotten password on the app's own screens; `login_hint` + `sign_in=company` on authorize (ADR-0014).                                                                   |
| `GET /api/auth/health/{live,ready}`                                   | Readiness touches the database.                                                                                                                                                                  |

## Documentation

- [**Architecture**](./ARCHITECTURE.md) — ownership, the flow, tenancy, and what is deliberately absent.
- [**Decisions**](./docs/adr) — the choices that would otherwise be re-litigated.
- [**Runbooks**](./docs/runbooks) — provisioning, key rotation, revocation, rollback.
- [**Production readiness**](./docs/production-readiness.md) — what must be true before an image built from `main` runs in production.
- [**Artifacts**](./artifacts) — Munaxa Work's permission catalogue, and why it is a file.
- [**Secrets**](./docs/runbooks/secrets.md) — what is secret, what is only configuration, and why.
- [**AWS**](./docs/runbooks/aws.md) — the shared AWS stack (draft): images, the migrate task and configuration.
- [**Dependency overrides**](./docs/dependency-overrides.md) — each override, the advisory behind it and when it goes.

## Known limitations

Stated here rather than discovered later.

- **MFA enforcement is off by default.** TOTP MFA is implemented (ADR-0005) and production requires
  its key ring, but who must use it is `MFA_POLICY`, which defaults to `off`. The production target
  is `privileged`: [production readiness](./docs/production-readiness.md).
- **Revocation reaches Munaxa Work only when the access token expires**, up to about 16½ minutes.
  This is a property of the architecture, not a defect, and it is measured rather than assumed:
  `docs/runbooks/revocation.md`.
- **Password reset is implemented but cannot be enabled in production yet.** There is no
  production email transport, so production requires `IDENTITY_PASSWORD_RESET=disabled`
  ([password recovery](./docs/runbooks/password-recovery.md)).
- **One account per person, a member of several organisations** (ADR-0010): one password and one
  second factor, a separate id, roles and status in each organisation. The sign-in page's
  organisation field is optional; with more than one organisation the person picks one, and can
  switch later. Invitations to an address already in use ask the person to join.
- **Work's grants are not in the token** (ADR-0009): Munaxa Work reads them from introspection,
  so a role change reaches Work within 5 s with no restart. The only administration over HTTP is
  an organisation administrator giving and taking a product's roles in their own organisation
  ([contract](./docs/runbooks/organisation-roles.md)).
- **There is no other administration API.** A product can invite members of its own organisation
  (`POST /api/auth/oidc/accounts`, off by default, [runbook](./docs/runbooks/oidc-provider.md)), but
  nothing else about an account is managed over HTTP. Operator recovery (lost MFA device, account disable,
  enforcement roll-out, key re-encryption) is one-off commands: ADR-0006.
- **Company sign-in (Microsoft 365, Google Workspace) is off by default** and needs pre-created
  accounts: no account is created by signing in, and there is no self-service connection setup or
  SCIM yet ([ADR-0007](./docs/adr/0007-company-sign-in.md), [runbook](./docs/runbooks/sso.md)).
