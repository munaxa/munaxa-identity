# Organisation role administration (contract)

ADR-0009. Lets an organisation's own administrator give and take a product's roles, in their own
organisation only. Munaxa Work's API proxies it for the company administrator
(`/api/v1/identity/members/{platformUserId}/work-roles`, Work ADR-0081); a future "add employee
login" flow (Work C-1) can use the same routes.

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
- One account may make 120 calls a minute (`organisation-per-user`); at the edge the routes have
  their own address limit (`organisation-per-ip`, 3,000 a minute) sized for a product's egress.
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

## When a change takes effect

- Work: on its next session check for that person (at most `PLATFORM_AUTH_REVOCATION_CACHE_MS`,
  5 s by default). No restart, no new sign-in.
- A role that is privileged for MFA: the person's **next sign-in** asks for the second factor.
  Until then Work refuses their sensitive permissions with `work.mfa_required`.

## Operator equivalents

`operator-cli role-assign` (non-privileged roles only) and `operator-cli role-remove` (any role),
both `--organisation --account-id --role --reference [--apply]`. See ADR-0006.
