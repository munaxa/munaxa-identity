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
  The edge does not require `Origin` on these paths (server to server).
- The token must be live (same check as every Identity route), its `aud` must contain the
  product's audience (`munaxa-work`), the account must hold the product's administration grant
  **now** (`work:identity:membership:manage`, resolved fresh, not from the token), and when
  `MFA_POLICY` is not `off`, the session must have passed a second factor.
- Scope is the token's organisation. Accounts and roles of another organisation are "not found".
- Only roles whose key starts with the product prefix (`work-`) are listed, given or removed.
- Every answer is `Cache-Control: no-store`. Every change writes `authz.role.assigned` or
  `authz.role.revoked` to the audit chain with the administrator as actor.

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

| Status | Code                        | Meaning                                                                              |
| ------ | --------------------------- | ------------------------------------------------------------------------------------ |
| 400    | `INVALID_REQUEST`           | `accountId` or `roleKey` is not a valid shape                                        |
| 401    | `AUTH_UNAUTHENTICATED`      | no bearer token, or the token or its session is not live                             |
| 403    | `AUTH_FORBIDDEN`            | the token is not for this product, or the account does not administer it             |
| 403    | `AUTH_MFA_REQUIRED`         | MFA is enforced and this session did not pass a second factor: sign in again with it |
| 404    | `PRODUCT_NOT_FOUND`         | no such product                                                                      |
| 404    | `ACCOUNT_NOT_FOUND`         | no such account in the caller's organisation                                         |
| 404    | `ROLE_NOT_FOUND`            | no such role of this product in the organisation (seed it first)                     |
| 409    | `ACCOUNT_DISABLED`          | the account is not active (give only; removal is always allowed)                     |
| 409    | `LAST_ADMINISTRATOR`        | the caller would remove their own last administration role                           |
| 422    | `ROLE_ASSIGNMENT_TOO_LARGE` | the account's next session cookie would exceed 4,096 bytes; nothing changed          |
| 429    | (edge)                      | rate limited                                                                         |
| 503    | `AUTH_UNAVAILABLE`          | a dependency failed; retry after `Retry-After`                                       |

## When a change takes effect

- Work: on its next session check for that person (at most `PLATFORM_AUTH_REVOCATION_CACHE_MS`,
  5 s by default). No restart, no new sign-in.
- A role that is privileged for MFA: the person's **next sign-in** asks for the second factor.
  Until then Work refuses their sensitive permissions with `work.mfa_required`.

## Operator equivalents

`operator-cli role-assign` (non-privileged roles only) and `operator-cli role-remove` (any role),
both `--organisation --account-id --role --reference [--apply]`. See ADR-0006.
