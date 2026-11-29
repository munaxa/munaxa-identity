# ADR-0009 — Munaxa Work's grants are answered by introspection, not carried in the cookie

**Status** Accepted by implementation (owner may revisit) · **Date** 2026-11-29

Fixes, from the Work new-customer walkthrough of 29 Nov 2026: C-3 (no usable production role),
H-2 (two roles silently sign a person out), L-2 (role removal needs SQL and a restart), and the
earlier backlog item MW-012. Relates to ADR-0004 (one origin), ADR-0006 (operator commands) and
Munaxa Work's ADR-0080 (session checks) and ADR-0081 (this decision, from Work's side).

## Context

Identity put every grant a person holds into the access token's `perms` claim, and the token
travels in one `__Host-mx_session` cookie. Browsers drop a cookie over 4,096 bytes **without any
error**: sign-in succeeds, the next page has no session, the person is told they are not signed
in. About 86 Work grants fit (`token-size.integration.test.ts`); Work declares 287, and a real HR
administrator needs about 200. The walkthrough reproduced it with two Testing personas
(5,174 bytes).

Work already asks Identity about every token it accepts (`GET /api/auth/introspect`, cached for at
most 5 s per token, ADR-0080 in Work), because a JWT cannot be un-issued. Grants change on the same
timescale as revocation and are decided by the same database.

Separately, role definitions were cached in-process by `PermissionResolver`, so a role edited by
the seed script needed an Identity restart, and there was no way for a customer to give or take a
role at all.

## Decision

1. **Work's grants leave the token.** `IDENTITY_TOKEN_PRODUCT_GRANTS=omit` (the default) issues
   tokens with every `work:` grant removed; other products' grants (Control's `control:`) stay, so
   Control is unchanged. `embed` restores the previous behaviour for a Work that predates this.
2. **Introspection answers them.** `GET /api/auth/introspect?grants=munaxa-work` adds
   `grants: string[]`: the session's account's _current_ `work:` grants in the token's
   organisation, resolved fresh from the database on that call (a cacheless `PermissionResolver`,
   the same algorithm as the token path, no in-process role graph). Answered only when the token's
   `aud` contains `munaxa-work`; otherwise the field is absent. A failure to resolve is `503`, never
   an empty list. The answer remains about the bearer's own session; no product credential exists
   yet, and the bearer learns what the token used to carry in plain base64.
3. **Work decides with that answer** (Work ADR-0081): grants still pass `workGrantsFrom` and the
   Work catalogue; no answer means refusal; token `perms` are read only behind an explicit rollout
   flag.
4. **Never a cookie the browser will drop (H-2).** Every issued session cookie is measured; over
   4,096 bytes the sign-in (password, MFA or refresh) is refused with
   `AUTH_SESSION_TOO_LARGE` / the sign-in page message "ask your administrator to review your
   roles", its session is revoked, and `auth.session_too_large` is logged with the account id. Role
   assignment through the organisation API and `operator-cli role-assign` measures the account's
   next token with the real signer and refuses (and undoes) an assignment that would overflow.
5. **Production Work roles (C-3)** in `apps/api/scripts/work-roles.mjs`, always seeded:
   `work-org-admin`, `work-hr-admin`, `work-hr-officer`, `work-payroll-admin`,
   `work-payroll-approver`, `work-manager` (team-scoped leave, H-4), `work-employee`. No
   wildcard; every grant checked against `artifacts/work-permissions.json`.
6. **Organisation administration API.** `/api/auth/organisation/products/:product/...` lets the
   holder of the product's administration grant (`work:identity:membership:manage`) list the
   product's roles and give or take them from accounts **in their own organisation**, only roles
   with the product's key prefix (`work-`), bearer token only (the cookie is never read), MFA
   required whenever `MFA_POLICY` is not `off`, audited, and an administrator cannot remove their
   own last administration role. Contract: `docs/runbooks/organisation-roles.md`.
7. **`operator-cli role-remove`** (L-2) takes a role away through `RoleAdministration`.
8. **MFA (Work H-5).** `MFA_PRIVILEGED_ROLES` defaults to the Work roles that reach identifiers,
   pay, payroll, documents or member administration (`WORK_PRIVILEGED_ROLES`).

## Consequences

- A role given or taken away reaches Work within Work's session-check window (5 s) with no
  restart and no new sign-in. Control, which still reads its grants from the token, keeps the
  previous behaviour (next refresh, or a restart for a role _definition_ edited by script).
- Every Work session check now costs Identity two more indexed reads (role list and assignments).
- **Rollout order matters.** Deploy Work with ADR-0081 first (it asks for grants and, with its
  rollout flag on, still accepts token `perms`), then this Identity. An older Work against this
  Identity with `omit` sees no grants and answers 403 everywhere; set
  `IDENTITY_TOKEN_PRODUCT_GRANTS=embed` if Identity must go first.
- Introspection is now on the authorization path, not only the revocation path: Identity being
  unavailable refuses Work requests, as it already did.
- With `embed`, people holding large roles cannot sign in at all (clearly, rather than silently);
  that is why `omit` is the default.

## Not decided here (follow-ups)

- **One audience per product (Work L-6).** Tokens are still issued with every configured audience
  (`munaxa-work,munaxa-control`). Issuing per product means choosing the audience from the host a
  sign-in, refresh, MFA or SSO completion happened on, across every session path, and Control's
  verification of shared-origin tokens; that is a change to the shared session design and is left
  for its own decision. Its risk today is low: Control and Work each decide with their own grants,
  and Work's grants are no longer in the token at all.
- **A product credential for introspection** (for example a private route or mTLS), so the grant
  answer is given only to the product's backend rather than to any bearer.
- The organisation API does not create accounts; the Work "add employee login" flow (C-1) builds on
  it with an invite route of its own.

## Alternatives considered

- **Compact role references in the token** (`roles` instead of `perms`). Smaller, but Work would
  have to hold the role catalogue and still could not see a role change before the token expired;
  rejected.
- **Work reads Identity's database.** Ownership violation; rejected (as in Work ADR-0080).
- **A new `@munaxa/auth` claim or package change.** Not needed: `perms` is already optional and
  introspection is Identity's own route; avoiding a platform release keeps this change in the two
  products that own it.
