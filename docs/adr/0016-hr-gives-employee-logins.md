# ADR-0016 — An HR officer gives employee logins without administering members

**Status** Accepted (owner request of 2 Dec 2026, "build what is required to make the application
work as supposed") · **Date** 2026-12-02 · **Extends** the organisation account routes (Work
walkthrough C-1) and ADR-0015 (setup codes)

Munaxa Work walkthrough finding F5 (2 Dec 2026): only the organisation administrator could give a
new hire a login, because the account and setup-code routes asked for the product's administration
grant (`work:identity:membership:manage`). That grant also gives every Work role, resets two-step
sign-in and ends memberships, which an HR officer must not hold.

## Decision

1. **A narrower grant.** Each administered product names an `employeeLoginGrant`
   (`work:identity:employee-login:manage`) and an `employeeRole` (`work-employee`). Work declares
   the permission (`identity.employee-login.manage`, sensitive, so a second factor) and its
   production roles give it to `work-hr-admin` and `work-hr-officer`; `work-org-admin` holds it
   through the whole identity module.
2. **Two caller scopes.** The account routes (`POST /accounts`, resend, withdraw, employee number)
   take `OrganisationRolesService.employeeLoginOfficer`: the
   administration grant gives scope `administer`, exactly as before; the employee-login grant alone
   gives scope `employee-login`. The second-factor rule is the administrator's. The role routes and
   the two-step reset keep `administrator()`, so the narrower caller is refused there.
3. **What the narrower caller may do.** Give `work-employee` and nothing else (a login with no role
   is refused too), and act only on an account that holds no role in the organisation but
   `work-employee`, of any product, scoped or not (`withinScope`). So never an administrator's, an
   HR officer's, a pending invitation for a privileged role, or another product's sign-in. Refusals
   are `403 AUTH_FORBIDDEN` and audited like every other refusal.
4. **Checked under the lock.** A role change re-reads the caller's grants under the organisation's
   advisory lock (as before) and, for the narrower scope, checks the role key and the target's
   roles there too, so a concurrent promotion cannot slip between check and write.
5. **Setup codes stay the administrator's** (security review of this change, H-1 and M-1; owner
   decision pending, recommended option): a code sets the person's password, so whoever gives it
   could sign in as them. The narrower caller adds a login with no address; an administrator gives
   its code.
6. **Tightened after the security review.** The narrower caller links an existing account only when
   nobody uses it yet (L-2); resends or withdraws only a login holding `work-employee` (L-2); gives
   no sign-in number beside an address and cannot change one (`PUT …/employee-number`, L-3). Work
   also requires the address to be on the person's HR record when the caller is not a member
   administrator (H-1).

## Consequences

- Rolling out needs the Work roles re-seeded (`pnpm db:seed-work-roles`), as for every catalogue
  change; until then an HR officer simply has no grant and is refused, and the organisation
  administrator keeps working through the administration grant.
- Work checks `identity.employee-login.manage` on its own routes too (Work ADR-0083 addendum), so an
  organisation administrator whose role predates the grant gives logins again once re-seeded.
