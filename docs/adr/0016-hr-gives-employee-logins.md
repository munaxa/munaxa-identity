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
5. **The narrower caller gives setup codes, and the administrators are told** (owner decision of
   2 Dec 2026, "HR gives the code, admins emailed", after security review H-1 and M-1). A code sets
   the person's password, so whoever gives it could sign in as them. The setup-code route takes
   `employeeLoginOfficer` again; the narrower caller needs the same token, second factor and fresh
   confirmation as an administrator, and gets a code only for a login of the product holding
   `work-employee` and nothing else (`withinScope`, read fresh). Every code it gives is emailed to
   every active administrator of the product in the organisation (`administrator-notice.ts`,
   template `security.setup-code-given`): who gave it and for which login, never the code.
   Since the owner decision of 3 Dec 2026 (salary role review M-2), the narrower caller gives a
   code only for a login nobody signs in with yet: once the employee has set a password of their
   own (more than a minute after the login was made, the `unusedInvitation` rule), the answer is
   409 `ACCOUNT_IN_USE` and only an administrator may reset it. Otherwise HR could sign in as the
   employee and read that person's own payslip without the salary viewer role (ADR-0017).
6. **Tightened after the security review.** The narrower caller links an existing account only when
   nobody uses it yet (L-2); resends or withdraws only a login holding `work-employee` (L-2); gives
   no sign-in number beside an address and cannot change one (`PUT …/employee-number`, L-3). Work
   also requires the address to be on the person's HR record when the caller is not a member
   administrator (H-1).
7. **Every login the narrower caller gives is emailed to the administrators** (owner decision of
   2 Dec 2026, "Email admins on every HR login", for re-review R-1: an HR officer can put an
   address on a person's HR record and then give the login to it). The email (template
   `security.employee-login-given`) names who gave it, to which address or number and name, and
   for which job (the product's optional `job` label on `POST /accounts`; Work sends the employment
   number). Administrators acting themselves tell nobody. The notice is best effort: the chained
   audit trail records every login and code with its actor whatever the email does.

## Consequences

- Rolling out needs the Work roles re-seeded (`pnpm db:seed-work-roles`), as for every catalogue
  change; until then an HR officer simply has no grant and is refused, and the organisation
  administrator keeps working through the administration grant.
- An administrator who did not expect a notice withdraws the login from the member's page. The
  notices go only where the deployment can send email; without a transport they are skipped and
  logged (`organisation.employee_login.administrators_told`, `told: 0`).
- Work checks `identity.employee-login.manage` on its own routes too (Work ADR-0083 addendum), so an
  organisation administrator whose role predates the grant gives logins again once re-seeded.
