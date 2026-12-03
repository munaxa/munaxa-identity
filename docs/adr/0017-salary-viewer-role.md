# ADR-0017 — A salary viewer role is the only way to see salaries in Munaxa Work

**Status** Accepted (owner request of 3 Dec 2026) · **Date** 2026-12-03 · **Companion** Munaxa
Work ADR-0088

The owner asked that salaries anywhere in Munaxa Work be visible only to holders of one dedicated
role, "even the HR manager if he have not this role he cant view the salaries".

## Decision

- Work declares `work:compensation:salary:read` and drops every pay grant (compensation, payroll,
  salary letters, job offers, but never a person's own payslip or compensation) from a session that
  does not also hold it.
- Identity provisions one new production role, **`work-salary-viewer`** ("Munaxa Work - salary
  viewer"), whose only grant is `work:compensation:salary:read`. No other production role holds
  it: `work-roles.mjs` keeps it out of every module helper, and
  `work-grant-transport.integration.test.ts` checks that only this role carries it.
- The role is privileged (`WORK_PRIVILEGED_ROLES`): the grant is MFA-sensitive in Work, so sign-in
  asks for the second factor.
- The HR administrator, payroll administrator and payroll approver keep their pay grants; each
  description now says they need the salary viewer role beside it to see any pay.
- Testing: the two pay personas (`work-testing-payroll-preparer`, `work-testing-payroll-approver`)
  carry the grant so pay screens stay reachable, and so the Munaxa Group administrator, who holds
  all eight personas, keeps seeing salaries. No other persona carries it.

## Consequences

Re-seed the Work roles at the next deploy (`pnpm db:seed-work-roles --organisation <slug>`), then an
organisation administrator gives `work-salary-viewer` on Work's roles screen to the people who
should see salaries.
