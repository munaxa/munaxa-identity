/**
 * The Munaxa Work roles whose holders must use a second factor when `MFA_POLICY=privileged`
 * (Work H-5, MW-022).
 *
 * Each of these reaches something Munaxa Work refuses without a second factor: national
 * identifiers, compensation, payroll, documents, or Work member and role administration. Work's
 * own check (`mfa-sensitive-permissions.ts` there) refuses those permissions to a session whose
 * token says `mfa: false`; listing the roles here is what makes Identity ask for the factor at
 * sign-in, so a person holding one of them is never left with a session Work will not honour.
 *
 * `work-manager` and `work-employee` are not here: neither reaches any of those, and an employee
 * reading their own payslip does not need an authenticator app to do it.
 *
 * The Testing personas that reach the same data are listed too, so Testing behaves like
 * production. They exist only in Testing (`seed-work-roles.mjs` refuses them elsewhere), and a key
 * that names no role in an organisation makes nobody privileged there.
 *
 * Kept in step with `apps/api/scripts/work-roles.mjs` and Work's rule by
 * `packages/testing/src/work-grant-transport.integration.test.ts`.
 */
export const WORK_PRIVILEGED_ROLES = [
  'work-org-admin',
  'work-hr-admin',
  'work-hr-officer',
  'work-payroll-admin',
  'work-payroll-approver',
  'work-testing-org-admin',
  'work-testing-hr-officer',
  'work-testing-time-leave-officer',
  'work-testing-payroll-preparer',
  'work-testing-payroll-approver',
  'work-testing-recruiter',
] as const;
