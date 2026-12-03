/**
 * The Munaxa Work roles whose holders must use a second factor when `MFA_POLICY=privileged`
 * (Work H-5, MW-022).
 *
 * Each of these holds at least one grant Munaxa Work refuses without a second factor, as listed in
 * `artifacts/work-mfa-sensitive-permissions.json` (Work's `isMfaSensitive`, emitted by Work and
 * copied in; after the security review it covers pay, payroll, documents, relations, personal
 * details, leave records, offers, every export and import, approval routing, organisation-wide
 * performance and member administration). Work refuses those permissions to a session whose token
 * says `mfa: false`; listing the roles here is what makes Identity ask for the factor at sign-in, so
 * a person holding one of them is never left with a session Work will not honour.
 *
 * `work-manager` and `work-employee` are not here: neither reaches any of those, and an employee
 * reading their own payslip does not need an authenticator app to do it.
 *
 * The Testing personas and staging roles that reach the same data are listed too, so Testing
 * behaves like production. They exist only outside production (`seed-work-roles.mjs` refuses them
 * elsewhere), and a key that names no role in an organisation makes nobody privileged there.
 *
 * Exactly the roles in `apps/api/scripts/work-roles.mjs` that hold a sensitive grant: checked by
 * `packages/testing/src/work-grant-transport.integration.test.ts` against the artifact.
 */
export const WORK_PRIVILEGED_ROLES = [
  'work-org-admin',
  'work-hr-admin',
  'work-hr-officer',
  'work-company-doctor',
  'work-payroll-admin',
  'work-payroll-approver',
  'work-salary-viewer',
  'work-staging-operator',
  'work-staging-recruiter',
  'work-testing-org-admin',
  'work-testing-hr-officer',
  'work-testing-time-leave-officer',
  'work-testing-payroll-preparer',
  'work-testing-payroll-approver',
  'work-testing-recruiter',
  'work-testing-manager',
] as const;
