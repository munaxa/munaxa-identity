#!/usr/bin/env node
/**
 * The Munaxa Work roles Identity provisions, as data: no database, no dependency, no side effect.
 *
 * `seed-work-roles.mjs` writes these to an organisation; the token-size integration test measures
 * them; Munaxa Work's persona test reads a copy of the JSON this file prints. One definition, three
 * readers, so the role that is measured is the role that is seeded is the role Work is tested with.
 *
 *   node apps/api/scripts/work-roles.mjs                      # every role, as JSON
 *   node apps/api/scripts/work-roles.mjs --testing-personas   # the eight Testing personas only
 *   node apps/api/scripts/work-roles.mjs --production         # the production roles only
 *
 * Every grant is read from `artifacts/work-permissions.json`, which Munaxa Work generated. The
 * definitions name *groups* — a module, a module's reads, a module without its decisions — and the
 * few single grants named below are the decisions themselves, written out precisely so that where
 * each one lives is something a reviewer can read rather than derive. Every name is checked against
 * the catalogue when the roles are built, and `check-catalogue-drift.mjs` checks every literal here.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const CATALOGUE_PATH = resolve(here, '../../../artifacts/work-permissions.json');

/** The Work permission catalogue, in Platform's `work:` grant form. */
export const workCatalogue = () => JSON.parse(readFileSync(CATALOGUE_PATH, 'utf8'));

/**
 * The decisions: every grant that approves, finalizes, pays out, reverses or decides something
 * another person prepared.
 *
 * Segregation of duties for Testing is defined over this list, the same rule for every persona:
 * a role holding a decision in a module holds nothing else in that module but reads and grants over
 * the holder's own record. So nobody decides what they prepared:
 *
 *   - payroll and compensation decisions belong to the payroll approver, and the payroll preparer
 *     holds none of them;
 *   - the career decisions (confirming a successor, deciding a mobility recommendation) belong to
 *     the HR records officer, and the manager, who nominates and recommends, holds neither — the
 *     career module separates the two acts and nothing in it refuses a self-decision;
 *   - every other decision belongs to the approver (manager), who prepares none of the records
 *     those decisions are taken on.
 *
 * `payroll.payment` (the payment instruction file) and `payroll.reverse` are on the approver's side
 * deliberately: a preparer who could release the file that pays people, or reverse a finalized run,
 * would have the whole cycle in one pair of hands.
 */
export const PAYROLL_DECISIONS = [
  'work:payroll:approve',
  'work:payroll:finalize',
  'work:payroll:payment',
  'work:payroll:reverse',
  'work:compensation:approve',
];

export const OTHER_DECISIONS = [
  'work:attendance:approve',
  'work:attendance:correct:approve',
  'work:leave:approve',
  'work:leave:approve-team',
  // The company doctor's step of a leave request (owner decision, 2 Dec 2026).
  'work:leave:approve-medical',
  'work:letter:approve',
  'work:organization:establishment:approve',
  'work:recruitment:offer:approve',
  'work:recruitment:requisition:approve',
  'work:workflow:approval:decide',
];

/** Recording that the organisation agrees with a nomination or a recommendation the manager made. */
export const CAREER_DECISIONS = ['work:career:mobility:decide', 'work:career:successor:confirm'];

export const DECISIONS = [...PAYROLL_DECISIONS, ...CAREER_DECISIONS, ...OTHER_DECISIONS];

/**
 * Seeing salaries (owner decision, 3 Dec 2026; Work ADR-0088, ADR-0017 here).
 *
 * Work drops every compensation and payroll grant (except the person's own), salary letters and job
 * offers from a session that does not also hold this one. It is held by one production role only,
 * `work-salary-viewer`, so nobody sees a salary, an HR administrator included, unless an
 * administrator gave them that role. The module helpers below never include it, so no role picks it
 * up by naming the compensation module.
 */
export const SALARY_VIEW = 'work:compensation:salary:read';

/** The prefix that marks a role as provisioned for the Testing environment and nowhere else. */
export const TESTING_PERSONA_PREFIX = 'work-testing-';
/** The staging roles' keys; seeded only outside production, like the personas (review M-2). */
export const STAGING_ROLE_PREFIX = 'work-staging-';

/** The environments a Testing persona may be provisioned in, as `--environment` names them. */
export const NON_PRODUCTION_ENVIRONMENTS = ['testing', 'staging', 'development', 'ci'];

/**
 * Hosts that are not production: Testing's own zone, loopback, and the reserved `.example` names
 * tests use. Anything else is treated as production, so a host this does not recognise is refused.
 * Not `.internal`: production's private service names (`prod.munaxa.internal`) end in it too.
 */
const isNonProductionHost = (host) =>
  host.endsWith('.test.munaxa.com') ||
  host === 'localhost' ||
  host.endsWith('.localhost') ||
  host === '127.0.0.1' ||
  host === '::1' ||
  host.endsWith('.example');

/**
 * Why the Testing personas must not be provisioned here, or `undefined` when they may be.
 *
 * `NODE_ENV` cannot answer it: Testing runs Identity with `NODE_ENV=production`, exactly as
 * production does, and an operator's shell may not set it at all. So each of these is required,
 * whatever `NODE_ENV` says, and each is checked rather than trusted:
 *
 *   1. the operator names the environment (`--environment testing`, or another non-production
 *      name) — an explicit statement, never a default;
 *   2. `IDENTITY_BASE_URL` is set and names a non-production host (`id.test.munaxa.com`): it is the
 *      token issuer, so it says which Identity these roles would sign into;
 *   3. the database the script would write to is not production's: `databaseRefusal` in
 *      `database-target.mjs`, which reads the connection string with pg's own parser and so has a
 *      dependency this file deliberately does not.
 *
 * Checked before any connection. What neither can see is a tunnel: a production database reached
 * through `localhost` is caught only by 1 and 2, which is why neither is optional.
 */
export const testingPersonasRefusal = ({ environment, baseUrl }) => {
  if (environment === undefined || environment.trim() === '')
    return 'Testing personas need --environment <name> (testing, staging, development or ci).';
  if (!NON_PRODUCTION_ENVIRONMENTS.includes(environment.trim().toLowerCase()))
    return `Testing personas are never provisioned in "${environment}". They are for Testing only.`;

  if (baseUrl === undefined || baseUrl.trim() === '')
    return 'Set IDENTITY_BASE_URL to the Testing Identity (https://id.test.munaxa.com) to confirm the target.';
  let host;
  try {
    host = new URL(baseUrl).hostname.toLowerCase().replace(/^\[|\]$/g, '');
  } catch {
    return 'IDENTITY_BASE_URL is not a URL, so the target Identity cannot be confirmed as non-production.';
  }
  if (!isNonProductionHost(host))
    return `IDENTITY_BASE_URL names ${host}, not a non-production host. Testing personas are refused there.`;

  return undefined;
};

/**
 * Build the roles against a catalogue.
 *
 * Each `grants` list is deduplicated and sorted, which makes the output stable and diffable, and
 * every name in it is a declared grant or this throws.
 */
export const workRoles = (catalogue = workCatalogue()) => {
  const declared = new Set(catalogue);

  const named = (...grants) => {
    for (const grant of grants) {
      if (!declared.has(grant)) throw new Error(`${grant} is not in the Work catalogue.`);
    }
    return grants;
  };
  /** `work:<module>:…` — every grant in one Work module. */
  const module_ = (name) =>
    catalogue.filter((grant) => grant.startsWith(`work:${name}:`) && grant !== SALARY_VIEW);
  /** The same, filtered to grants whose final segment is `read`. */
  const reads = (name) => module_(name).filter((grant) => grant.endsWith(':read'));
  /** A module without its decisions. */
  const prepares = (name) => module_(name).filter((grant) => !DECISIONS.includes(grant));
  /** Grants a person holds over their own record only. */
  const own = () =>
    catalogue.filter(
      (grant) =>
        grant !== SALARY_VIEW && (grant.endsWith('-own') || grant.endsWith(':read-about-self')),
    );

  const role = (definition) => {
    const grants = [...new Set(definition.grants)].sort();
    return { ...definition, grants };
  };

  /**
   * The staging roles.
   *
   * The operator is composed to satisfy both halves of the acceptance test with real permissions: it
   * can read a person (`work:people:person:read`) and it deliberately holds nothing from payroll, so
   * `work:payroll:accounting` is a genuine 403 rather than a fabricated one.
   *
   * The recruiter exists so that shared staging can be tested by more than one person at once, and
   * so that "these two accounts see different things" is something the environment can actually
   * demonstrate. The two overlap only on People reads and each holds a whole module the other does
   * not, which is what makes a cross-check meaningful in both directions.
   */
  const staging = [
    role({
      key: 'work-staging-operator',
      name: 'Munaxa Work — staging operator',
      description:
        'Identity, People (read), Leave and Attendance (read) in Munaxa Work. Deliberately excludes payroll and compensation, so a forbidden request has something real to be forbidden from.',
      grants: [
        ...module_('identity'),
        ...reads('people'),
        ...module_('leave'),
        ...reads('attendance'),
      ],
    }),
    role({
      key: 'work-staging-recruiter',
      name: 'Munaxa Work — staging recruiter',
      description:
        'Recruitment and onboarding in Munaxa Work, plus People (read). Deliberately holds nothing ' +
        'from leave or attendance, which the operator role does hold — so the two roles differ in ' +
        'both directions and neither is a subset of the other. A multi-user test where one role ' +
        'contains the other proves only that grants accumulate, not that they are separated.',
      grants: [...module_('recruitment'), ...module_('onboarding'), ...reads('people')],
    }),
  ];

  /**
   * The Testing personas (MW-003).
   *
   * Eight roles that between them hold every grant in the catalogue, so that every Work screen can
   * be reached by somebody in Testing, and each of which fits a browser cookie with a quarter of
   * the cookie to spare (`packages/testing/src/token-size.integration.test.ts`). A role holding the
   * whole catalogue cannot be issued as one token (MW-012); eight can.
   *
   * Where a module sits is decided by who would do the work in a real organisation, and where that
   * leaves a module with no natural owner small enough to fit, by the cookie: Relations sits with
   * the HR records officer, Assets and Learning with the payroll preparer, and Documents and Letters
   * with the recruiter. None of those placements puts a decision next to what it decides. These are Testing personas for reaching screens,
   * not a recommended production role design.
   *
   * Testing only. `seed-work-roles.mjs` provisions them only when asked to, and refuses to in
   * production (see its guard).
   */
  const testing = [
    role({
      key: 'work-testing-org-admin',
      name: 'Munaxa Work - Testing only - organization administrator',
      description:
        'TESTING ONLY. Organization structure, Work identity administration (users, memberships, ' +
        'invitations, portals, delegations) and workflow configuration. Holds no decision: ' +
        'establishment approval and workflow approval belong to the approver persona.',
      grants: [
        ...prepares('organization'),
        ...module_('identity'),
        ...prepares('workflow'),
        // Owner, 8 Dec 2026: company announcements. Here rather than on the HR officer persona,
        // whose token is at the cookie limit.
        ...module_('announcements').filter((grant) => !grant.endsWith('-own')),
        // Owner, 9 Dec 2026: only HR corrects punches, never a manager. Deciding a correction is
        // here because this persona prepares no attendance; the time officer corrects directly.
        ...named('work:attendance:correct:approve'),
      ],
    }),
    role({
      key: 'work-testing-hr-officer',
      name: 'Munaxa Work - Testing only - HR records officer',
      description:
        'TESTING ONLY. People records (including sensitive fields and identifiers), employment ' +
        'records and contracts, and employee relations cases. Decides career matters for the ' +
        'organisation (confirms successors, decides mobility recommendations) that the manager ' +
        'persona nominates and recommends, and prepares none of them. Approves leave across the ' +
        'organisation, which the time and leave officer prepares.',
      grants: [
        ...module_('people'),
        ...module_('employment'),
        ...module_('relations'),
        ...CAREER_DECISIONS,
        ...named('work:career:mobility:read', 'work:career:succession:read'),
        // Tenant-wide leave approval, moved here from the manager persona when that became
        // team-scoped (H-4). This persona prepares no leave, so nobody decides what they raised.
        ...named('work:leave:approve'),
        // Owner, 8 Dec 2026: HR records loans and advances; payroll deducts them.
        ...module_('loans').filter((grant) => !grant.endsWith('-own')),
      ],
    }),
    role({
      key: 'work-testing-time-leave-officer',
      name: 'Munaxa Work - Testing only - time and leave officer',
      description:
        'TESTING ONLY. Attendance, rosters and schedules, and leave administration. Approves ' +
        'neither attendance nor leave: those belong to the approver persona.',
      grants: [...prepares('attendance'), ...prepares('leave'), ...reads('people')],
    }),
    role({
      key: 'work-testing-payroll-preparer',
      name: 'Munaxa Work - Testing only - payroll preparer',
      description:
        'TESTING ONLY. Payroll configuration, calculation, adjustment and accounting output, ' +
        'compensation administration, company assets and learning administration, and sees ' +
        'salaries. Cannot approve, finalize, release payment for or reverse a payroll, and cannot ' +
        'approve a compensation change.',
      grants: [
        ...prepares('payroll'),
        ...prepares('compensation'),
        ...module_('assets'),
        ...module_('learning'),
        ...named(
          // Pay work needs the salary grant beside it (ADR-0017). A persona is for reaching
          // screens, so the two pay personas carry it; no other persona does.
          SALARY_VIEW,
          'work:people:person:read',
          'work:employment:employment:read',
          'work:employment:contract:read',
          'work:organization:legal-entity:read',
          'work:organization:cost-center:read',
          'work:loans:loan:read',
        ),
      ],
    }),
    role({
      key: 'work-testing-payroll-approver',
      name: 'Munaxa Work - Testing only - payroll approver',
      description:
        'TESTING ONLY. Approves, finalizes, releases payment for and reverses payroll runs, and ' +
        'approves compensation changes, with the reads those decisions need, and sees salaries. ' +
        'Prepares nothing: holds no payroll calculation, adjustment or configuration grant.',
      grants: [
        ...PAYROLL_DECISIONS,
        ...named(
          SALARY_VIEW,
          'work:payroll:read',
          'work:payroll:read-result',
          'work:compensation:read',
          'work:people:person:read',
          'work:employment:employment:read',
        ),
      ],
    }),
    role({
      key: 'work-testing-recruiter',
      name: 'Munaxa Work - Testing only - recruiter',
      description:
        'TESTING ONLY. Recruitment, onboarding, documents and letters. Approves neither ' +
        'requisitions, offers nor letters: those belong to the approver persona.',
      grants: [
        ...prepares('recruitment'),
        ...module_('onboarding'),
        ...module_('document'),
        ...prepares('letter'),
        ...named('work:people:person:read'),
      ],
    }),
    role({
      key: 'work-testing-manager',
      name: 'Munaxa Work - Testing only - approver and manager',
      description:
        'TESTING ONLY. Decides what the other personas prepare (attendance, leave for their own ' +
        'team, letters, establishment, requisitions, offers, workflow approvals), and runs performance and ' +
        'career for a team: nominates successors and recommends moves, which the HR records ' +
        'officer persona confirms or decides. Holds no payroll, compensation or career decision.',
      grants: [
        // Leave is decided for the manager's own team only (H-4): the team grants, never the
        // tenant-wide `leave.read` / `leave.approve`, which sit with the HR records officer.
        // Owner, 9 Dec 2026: managers get no correction power over punches; HR corrects.
        ...OTHER_DECISIONS.filter(
          (grant) => grant !== 'work:leave:approve' && grant !== 'work:attendance:correct:approve',
        ),
        ...module_('performance'),
        ...prepares('career'),
        ...named(
          'work:workflow:instance:read',
          'work:attendance:read',
          'work:leave:read-team',
          'work:people:person:read',
        ),
      ],
    }),
    role({
      key: 'work-testing-employee',
      name: 'Munaxa Work - Testing only - employee',
      description:
        'TESTING ONLY. Self-service: their own attendance, leave, payslips, compensation, ' +
        'documents, learning, career and performance records, their own requests, and their ' +
        'profile and preferences. No grant over anybody else.',
      grants: [
        ...own(),
        ...named(
          'work:identity:invitation:accept',
          'work:identity:profile:read',
          'work:identity:preference:read',
          'work:identity:preference:manage',
          'work:performance:feedback:give',
          'work:workflow:approval:read-own',
        ),
      ],
    }),
  ];

  /**
   * The production roles (C-3): what a customer's people are actually given.
   *
   * Designed for jobs rather than for reaching screens, and for a server-side grant transport: the
   * access token no longer carries Work grants (ADR-0009 in this repository, MW-012), so a role is
   * sized by what the job needs, not by a cookie. Each role holds the cross-module reads its job
   * cannot be done without (an HR officer places staff in departments, so reads the organisation),
   * names every grant (no wildcard), and keeps the payroll and compensation decisions apart from
   * their preparation. People combine roles: a manager who is also an employee holds both
   * `work-manager` and `work-employee`.
   *
   * `work-org-admin`, `work-hr-admin`, `work-hr-officer`, `work-payroll-admin`,
   * `work-payroll-approver` and `work-salary-viewer` reach national identifiers, pay, payroll,
   * documents or member
   * administration, which Work refuses without a second factor (H-5); they are Identity's default
   * `MFA_PRIVILEGED_ROLES` (`packages/config/src/work-roles.ts`), so sign-in asks for the factor.
   */
  // The company doctor's step stays with the company doctor: it reads the employee's own note on
  // sick leave, so neither HR role holds it.
  const leaveTenantWide = module_('leave').filter(
    (grant) => !grant.endsWith('-team') && !grant.endsWith('-own') && !grant.endsWith('-medical'),
  );
  const LEAVE_SETUP = ['work:leave:policy:manage', 'work:leave:policy:publish'];
  const production = [
    role({
      key: 'work-org-admin',
      name: 'Munaxa Work - organisation administrator',
      description:
        'Runs the company in Munaxa Work: organisation structure and settings, who may sign in ' +
        '(members, invitations, portals, delegations, employment links), which Work roles each ' +
        'member holds, and workflow configuration. Reads people and employments to link members to ' +
        'them. Sets up leave types and their rules (changing them included) with the HR ' +
        'administrator, without reading anybody’s leave. Writes company announcements. Holds no ' +
        'other HR, leave or payroll work. Requires two-step verification.',
      grants: [
        ...module_('organization'),
        ...module_('identity'),
        ...prepares('workflow'),
        ...named(
          'work:workflow:instance:read',
          'work:people:person:read',
          'work:employment:employment:read',
          'work:employment:assignment:read',
          // Owner decision, 6 Dec 2026: leave types and rules are set up and changed only by the
          // organisation admin and the HR manager (work-hr-admin).
          ...LEAVE_SETUP,
          // Owner, 8 Dec 2026: company announcements, written by HR or the admin.
          'work:announcements:announcement:manage',
        ),
      ],
    }),
    role({
      key: 'work-hr-admin',
      name: 'Munaxa Work - HR administrator',
      description:
        'Owns the HR records: people (including identifiers), employments and contracts, ' +
        'employee relations, documents, letters, onboarding, recruitment, leave and attendance ' +
        'administration and approval, learning, assets and career decisions, and gives new hires ' +
        'their employee login, and names an approver’s stand-in for the days they are away. ' +
        'Sets the company weekend and public holidays that leave is counted against. ' +
        'Records loans and salary advances with their monthly instalments, which payroll deducts. ' +
        'Writes company announcements for the app and website, without seeing who read them. ' +
        'Reads the organisation, compensation and performance, and reads ' +
        'payroll runs and their results (pay, deductions, social security, payslips) without ' +
        'preparing, approving or paying any of it. Sees compensation, payroll, loans, salary ' +
        'letters and offers only when also given the salary viewer role. Requires two-step verification.',
      grants: [
        ...module_('people'),
        ...module_('employment'),
        ...module_('relations'),
        ...module_('document'),
        ...module_('letter'),
        ...module_('onboarding'),
        ...module_('recruitment'),
        ...leaveTenantWide,
        ...module_('attendance').filter((grant) => !grant.endsWith('-own')),
        ...module_('learning'),
        ...module_('assets'),
        // Owner, 8 Dec 2026: HR records loans and advances with their instalments; payroll deducts.
        ...module_('loans').filter((grant) => !grant.endsWith('-own')),
        // Owner, 8 Dec 2026: HR writes announcements (no read count) for the app and website.
        ...module_('announcements').filter((grant) => !grant.endsWith('-own')),
        ...reads('organization'),
        ...reads('career'),
        ...reads('performance'),
        ...CAREER_DECISIONS,
        ...named(
          'work:compensation:read',
          // Walkthrough F23 (2 Dec 2026): the HR manager sees payroll runs and their results.
          // Reads only, so no pay decision and no preparation sits with HR.
          'work:payroll:read',
          'work:payroll:read-result',
          'work:identity:membership:read',
          // Walkthrough F5: gives a new hire a login (Identity holds this to `work-employee`).
          'work:identity:employee-login:manage',
          'work:identity:employment-link:read',
          'work:identity:employment-link:manage',
          // Owner decision, 6 Dec 2026: HR or the admin name an approver's stand-in and the dates.
          // Stand-ins only: not `delegation:manage`, which could make anybody act for any approver.
          'work:identity:approval-cover:manage',
          // Owner ask, 7 Dec 2026: the HR manager sets the company weekend (the working week leave
          // is counted against). The calendar only; the rest of the organisation stays read-only.
          'work:organization:calendar:manage',
          'work:workflow:instance:read',
          'work:workflow:approval:read-own',
          'work:workflow:approval:decide',
          'work:performance:review:read-all',
        ),
      ],
    }),
    role({
      key: 'work-hr-officer',
      name: 'Munaxa Work - HR officer',
      description:
        'Keeps the HR records day to day: people (including identifiers), employments, contracts ' +
        'and placements, documents, letters, onboarding tasks, and raising leave and attendance ' +
        'records, and gives new hires their employee login. Reads the organisation structure so ' +
        'staff can be placed in departments and positions. Approves leave at the HR step, after ' +
        'checking the balance, overtime and reimbursement claims at the HR step, and ' +
        'employees’ requests to fix a missed punch (never their own), and approves nothing ' +
        'else. Cannot import, export, merge or end ' +
        'employments, and gives no role but the employee role. Requires two-step verification.',
      grants: [
        ...module_('people').filter(
          (grant) =>
            !['work:people:export', 'work:people:import', 'work:people:person:merge'].includes(
              grant,
            ),
        ),
        ...prepares('employment').filter(
          (grant) =>
            ![
              'work:employment:export',
              'work:employment:import',
              'work:employment:employment:end',
            ].includes(grant),
        ),
        // Owner decision, 6 Dec 2026: leave types and rules are not the HR officer's.
        ...prepares('leave').filter(
          (grant) => leaveTenantWide.includes(grant) && !LEAVE_SETUP.includes(grant),
        ),
        // Owner decision, 2 Dec 2026: leave goes to the direct manager, then the HR officer, who
        // checks the balance. On a rule with ordered steps this decides the HR step only.
        ...named('work:leave:approve'),
        // Owner, 10 Dec 2026: employees ask HR to fix a missed punch, and HR decides. Work refuses
        // a decision by the person who asked and any decision on the decider's own day.
        ...named('work:attendance:correct:approve'),
        ...prepares('attendance').filter((grant) => !grant.endsWith('-own')),
        ...prepares('onboarding'),
        ...prepares('letter').filter((grant) => grant !== 'work:letter:include-salary'),
        ...reads('organization'),
        ...named(
          'work:document:read',
          'work:document:manage',
          'work:document:download',
          'work:document:type:read',
          'work:document:verify',
          'work:identity:membership:read',
          // Walkthrough F5: gives a new hire a login (Identity holds this to `work-employee`).
          'work:identity:employee-login:manage',
          'work:identity:employment-link:read',
        ),
      ].filter((grant) => !/:(export|import)$/.test(grant)),
    }),
    role({
      key: 'work-payroll-admin',
      name: 'Munaxa Work - payroll administrator',
      description:
        'Prepares pay: payroll configuration, calculation, adjustments and accounting output, and ' +
        'compensation administration, with the people, employment, organisation, leave and ' +
        'attendance reads that pay is calculated from. Cannot approve, finalize, release payment ' +
        'for or reverse a payroll, or approve a compensation change. Needs the salary viewer ' +
        'role beside it to open any pay screen. Requires two-step verification.',
      grants: [
        ...prepares('payroll'),
        ...prepares('compensation'),
        ...named(
          'work:people:person:read',
          'work:employment:employment:read',
          'work:employment:contract:read',
          'work:employment:assignment:read',
          'work:organization:legal-entity:read',
          'work:organization:cost-center:read',
          'work:organization:unit:read',
          'work:attendance:read',
          'work:leave:balance:read',
          // The loans payroll deducts, to answer an employee's question about a deduction.
          'work:loans:loan:read',
        ),
      ],
    }),
    role({
      key: 'work-payroll-approver',
      name: 'Munaxa Work - payroll approver',
      description:
        'Approves, finalizes, releases payment for and reverses payroll runs, and approves ' +
        'compensation changes, with the reads those decisions need. Prepares nothing. Needs the ' +
        'salary viewer role beside it to open any pay screen. Requires two-step verification.',
      grants: [
        ...PAYROLL_DECISIONS,
        ...named(
          'work:payroll:read',
          'work:payroll:read-result',
          'work:compensation:read',
          'work:people:person:read',
          'work:employment:employment:read',
        ),
      ],
    }),
    role({
      key: 'work-salary-viewer',
      name: 'Munaxa Work - salary viewer',
      description:
        'The only way to see salaries in Munaxa Work (owner decision, 3 Dec 2026). Without this ' +
        'role nobody, an HR administrator or payroll role included, sees compensation, payroll ' +
        'runs, payslips of others, salary letters or job offers. On its own it opens nothing: ' +
        'it lets the person use the pay permissions their other roles give them. Every employee ' +
        'still sees their own payslip without it. Requires two-step verification.',
      grants: named(SALARY_VIEW),
    }),
    role({
      key: 'work-manager',
      name: 'Munaxa Work - manager',
      description:
        'For a line manager, over their own team only: reads and approves the team’s leave, reads ' +
        'the team’s performance reviews, goals, feedback, learning assignments and career plans, ' +
        'gives feedback, and decides approvals addressed to them. No organisation-wide read. ' +
        'Combine with work-employee for the manager’s own records.',
      grants: named(
        'work:leave:read-team',
        'work:leave:approve-team',
        'work:performance:review:read-team',
        'work:performance:goal:read-team',
        'work:performance:feedback:read-team',
        'work:performance:feedback:give',
        'work:learning:assignment:read-team',
        'work:career:plan:read-team',
        'work:workflow:approval:read-own',
        'work:workflow:approval:decide',
      ),
    }),
    role({
      key: 'work-company-doctor',
      name: 'Munaxa Work - company doctor',
      description:
        'For the company doctor: sees the sick leave requests waiting on the doctor’s step, with ' +
        'the employee’s note, and approves or rejects that step. Sees nothing else of anybody’s ' +
        'leave or records. Combine with work-employee for the doctor’s own records. Requires ' +
        'two-step verification.',
      grants: named('work:leave:approve-medical'),
    }),
    role({
      key: 'work-employee',
      name: 'Munaxa Work - employee',
      description:
        'Self-service over the person’s own records only: their leave, attendance, payslips, ' +
        'compensation, documents, learning, career and performance, their own requests, and their ' +
        'profile and preferences, and reads the company announcements meant for them. No grant ' +
        'over anybody else.',
      grants: [
        ...own(),
        ...named(
          'work:identity:invitation:accept',
          'work:identity:profile:read',
          'work:identity:preference:read',
          'work:identity:preference:manage',
          // Owner, 10 Dec 2026: employees ask HR to fix a missed punch on their own day only
          // (work:attendance:correct:request-own, through own()); never the open request.
          'work:performance:feedback:give',
        ),
      ],
    }),
  ];

  /**
   * Extra permissions beside a person's roles (owner, 13 Dec 2026: "if I want to add more
   * permissions I can add beside their role"). Each is a small role for one task, given and taken
   * like any other role, so every rule still applies: nobody approves what they prepared, and pay
   * needs the salary viewer role. None reaches a grant Work refuses without a second factor, so none
   * asks for two-step sign-in. They name the reads their task cannot be done without, and nothing
   * more.
   */
  const extras = [
    role({
      key: 'work-extra-letters',
      name: 'Munaxa Work - extra: issue letters',
      description:
        'Beside the person’s roles: asks for and issues letters for employees from the ' +
        'company’s letter types, and reads issued letters. Cannot approve a letter, change ' +
        'letter types or put a salary in a letter.',
      grants: named(
        'work:letter:read',
        'work:letter:request',
        'work:letter:issue',
        'work:letter:template:read',
        'work:people:person:read',
        'work:employment:employment:read',
      ),
    }),
    role({
      key: 'work-extra-assets',
      name: 'Munaxa Work - extra: hand over assets',
      description:
        'Beside the person’s roles: sees the company’s items and who holds them, hands an ' +
        'item to an employee and records its return. Cannot add, retire or change items or kinds.',
      grants: named(
        'work:assets:asset:read',
        'work:assets:category:read',
        'work:assets:custody:read',
        'work:assets:custody:assign',
        'work:assets:custody:return',
        'work:people:person:read',
        'work:employment:employment:read',
      ),
    }),
    role({
      key: 'work-extra-announcements',
      name: 'Munaxa Work - extra: write announcements',
      description:
        'Beside the person’s roles: writes, plans and sends company announcements for the app ' +
        'and the employee website. Sees no read count.',
      grants: named('work:announcements:announcement:manage'),
    }),
    role({
      key: 'work-extra-punch-fixes',
      name: 'Munaxa Work - extra: approve punch fixes',
      description:
        'Beside the person’s roles: reads attendance and approves or rejects employees’ ' +
        'requests to fix a missed punch. Work refuses a decision on the person’s own day.',
      grants: named(
        'work:attendance:read',
        'work:attendance:correct:approve',
        'work:people:person:read',
        'work:employment:employment:read',
      ),
    }),
  ];
  production.push(...extras);

  for (const { key, grants } of [...staging, ...testing, ...production]) {
    for (const grant of grants) {
      if (!declared.has(grant))
        throw new Error(`Role ${key} names ${grant}, which Work does not declare.`);
    }
  }

  return { staging, testing, production };
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { staging, testing, production } = workRoles();
  const roles = process.argv.includes('--testing-personas')
    ? testing
    : process.argv.includes('--production')
      ? production
      : [...staging, ...testing, ...production];
  process.stdout.write(`${JSON.stringify(roles, null, 2)}\n`);
}
