/**
 * What an organisation administrator may not do with a product's roles, whoever they are (Work
 * security review M-3, 29 Nov 2026). Pure functions over role definitions, so the rule is tested
 * on its own and the service only asks.
 */

/**
 * Pay decisions: approving, finalising, paying out or reversing what somebody else prepared. The
 * same list the Work role definitions are built around (`apps/api/scripts/work-roles.mjs`
 * `PAYROLL_DECISIONS`), restated here because the API must not import a script.
 */
export const PAY_DECISIONS: ReadonlySet<string> = new Set([
  'work:payroll:approve',
  'work:payroll:finalize',
  'work:payroll:payment',
  'work:payroll:reverse',
  'work:compensation:approve',
]);

const PAY_MODULE = /^work:(payroll|compensation):/;
/** A read (`:read`, `:read-team`, …) or a grant over the holder's own record prepares nothing. */
const PASSIVE = /:read(-[a-z-]+)?$|-own$/;

/** A grant that prepares pay: in payroll or compensation, not a read, not own, not a decision. */
const preparesPay = (grant: string): boolean =>
  PAY_MODULE.test(grant) && !PASSIVE.test(grant) && !PAY_DECISIONS.has(grant);

/**
 * Whether one person holding all of `grants` could both prepare pay and decide on it: "nobody
 * decides what they prepared". Payroll and compensation are taken together, because compensation
 * changes are what a payroll run pays.
 */
export const breaksSegregationOfDuties = (grants: Iterable<string>): boolean => {
  let decides = false;
  let prepares = false;
  for (const grant of grants) {
    if (PAY_DECISIONS.has(grant)) decides = true;
    else if (preparesPay(grant)) prepares = true;
    if (decides && prepares) return true;
  }
  return false;
};

/** The grants a set of roles confers, by role key. A key with no definition confers nothing. */
export const grantsOfRoles = (
  definitions: readonly { readonly id: string; readonly permissions: readonly string[] }[],
  keys: Iterable<string>,
): Set<string> => {
  const byKey = new Map(definitions.map((role) => [role.id, role.permissions]));
  const grants = new Set<string>();
  for (const key of keys) for (const grant of byKey.get(key) ?? []) grants.add(grant);
  return grants;
};
