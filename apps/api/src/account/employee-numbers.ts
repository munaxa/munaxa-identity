import type { TenantId, UserId } from '@munaxa/types';

import type { PrismaService } from '../persistence/prisma.service.js';

/**
 * Employee numbers: staff sign in with their organisation, the number their employer knows them by
 * and their password (ADR-0015, owner request 2 Dec 2026: "not all workplaces have emails").
 *
 * - **A number belongs to one organisation.** It is only ever looked up inside the organisation the
 *   sign-in names (row-level security), and the same number in two organisations is two people.
 * - **Anything without an `@` is a number, never an address.** Every address has one; no number
 *   may (`EMPLOYEE_NUMBER`). So the sign-in form needs no switch: what was typed says what it is.
 * - **A login with no address** has the identifier `employee:<account id>`, which no address and no
 *   number can ever equal, so it is reachable only through its number (and nothing emails it).
 */

/** What a number may look like: a letter or digit first, then letters, digits, `.`, `_`, `/`, `-`. */
const EMPLOYEE_NUMBER = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/;

/** The identifier prefix of an account with no email address. */
export const WITHOUT_EMAIL_PREFIX = 'employee:';

export interface EmployeeNumber {
  /** As the product sent it, trimmed: shown back to that organisation's administrators. */
  readonly number: string;
  /** Lower-cased: the only form ever matched. */
  readonly normalized: string;
}

/** A number as a product or a person typed it, if it is one. */
export const employeeNumberOf = (raw: unknown): EmployeeNumber | undefined => {
  if (typeof raw !== 'string') return undefined;
  const number = raw.trim();
  if (!EMPLOYEE_NUMBER.test(number)) return undefined;
  return { number, normalized: number.toLowerCase() };
};

/** Whether a sign-in identifier is an email address (and so may be written to). */
export const isAddress = (identifier: string): boolean => identifier.includes('@');

/** Whether an account's identifier is the placeholder of a login with no email address. */
export const isWithoutEmail = (identifier: string): boolean =>
  identifier.trim().toLowerCase().startsWith(WITHOUT_EMAIL_PREFIX);

/** The identifier of a login with no email address. */
export const withoutEmailIdentifier = (accountId: string): string =>
  `${WITHOUT_EMAIL_PREFIX}${accountId.toLowerCase()}`;

/**
 * The identifier sign-in checks the password of, for what the person typed with an organisation.
 *
 * - An address is itself.
 * - A number this organisation has is its account's identifier, so the password, lockout, limits
 *   and two-step that follow are exactly that account's, whichever way the person signed in.
 * - Anything else (a number nobody here has, or a malformed one) becomes `employee-number:<typed>`,
 *   which no account's identifier ever is: Platform's sign-in then spends a real password check on
 *   a hash nobody knows and answers as for a wrong password, and its lockout counts the attempts.
 */
export const signInIdentifier = async (
  prisma: PrismaService,
  tenantId: TenantId,
  typed: string,
): Promise<string> => {
  const trimmed = typed.trim();
  if (isAddress(trimmed)) return trimmed;
  const number = employeeNumberOf(trimmed);
  if (number !== undefined) {
    const row = await prisma.withTenant(tenantId, (tx) =>
      tx.identityAccount.findFirst({
        where: { tenantId, employeeNumberNormalized: number.normalized },
        select: { identifier: true },
      }),
    );
    if (row !== null) return row.identifier;
  }
  return `employee-number:${trimmed.toLowerCase().slice(0, 64)}`;
};

/** The account holding a number in this organisation, if any. */
export const accountWithEmployeeNumber = async (
  prisma: PrismaService,
  tenantId: TenantId,
  number: EmployeeNumber,
): Promise<{ readonly id: UserId; readonly identifier: string } | undefined> => {
  const row = await prisma.withTenant(tenantId, (tx) =>
    tx.identityAccount.findFirst({
      where: { tenantId, employeeNumberNormalized: number.normalized },
      select: { id: true, identifier: true },
    }),
  );
  return row === null ? undefined : { id: row.id as UserId, identifier: row.identifier };
};
