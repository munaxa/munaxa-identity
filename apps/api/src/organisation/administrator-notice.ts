import { toCorrelationId, type UserId } from '@munaxa/types';

import type { SecurityStack } from '../platform/security.js';
import type { PrismaService } from '../persistence/prisma.service.js';
import type { Administrator } from './organisation-roles.service.js';

/**
 * ADR-0016, owner decisions of 2 Dec 2026 ("Email admins on every HR login", "HR gives the code,
 * admins emailed"): when somebody who does not administer the product (an HR officer holding only
 * the employee-login grant) gives a login or a setup code, every active administrator of the
 * product in the organisation is emailed who gave it, to which address or number, and for which
 * job. An HR officer can put an address on a person's HR record and then give the login to it
 * (security review R-1); the administrators hear of it each time, and can withdraw the login.
 *
 * An administrator acting themselves is not reported: they are the people who would be told.
 * Best effort and never throws: the login or code has been given either way, and the chained audit
 * trail records it with its actor whatever happens here.
 */
export interface AdministratorNotice {
  readonly action: 'login' | 'setup-code';
  /** The login's address, or its employee number, with its name when it has one. */
  readonly login: string;
  /** The job the product gave it for (Work: the employment number), when it said. */
  readonly job?: string | undefined;
}

/** Active accounts holding, through any unscoped role in force, the product's administration grant. */
export const administratorsOf = async (
  security: SecurityStack,
  prisma: PrismaService,
  admin: Administrator,
): Promise<readonly UserId[]> => {
  const grant = admin.product.administrationGrant;
  const administering = (await security.roles.listRoles(admin.tenantId))
    .filter((role) => role.permissions.includes(grant))
    .map((role) => role.id);
  if (administering.length === 0) return [];
  const holders = await prisma.withTenant(admin.tenantId, (tx) =>
    tx.identityRoleAssignment.findMany({
      where: {
        tenantId: admin.tenantId,
        scope: '',
        role: { key: { in: administering } },
        account: { status: 'active' },
        OR: [{ expiresAt: null }, { expiresAt: { gt: new Date() } }],
      },
      select: { accountId: true },
    }),
  );
  const ids = new Set(holders.map((holder) => holder.accountId as UserId));
  ids.delete(admin.userId);
  return [...ids];
};

/** How a login is named in the notice: "Name <address or number>", or the address or number. */
export const loginLabel = (identity: string, displayName: string | undefined | null): string =>
  displayName === undefined || displayName === null || displayName === ''
    ? identity
    : `${displayName} <${identity}>`;

export const tellAdministrators = async (
  security: SecurityStack,
  prisma: PrismaService,
  admin: Administrator,
  notice: AdministratorNotice,
): Promise<void> => {
  if (admin.scope === 'administer') return;
  const correlationId = toCorrelationId(admin.correlationId);
  try {
    const caller = await prisma.withTenant(admin.tenantId, (tx) =>
      tx.identityAccount.findFirst({
        where: { tenantId: admin.tenantId, id: admin.userId },
        select: { displayName: true },
      }),
    );
    const record = await security.directory.findById(admin.tenantId, admin.userId);
    const by = loginLabel(record?.identifier ?? admin.userId, caller?.displayName);
    const administrators = await administratorsOf(security, prisma, admin);
    const told = await security.recovery.notifyAdministrators(
      admin.tenantId,
      administrators,
      { ...notice, by },
      correlationId,
    );
    // Fewer told than there are administrators is an alert (re-review N-1): the notice is the guard.
    const short = told < administrators.length || administrators.length === 0;
    (short ? process.stderr : process.stdout).write(
      `${JSON.stringify({
        level: short ? 'warn' : 'info',
        ...(short ? { alert: true } : {}),
        event: 'organisation.employee_login.administrators_told',
        action: notice.action,
        tenantId: admin.tenantId,
        product: admin.product.key,
        administrators: administrators.length,
        told,
        correlationId: admin.correlationId,
      })}\n`,
    );
  } catch (error) {
    process.stderr.write(
      `${JSON.stringify({
        level: 'warn',
        event: 'organisation.employee_login.administrator_notice_failed',
        action: notice.action,
        tenantId: admin.tenantId,
        error: (error as Error).name,
        correlationId: admin.correlationId,
      })}\n`,
    );
  }
};
