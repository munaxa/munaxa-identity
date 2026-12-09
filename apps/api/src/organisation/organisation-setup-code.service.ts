import { Inject, Injectable } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import { cacheKey, toCorrelationId, type UserId } from '@munaxa/types';

import { SECURITY_STACK } from '../tokens.js';
import type { SecurityStack } from '../platform/security.js';
import { PrismaService } from '../persistence/prisma.service.js';
import { isWithoutEmail } from '../account/employee-numbers.js';

import {
  OrganisationRolesService,
  type Administrator,
  type RolesOutcome,
  type RolesRefusal,
} from './organisation-roles.service.js';
import { OrganisationTwoStepService } from './organisation-two-step.service.js';
import { loginLabel, tellAdministrators } from './administrator-notice.js';

/**
 * A setup code for a member with no email address (ADR-0015, owner decision 2 Dec 2026): their
 * organisation's administrator asks for it in the product, hands it to the person, and the person
 * types it with their organisation and employee number to choose their own password, for the first
 * time or after forgetting it. The administrator never chooses, sees or knows the password.
 *
 *     POST …/products/:product/accounts/:accountId/setup-code
 *     → 200 { accountId, code, expiresAt, organisation, employeeNumber }
 *
 * **Who may ask** is the two-step reset's administrator: the product's credential, the
 * administrator's own token and the administration grant held now. Or, with the same token, an
 * employee-login caller (ADR-0016: the HR officer) for a login that holds the product's employee
 * role and nothing else; every code they give is emailed to the organisation's administrators
 * (owner decision of 2 Dec 2026).
 *
 * **No second sign-in for each code** (owner decision, 9 Dec 2026: "do not ask the admin to sign in
 * a second time"). A session that signed in with its second factor gives codes without confirming
 * again. A session that signed in with a password alone confirms once (`MFA_REAUTH_WINDOW`, the
 * sign-in itself counting when it is that recent), and that confirmation covers every code it
 * gives within the window instead of being spent by one. What still bounds a code: only
 * employee-only logins with no email, never one's own or a privileged one, the daily allowance,
 * the chained audit trail and the email to every administrator.
 *
 * **For whom:**
 *
 * - only a login of their own organisation with **no email address** (`ACCOUNT_HAS_EMAIL`
 *   otherwise: a person with an address resets by email, with nobody in between), active, and made
 *   through this product (`ACCOUNT_NOT_FOUND` otherwise: one product's administrator cannot reset a
 *   sign-in another product gave);
 * - never their own (`SELF_ASSIGNMENT`);
 * - never an administrator or a holder of a privileged role, or anyone who lost a role in the last
 *   30 days (`PRIVILEGED_ACCOUNT`): a code is a password reset, and one administrator alone must not
 *   be able to take over another's sign-in. Munaxa staff help those people (`operator-cli`).
 *
 * **Limits:** `SETUP_CODES_PER_DAY` per organisation per UTC day. The code itself: eight digits,
 * 72 hours, five wrong answers, one live code per person (`PasswordRecovery.issueSetupCode`).
 * Every request and refusal is in the chained audit trail.
 */

/** At most this many setup codes per organisation per UTC day: a busy onboarding day. */
export const SETUP_CODES_PER_DAY = 100;

const ACCOUNT_ID = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * Counts one setup code against the organisation's UTC day, whichever product asked (the
 * organisation API or a product's client, `OidcSetupCodeService`); the count after this one.
 */
export const countSetupCode = async (
  security: SecurityStack,
  tenantId: string,
): Promise<number> => {
  const day = new Date().toISOString().slice(0, 10);
  return security.cache.increment(
    cacheKey('organisation', 'setup-codes', `${tenantId}:${day}`),
    1,
    {
      ttl: 26 * 60 * 60 * 1_000,
    },
  );
};

/** Who made an account through a product: only that product may give it a setup code. */
export const madeBy = (createdBy: string | null, prefix: string): boolean =>
  createdBy !== null && createdBy.startsWith(prefix);

/** Made by exactly this OIDC client (`school` must not match `school-mobile`: review L-7). */
export const madeByClient = (createdBy: string | null, clientId: string): boolean =>
  createdBy === `oidc-client:${clientId}`;

export interface SetupCodeAnswer {
  readonly accountId: string;
  /** Eight digits, shown once to the administrator; never stored, logged or shown again. */
  readonly code: string;
  readonly expiresAt: string;
  /** What the person types with the code: their organisation and their employee number. */
  readonly organisation: string;
  readonly employeeNumber: string;
}

const refuse = <T>(refusal: RolesRefusal): RolesOutcome<T> => ({ ok: false, refusal });

/**
 * Whether the employee has set a password of their own since the login was made: the same
 * one-minute rule `unusedInvitation` applies to invitations.
 */
const inUse = (row: {
  readonly createdAt: Date;
  readonly passwordUpdatedAt: Date | null;
}): boolean =>
  row.passwordUpdatedAt !== null &&
  row.passwordUpdatedAt.getTime() > row.createdAt.getTime() + 60_000;

@Injectable()
export class OrganisationSetupCodeService {
  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(PrismaService) private readonly prisma: PrismaService,
    private readonly roles: OrganisationRolesService,
    private readonly twoStep: OrganisationTwoStepService,
  ) {}

  public async issue(
    admin: Administrator,
    accountId: string,
  ): Promise<RolesOutcome<SetupCodeAnswer>> {
    if (!ACCOUNT_ID.test(accountId)) return refuse('invalid-request');
    if (this.security.recovery.availability !== 'available') {
      return this.refused(admin, 'setup-code-unavailable', accountId);
    }
    if (accountId === admin.userId) return this.refused(admin, 'self-assignment', accountId);
    if (!(await this.confirmed(admin))) {
      return this.refused(admin, 'reauthentication-required', accountId);
    }

    const userId = accountId as UserId;
    const row = await this.prisma.withTenant(admin.tenantId, (tx) =>
      tx.identityAccount.findFirst({
        where: { tenantId: admin.tenantId, id: userId },
        select: {
          identifier: true,
          employeeNumber: true,
          status: true,
          passwordHash: true,
          createdBy: true,
          displayName: true,
          createdAt: true,
          passwordUpdatedAt: true,
        },
      }),
    );
    if (row === null) return this.refused(admin, 'account-not-found', accountId);
    if (row.status !== 'active' || row.passwordHash === null) {
      return this.refused(admin, 'account-disabled', accountId);
    }
    if (!isWithoutEmail(row.identifier) || row.employeeNumber === null) {
      return this.refused(admin, 'has-email', accountId);
    }
    // Only a login this product made: another product's staff are that product's to help.
    if (!madeBy(row.createdBy, `organisation-api:${admin.product.key}:`)) {
      return this.refused(admin, 'account-not-found', accountId);
    }
    if (!(await this.mayGive(admin, userId))) return this.refused(admin, 'forbidden', accountId);
    // Owner decision of 3 Dec 2026: a login someone already signs in with is an administrator's to
    // reset. A setup code from HR would let HR sign in as that employee and read their own pay.
    if (admin.scope !== 'administer' && inUse(row)) {
      return this.refused(admin, 'account-in-use', accountId);
    }
    if (await this.twoStep.privileged(admin.tenantId, userId)) {
      return this.refused(admin, 'privileged-account', accountId);
    }
    if (!(await this.withinDailyAllowance(admin))) {
      return this.refused(admin, 'setup-code-limit', accountId);
    }
    const organisation = await this.prisma.identityTenant.findUnique({
      where: { id: admin.tenantId },
      select: { key: true },
    });
    if (organisation === null) return this.refused(admin, 'account-not-found', accountId);
    const issued = await this.security.recovery.issueSetupCode({
      tenantId: admin.tenantId,
      userId,
      organisation: organisation.key,
      employeeNumber: row.employeeNumber,
    });
    if (issued === undefined) return this.refused(admin, 'setup-code-unavailable', accountId);
    await this.security.audit.write(
      anonymousAuditEvent(admin.tenantId, toCorrelationId(admin.correlationId), {
        name: 'config.changed',
        outcome: 'success',
        actor: { kind: 'user', id: admin.userId },
        target: { type: 'account', id: userId },
        payload: {
          change: 'account.setup-code.issued',
          product: admin.product.key,
          via: 'organisation-api',
          expiresAt: new Date(issued.expiresAt).toISOString(),
        },
      }),
    );
    // ADR-0016, owner decision of 2 Dec 2026 ("HR gives the code, admins emailed").
    await tellAdministrators(this.security, this.prisma, admin, {
      action: 'setup-code',
      login: loginLabel(row.employeeNumber, row.displayName),
    });
    return {
      ok: true,
      value: {
        accountId,
        code: issued.code,
        expiresAt: new Date(issued.expiresAt).toISOString(),
        organisation: organisation.key,
        employeeNumber: row.employeeNumber,
      },
    };
  }

  /**
   * An administrator, for any login this check reaches; an employee-login caller (ADR-0016, owner
   * decision of 2 Dec 2026), only for a login holding the product's employee role and nothing else,
   * and the administrators are emailed. Both read fresh.
   */
  private async mayGive(admin: Administrator, userId: UserId): Promise<boolean> {
    const grants = await this.security.productGrants.current(admin.tenantId, admin.userId);
    if (admin.scope === 'administer') return grants.includes(admin.product.administrationGrant);
    if (!grants.includes(admin.product.employeeLoginGrant)) return false;
    return this.roles.withinScope(admin, userId, { holdsEmployeeRole: true });
  }

  /**
   * A session that used its second factor, or one that confirmed (or signed in) within the window.
   * Not spent by the code: the owner asked that an administrator is not made to sign in again.
   */
  private async confirmed(admin: Administrator): Promise<boolean> {
    if (admin.mfaSatisfied === true) return true;
    const at = await this.security.reauthentication.confirmedAt(
      admin.tenantId,
      admin.sessionId,
      admin.sessionCreatedAt,
    );
    return at !== undefined;
  }

  /** Counts this code against the organisation's day; false once spent. */
  private async withinDailyAllowance(admin: Administrator): Promise<boolean> {
    const used = await countSetupCode(this.security, admin.tenantId);
    if (used === SETUP_CODES_PER_DAY + 1) {
      process.stderr.write(
        `${JSON.stringify({
          level: 'warn',
          event: 'organisation.setup_code_limit_reached',
          alert: true,
          tenantId: admin.tenantId,
          product: admin.product.key,
          correlationId: admin.correlationId,
        })}\n`,
      );
    }
    return used <= SETUP_CODES_PER_DAY;
  }

  private async refused<T>(
    admin: Administrator,
    refusal: RolesRefusal,
    accountId: string,
  ): Promise<RolesOutcome<T>> {
    await this.roles.recordRefusal(
      admin.tenantId,
      admin.userId,
      admin.correlationId,
      admin.product,
      refusal,
      { change: 'account.setup-code', account: ACCOUNT_ID.test(accountId) ? accountId : '-' },
    );
    return refuse(refusal);
  }
}
