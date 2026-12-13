import { Inject, Injectable } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId, type UserId } from '@munaxa/types';

import { SECURITY_STACK } from '../tokens.js';
import type { SecurityStack } from '../platform/security.js';
import { PrismaService } from '../persistence/prisma.service.js';

import {
  OrganisationRolesService,
  type Administrator,
  type RolesOutcome,
  type RolesRefusal,
} from './organisation-roles.service.js';
import { madeBy } from './organisation-setup-code.service.js';
import { privilegedAccount } from './organisation-two-step.service.js';

/**
 * Stop a person signing in to this organisation, and end every sign-in they have here now; or let
 * them in again (owner decision, 13 Dec 2026: "HR can sign a leaver out of the Work app"). Phones
 * stay signed in until Sign out, so without this a person who left kept their access for years.
 *
 *     POST   …/products/:product/accounts/:accountId/sign-in-block   → 200 { accountId, blocked: true, sessionsEnded }
 *     DELETE …/products/:product/accounts/:accountId/sign-in-block   → 200 { accountId, blocked: false }
 *
 * **Who may:** the setup code's callers. The product's administrator, for any login this product
 * made; or an employee-login caller (ADR-0016: HR), only for a login holding the product's employee
 * role and nothing else. A session that used its second factor, or one confirmed within
 * `MFA_REAUTH_WINDOW`.
 *
 * **For whom:** a login of this organisation made through this product; never the caller's own
 * (`SELF_ASSIGNMENT`); never an administrator, a privileged role holder or anyone who lost one in
 * the last 30 days (`PRIVILEGED_ACCOUNT`: Munaxa staff help with those); never a credential another
 * organisation also uses (`ACCOUNT_ELSEWHERE`: blocking it here would lock the person out of their
 * other employer too). A linked membership (ADR-0010) is blocked in this organisation only.
 *
 * **What blocking does:** the account here is disabled (`AccountLockdown.disable`: status, token
 * version, every session and refresh token, audited), and every outstanding reset link or setup
 * code stops working. Work's API refuses the access tokens already out at their next session check.
 * Unblocking is allowed only for an account this route blocked (`updatedBy`), so it can never undo
 * a block Munaxa staff made. The person signs in again with the password they had.
 */
export const BLOCKED_BY = 'organisation-block:';

const ACCOUNT_ID = /^[A-Za-z0-9_-]{1,64}$/;

export interface SignInBlockAnswer {
  readonly accountId: string;
  readonly blocked: boolean;
  readonly sessionsEnded?: number;
}

const refuse = <T>(refusal: RolesRefusal): RolesOutcome<T> => ({ ok: false, refusal });

@Injectable()
export class OrganisationSignInBlockService {
  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(PrismaService) private readonly prisma: PrismaService,
    private readonly roles: OrganisationRolesService,
  ) {}

  public async block(
    admin: Administrator,
    accountId: string,
  ): Promise<RolesOutcome<SignInBlockAnswer>> {
    const checked = await this.check(admin, accountId, 'block');
    if (!checked.ok) return checked;
    const { userId, status } = checked.value;
    if (status === 'disabled') return { ok: true, value: { accountId, blocked: true } };
    if (status !== 'active') return this.refused(admin, 'account-disabled', accountId, 'block');
    if (await this.usedElsewhere(admin, userId)) {
      return this.refused(admin, 'account-elsewhere', accountId, 'block');
    }
    const outcome = await this.security.lockdown.disable(admin.tenantId, userId, {
      kind: 'user',
      id: admin.userId,
    });
    await this.prisma.withTenant(admin.tenantId, (tx) =>
      tx.identityAccount.updateMany({
        where: { tenantId: admin.tenantId, id: userId, status: 'disabled' },
        data: { updatedBy: `${BLOCKED_BY}${admin.product.key}:${admin.userId}` },
      }),
    );
    await this.security.recovery.revokeOutstanding(admin.tenantId, userId).catch(() => 0);
    await this.record(admin, userId, 'account.sign-in.blocked');
    return { ok: true, value: { accountId, blocked: true, sessionsEnded: outcome.sessions } };
  }

  public async unblock(
    admin: Administrator,
    accountId: string,
  ): Promise<RolesOutcome<SignInBlockAnswer>> {
    const checked = await this.check(admin, accountId, 'unblock');
    if (!checked.ok) return checked;
    const { userId, status, updatedBy } = checked.value;
    if (status === 'active') return { ok: true, value: { accountId, blocked: false } };
    // Only a block made here: a block Munaxa staff made (operator-cli) is theirs to lift.
    if (status !== 'disabled' || updatedBy === null || !updatedBy.startsWith(BLOCKED_BY)) {
      return this.refused(admin, 'account-disabled', accountId, 'unblock');
    }
    await this.prisma.withTenant(admin.tenantId, (tx) =>
      tx.identityAccount.updateMany({
        where: { tenantId: admin.tenantId, id: userId, status: 'disabled' },
        data: { status: 'active', disabledAt: null, updatedBy: `organisation-api:${admin.userId}` },
      }),
    );
    await this.record(admin, userId, 'account.sign-in.unblocked');
    return { ok: true, value: { accountId, blocked: false } };
  }

  /** Every rule both directions share, read fresh. */
  private async check(
    admin: Administrator,
    accountId: string,
    action: string,
  ): Promise<
    RolesOutcome<{
      readonly userId: UserId;
      readonly status: string;
      readonly updatedBy: string | null;
    }>
  > {
    if (!ACCOUNT_ID.test(accountId)) return refuse('invalid-request');
    if (accountId === admin.userId) {
      return this.refused(admin, 'self-assignment', accountId, action);
    }
    if (!(await this.confirmed(admin))) {
      return this.refused(admin, 'reauthentication-required', accountId, action);
    }
    const userId = accountId as UserId;
    const row = await this.prisma.withTenant(admin.tenantId, (tx) =>
      tx.identityAccount.findFirst({
        where: { tenantId: admin.tenantId, id: userId },
        select: { status: true, createdBy: true, updatedBy: true },
      }),
    );
    // Only a login this product made: another product's people are that product's to manage.
    if (row === null || !madeBy(row.createdBy, `organisation-api:${admin.product.key}:`)) {
      return this.refused(admin, 'account-not-found', accountId, action);
    }
    if (!(await this.mayManage(admin, userId))) {
      return this.refused(admin, 'forbidden', accountId, action);
    }
    if (await privilegedAccount(this.security, this.prisma, admin.tenantId, userId)) {
      return this.refused(admin, 'privileged-account', accountId, action);
    }
    return { ok: true, value: { userId, status: row.status, updatedBy: row.updatedBy } };
  }

  /** An administrator; HR only for an employee-only login (as for setup codes). Read fresh. */
  private async mayManage(admin: Administrator, userId: UserId): Promise<boolean> {
    const grants = await this.security.productGrants.current(admin.tenantId, admin.userId);
    if (admin.scope === 'administer') return grants.includes(admin.product.administrationGrant);
    if (!grants.includes(admin.product.employeeLoginGrant)) return false;
    return this.roles.withinScope(admin, userId, { holdsEmployeeRole: true });
  }

  /**
   * Whether this account is the home credential of a membership in another organisation: blocking
   * it would end the person's sign-in there too. A linked membership here is this organisation's
   * own row, so blocking it changes nothing elsewhere.
   */
  private async usedElsewhere(admin: Administrator, userId: UserId): Promise<boolean> {
    const home = await this.security.homes.home(admin.tenantId, userId);
    if (home === undefined) return true;
    if (home.linked) return false;
    const memberships = await this.security.homes.memberships(admin.tenantId, userId);
    return memberships.some((membership) => membership.tenantId !== admin.tenantId);
  }

  private async confirmed(admin: Administrator): Promise<boolean> {
    if (admin.mfaSatisfied === true) return true;
    const at = await this.security.reauthentication.confirmedAt(
      admin.tenantId,
      admin.sessionId,
      admin.sessionCreatedAt,
    );
    return at !== undefined;
  }

  private async record(admin: Administrator, userId: UserId, change: string): Promise<void> {
    await this.security.audit.write(
      anonymousAuditEvent(admin.tenantId, toCorrelationId(admin.correlationId), {
        name: 'config.changed',
        outcome: 'success',
        actor: { kind: 'user', id: admin.userId },
        target: { type: 'account', id: userId },
        payload: { change, product: admin.product.key, via: 'organisation-api' },
      }),
    );
  }

  private async refused<T>(
    admin: Administrator,
    refusal: RolesRefusal,
    accountId: string,
    action: string,
  ): Promise<RolesOutcome<T>> {
    await this.roles.recordRefusal(
      admin.tenantId,
      admin.userId,
      admin.correlationId,
      admin.product,
      refusal,
      {
        change: `account.sign-in.${action}`,
        account: ACCOUNT_ID.test(accountId) ? accountId : '-',
      },
    );
    return refuse(refusal);
  }
}
