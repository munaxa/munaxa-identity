import { Inject, Injectable } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import { cacheKey, toCorrelationId, type TenantId, type UserId } from '@munaxa/types';

import { SECURITY_STACK } from '../tokens.js';
import type { SecurityStack } from '../platform/security.js';
import { PrismaService } from '../persistence/prisma.service.js';

import {
  ADMINISTERED_PRODUCTS,
  OrganisationRolesService,
  type Administrator,
  type RolesOutcome,
  type RolesRefusal,
} from './organisation-roles.service.js';

/**
 * An organisation's own administrator resets the two-step sign-in of a member who lost their phone
 * and their recovery codes (owner request, 1 Dec 2026). Until this only Munaxa staff could, with
 * `operator-cli mfa-reset` (ADR-0006, `docs/runbooks/mfa.md`). Contract:
 * `docs/runbooks/organisation-roles.md`, "Two-step reset".
 *
 *     POST …/products/:product/accounts/:accountId/two-step-reset
 *
 * **What the reset does** is what the operator command does, in one transaction under the
 * organisation's administration lock: the token version is bumped and every session and refresh
 * lineage of the account ends, the factor (active and pending) and every recovery code are removed,
 * and the chained audit record names the administrator. If any of it fails, none of it happened.
 * Then the person's wrong-answer count is cleared (so a lock-out from guessing does not keep them
 * out of setting up again) and the person is emailed at their own address. The password is never
 * touched; at the next sign-in a person the policy covers is admitted only to setting two-step up
 * again.
 *
 * **Who may ask** is the role routes' administrator (`OrganisationRolesService.administrator`): the
 * product's credential, the administrator's own token, the product's administration grant held now,
 * a session that passed a second factor, and on top of that **a fresh confirmation**: a sign-in or
 * `POST /api/auth/reauthenticate` within `MFA_REAUTH_WINDOW` on this session. One confirmation
 * authorises one reset; the marker is spent by it.
 *
 * **Whom they may reset:**
 *
 * - only an account of their own organisation (row-level security; another organisation's id is
 *   "no such account"), active, with a factor to reset;
 * - never their own (`SELF_RESET`): a person who still has their phone or a code changes their own
 *   factor themselves; one who lost both asks another administrator;
 * - never a person who also belongs to another organisation (`ACCOUNT_ELSEWHERE`), or a linked
 *   membership whose credential lives in another organisation (ADR-0010): the factor guards the
 *   other organisation too, so it is that organisation's administrator's, or Munaxa's, to reset;
 * - **an administrator or a holder of a privileged role only with a second administrator**: the
 *   first request is recorded and answers `approval-needed` (202); a *different* administrator
 *   making the same request within 24 hours carries it out. Neither may be the person reset. A
 *   request whose first administrator no longer administers is void, and the second becomes a new
 *   first request. So no single administrator, or a single stolen administrator session, can strip
 *   another administrator's second factor.
 *
 * **Limits:** at most `RESETS_PER_DAY` resets per organisation per UTC day, and an email transport
 * must be configured (the person must be told), or the request is refused before anything changes.
 *
 * Every refusal is audited (`authz.policy.denied`), as for roles.
 */

/** At most this many resets per organisation per UTC day: well above a real day's lost phones. */
export const RESETS_PER_DAY = 20;

/** How long a first administrator's request waits for a second administrator. */
export const APPROVAL_WINDOW_MS = 24 * 60 * 60 * 1_000;

const ACCOUNT_ID = /^[A-Za-z0-9_-]{1,64}$/;

export type TwoStepResetAnswer =
  | {
      readonly accountId: string;
      readonly result: 'reset';
      /** Whether the email to the person left. The reset stands either way. */
      readonly notified: boolean;
      readonly sessionsEnded: number;
      /** For an administrator's reset: the administrator who asked first. */
      readonly requestedBy?: string;
    }
  | {
      readonly accountId: string;
      readonly result: 'approval-needed';
      /** Until when another administrator can approve it. */
      readonly expiresAt: string;
    };

interface PendingRequest {
  readonly by: string;
  readonly at: number;
}

const refuse = <T>(refusal: RolesRefusal): RolesOutcome<T> => ({ ok: false, refusal });
const ok = <T>(value: T): RolesOutcome<T> => ({ ok: true, value });

/** Thrown inside the transaction to roll it back with a refusal; never escapes the service. */
class Refused extends Error {
  public constructor(public readonly refusal: RolesRefusal) {
    super(refusal);
  }
}

type Decision =
  | { readonly kind: 'reset'; readonly sessions: number; readonly requestedBy?: string }
  | { readonly kind: 'pending'; readonly expiresAt: number };

@Injectable()
export class OrganisationTwoStepService {
  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(PrismaService) private readonly prisma: PrismaService,
    private readonly roles: OrganisationRolesService,
  ) {}

  public async reset(
    admin: Administrator,
    accountId: string,
  ): Promise<RolesOutcome<TwoStepResetAnswer>> {
    if (!ACCOUNT_ID.test(accountId)) return refuse('invalid-request');
    const mfa = this.security.mfa;
    if (mfa === undefined || !this.security.recovery.canNotify) {
      return this.refused(admin, 'reset-unavailable', accountId);
    }
    if (accountId === admin.userId) return this.refused(admin, 'self-reset', accountId);
    if (
      !(await this.security.reauthentication.isRecent(
        admin.tenantId,
        admin.sessionId,
        admin.sessionCreatedAt,
      ))
    ) {
      return this.refused(admin, 'reauthentication-required', accountId);
    }

    let decision: Decision;
    try {
      decision = await this.prisma.unitOfWork(admin.tenantId, async () => {
        await this.lock(admin.tenantId);
        // Under the lock, again: an administrator another one just removed administers no more.
        if (!(await this.administers(admin.tenantId, admin.userId, admin))) {
          throw new Refused('forbidden');
        }
        const userId = accountId as UserId;
        const account = await this.security.directory.findById(admin.tenantId, userId);
        if (account === undefined) throw new Refused('account-not-found');
        if (account.status !== 'active') throw new Refused('account-disabled');
        if (await this.belongsElsewhere(admin.tenantId, userId)) {
          throw new Refused('account-elsewhere');
        }
        const enrolled = await mfa
          .verifier(admin.tenantId, userId)
          .isEnrolled(admin.tenantId, userId);
        if (!enrolled) throw new Refused('not-enrolled');

        let requestedBy: string | undefined;
        if (await this.privileged(admin.tenantId, userId)) {
          const pending = await this.pending(admin, userId);
          if (pending === undefined || pending.by === admin.userId) {
            // Asking again does not extend the window. Recorded first: a request nobody can find
            // in the audit trail must not be approvable.
            const at = pending?.at ?? Date.now();
            await this.record(admin, userId, 'two-step-reset.requested', {});
            await this.security.cache.set(
              this.pendingKey(admin.tenantId, userId),
              { by: admin.userId, at } satisfies PendingRequest,
              { ttl: Math.max(1_000, at + APPROVAL_WINDOW_MS - Date.now()) },
            );
            return { kind: 'pending', expiresAt: at + APPROVAL_WINDOW_MS };
          }
          requestedBy = pending.by;
        }

        if (!(await this.withinDailyAllowance(admin))) throw new Refused('reset-limit');

        // The operator command's order and effect (`ops/operator.ts` `mfaReset`), here in one
        // transaction: nothing the account was signed in with survives, then the factor goes.
        const ended = await this.security.lockdown.suspectedCompromise(admin.tenantId, userId, {
          kind: 'user',
          id: admin.userId,
        });
        await mfa.enroller(admin.tenantId, userId).remove(admin.tenantId, userId, 'totp');
        await mfa.verifier(admin.tenantId, userId).remove(admin.tenantId, userId, 'totp');
        await this.security.audit.write(
          anonymousAuditEvent(admin.tenantId, toCorrelationId(admin.correlationId), {
            name: 'auth.mfa.removed',
            outcome: 'success',
            actor: { kind: 'user', id: admin.userId },
            target: { type: 'account', id: userId },
            payload: {
              method: 'totp',
              reason: 'organisation-admin-recovery',
              product: admin.product.key,
              via: 'organisation-api',
              ...(requestedBy === undefined ? {} : { requestedBy, approvedBy: admin.userId }),
            },
          }),
        );
        return {
          kind: 'reset',
          sessions: ended.sessions,
          ...(requestedBy === undefined ? {} : { requestedBy }),
        };
      });
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      return this.refused(admin, error.refusal, accountId);
    }

    if (decision.kind === 'pending') {
      return ok({
        accountId,
        result: 'approval-needed',
        expiresAt: new Date(decision.expiresAt).toISOString(),
      });
    }

    // After the commit: none of this is the database, and none of it may undo the reset.
    const userId = accountId as UserId;
    await this.security.cache.delete(this.pendingKey(admin.tenantId, userId)).catch(() => false);
    await this.security.reauthentication.clear(admin.tenantId, admin.sessionId).catch(() => {});
    await this.security.mfaFailures.clear(admin.tenantId, userId).catch(() => {});
    const notified = await this.security.recovery.notifyTwoStepReset(
      admin.tenantId,
      userId,
      toCorrelationId(admin.correlationId),
    );
    if (!notified) {
      process.stderr.write(
        `${JSON.stringify({
          level: 'error',
          event: 'organisation.two_step_reset_notice_failed',
          alert: true,
          tenantId: admin.tenantId,
          account: userId,
          correlationId: admin.correlationId,
        })}\n`,
      );
    }
    return ok({
      accountId,
      result: 'reset',
      notified,
      sessionsEnded: decision.sessions,
      ...(decision.requestedBy === undefined ? {} : { requestedBy: decision.requestedBy }),
    });
  }

  /** Whether the account administers this product in this organisation now. */
  private async administers(
    tenantId: TenantId,
    userId: UserId,
    admin: Administrator,
  ): Promise<boolean> {
    const grants = await this.security.productGrants.current(tenantId, userId);
    return grants.includes(admin.product.administrationGrant);
  }

  /**
   * Whether this account is an administrator of any product, or holds a role the second-factor
   * policy calls privileged: then one administrator alone may not reset it.
   */
  private async privileged(tenantId: TenantId, userId: UserId): Promise<boolean> {
    const grants = await this.security.productGrants.current(tenantId, userId);
    if (ADMINISTERED_PRODUCTS.some((product) => grants.includes(product.administrationGrant))) {
      return true;
    }
    const held = await this.security.roles.listAssignments(tenantId, userId);
    return held.some((assignment) => this.security.mfaPolicy.isPrivilegedRole(assignment.roleId));
  }

  /**
   * Whether the person's credential is used anywhere but this organisation: a linked membership
   * (its home is elsewhere), or a home with an active membership elsewhere.
   */
  private async belongsElsewhere(tenantId: TenantId, userId: UserId): Promise<boolean> {
    const home = await this.security.homes.home(tenantId, userId);
    if (home === undefined || home.linked || home.tenantId !== tenantId) return true;
    const memberships = await this.security.homes.memberships(tenantId, userId);
    return memberships.some(
      (membership) => membership.tenantId !== tenantId && membership.status === 'active',
    );
  }

  /**
   * The first administrator's request for this account, while it is still valid: its
   * administrator must still administer the product.
   */
  private async pending(admin: Administrator, userId: UserId): Promise<PendingRequest | undefined> {
    const found = await this.security.cache.get<PendingRequest>(
      this.pendingKey(admin.tenantId, userId),
    );
    if (
      found === undefined ||
      found === null ||
      typeof found.by !== 'string' ||
      typeof found.at !== 'number' ||
      Date.now() - found.at >= APPROVAL_WINDOW_MS
    ) {
      return undefined;
    }
    if (found.by === admin.userId) return found;
    if (found.by === userId) return undefined;
    return (await this.administers(admin.tenantId, found.by as UserId, admin)) ? found : undefined;
  }

  private pendingKey(tenantId: TenantId, userId: UserId): string {
    return cacheKey('organisation', 'two-step-reset', `${tenantId}:${userId}`);
  }

  /** Counts this reset against the organisation's day; false once spent. */
  private async withinDailyAllowance(admin: Administrator): Promise<boolean> {
    const day = new Date().toISOString().slice(0, 10);
    const used = await this.security.cache.increment(
      cacheKey('organisation', 'two-step-resets', `${admin.tenantId}:${day}`),
      1,
      { ttl: 26 * 60 * 60 * 1_000 },
    );
    if (used === RESETS_PER_DAY + 1) {
      process.stderr.write(
        `${JSON.stringify({
          level: 'warn',
          event: 'organisation.two_step_reset_limit_reached',
          alert: true,
          tenantId: admin.tenantId,
          product: admin.product.key,
          correlationId: admin.correlationId,
        })}\n`,
      );
    }
    return used <= RESETS_PER_DAY;
  }

  /** Two-step reset in one organisation is serialised with role changes: the checks see what they guard. */
  private async lock(tenantId: TenantId): Promise<void> {
    const key = `identity.role-administration:${tenantId}`;
    await this.prisma.withTenant(
      tenantId,
      (tx) => tx.$executeRaw`select pg_advisory_xact_lock(hashtext(${key}))`,
    );
  }

  /** The chained record of a request waiting for a second administrator, in its transaction. */
  private async record(
    admin: Administrator,
    accountId: UserId,
    change: string,
    detail: Record<string, string>,
  ): Promise<void> {
    await this.security.audit.write(
      anonymousAuditEvent(admin.tenantId, toCorrelationId(admin.correlationId), {
        name: 'config.changed',
        outcome: 'success',
        actor: { kind: 'user', id: admin.userId },
        target: { type: 'account', id: accountId },
        payload: { change, product: admin.product.key, via: 'organisation-api', ...detail },
      }),
    );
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
      { change: 'account.two-step-reset', account: ACCOUNT_ID.test(accountId) ? accountId : '-' },
    );
    return refuse(refusal);
  }
}
