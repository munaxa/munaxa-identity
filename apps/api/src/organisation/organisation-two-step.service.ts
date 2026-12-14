import { Inject, Injectable, Optional } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import type { RoleAssignment } from '@munaxa/interfaces';
import { cacheKey, toCorrelationId, type TenantId, type UserId } from '@munaxa/types';

import { SECURITY_STACK } from '../tokens.js';
import type { SecurityStack } from '../platform/security.js';
import { PrismaService } from '../persistence/prisma.service.js';
import { PasskeyStore } from '../passkeys/passkey-store.js';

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
 * authorises one request, reset or first request alike: it is claimed under the lock, so two
 * requests racing on the same confirmation cannot both pass (security review M1).
 *
 * **Whom they may reset:**
 *
 * - only an account of their own organisation (row-level security; another organisation's id is
 *   "no such account"), active, with a factor to reset;
 * - never their own (`SELF_RESET`): a person who still has their phone or a code changes their own
 *   factor themselves; one who lost both asks another administrator;
 * - never a person who also belongs to another organisation, in any state (`ACCOUNT_ELSEWHERE`), or a linked
 *   membership whose credential lives in another organisation (ADR-0010): the factor guards the
 *   other organisation too, so it is that organisation's administrator's, or Munaxa's, to reset;
 * - **an administrator or a holder of a privileged role only with a second administrator**: the
 *   first request is recorded and answers `approval-needed` (202); a *different* administrator
 *   making the same request within 24 hours carries it out. Neither may be the person reset. A
 *   request whose first administrator no longer administers is void, and the second becomes a new
 *   first request. The person is emailed when a first request is recorded. "Privileged" includes
 *   anyone who lost a role in the last `DEMOTION_MEMORY_MS`, so an administrator cannot demote
 *   another one and then reset them alone; and both administrators must have administered for
 *   `ADMIN_SEASONING_MS` before the request, neither appointed by the other, however indirectly
 *   (`SECOND_ADMINISTRATOR_REQUIRED`), so one administrator cannot make a second one to ask or
 *   agree with them (security review H1, re-review N1). So no single administrator, or a single stolen administrator
 *   session, can strip another administrator's second factor.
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

/** Both administrators of a two-person reset must have administered at least this long. */
export const ADMIN_SEASONING_MS = 7 * 24 * 60 * 60 * 1_000;

/** How many appointments back an administrator's chain is followed before it is untraceable. */
const MAX_LINEAGE = 16;

/** At most this many people are looked up to trace two administrators' appointments. */
const MAX_LOOKUPS = 64;

/** A person who lost a role this recently still needs two administrators to reset. */
export const DEMOTION_MEMORY_MS = 30 * 24 * 60 * 60 * 1_000;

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
  | { readonly kind: 'pending'; readonly at: number; readonly first: boolean };

/**
 * Whether an account holds a product's administration grant or a privileged role, or lost any role
 * in the last `DEMOTION_MEMORY_MS`. Used by the two-step reset and by setup codes, at issue and at
 * redemption (ADR-0015, review M-1).
 */
export const privilegedAccount = async (
  security: Pick<SecurityStack, 'productGrants' | 'roles' | 'mfaPolicy'>,
  prisma: PrismaService,
  tenantId: TenantId,
  userId: UserId,
): Promise<boolean> => {
  const grants = await security.productGrants.current(tenantId, userId);
  if (ADMINISTERED_PRODUCTS.some((product) => grants.includes(product.administrationGrant))) {
    return true;
  }
  const held = await security.roles.listAssignments(tenantId, userId);
  if (held.some((assignment) => security.mfaPolicy.isPrivilegedRole(assignment.roleId))) {
    return true;
  }
  const revoked = await prisma.withTenant(tenantId, (tx) =>
    tx.identityAuditEvent.findFirst({
      where: {
        tenantId,
        eventName: 'authz.role.revoked',
        occurredAt: { gte: new Date(Date.now() - DEMOTION_MEMORY_MS) },
        event: { path: ['target', 'id'], equals: userId },
      },
      select: { sequence: true },
    }),
  );
  return revoked !== null;
};

@Injectable()
export class OrganisationTwoStepService {
  private readonly passkeys: PasskeyStore;

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(PrismaService) private readonly prisma: PrismaService,
    private readonly roles: OrganisationRolesService,
    @Optional() passkeys?: PasskeyStore,
  ) {
    this.passkeys = passkeys ?? new PasskeyStore(prisma);
    // Setup codes are refused at redemption for an account that became privileged since (M-1).
    this.security.recovery.usePrivilegedCheck((tenantId, userId) =>
      this.privileged(tenantId, userId),
    );
  }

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
    const reauthentication = this.security.reauthentication;
    const confirmed = await reauthentication.confirmedAt(
      admin.tenantId,
      admin.sessionId,
      admin.sessionCreatedAt,
    );
    if (confirmed === undefined) return this.refused(admin, 'reauthentication-required', accountId);

    let decision: Decision;
    /** The day's counter this reset was counted on, once it was (L3, N4). */
    let counted: string | undefined;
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
        // A passkey is a second factor too (ADR-0018): a lost phone that held the person's only
        // passkey is reset the same way, so they sign in with their password and add a new one.
        const passkeys = await this.passkeys.count(admin.tenantId, userId);
        if (!enrolled && passkeys === 0) throw new Refused('not-enrolled');

        // The confirmation is spent here, once every check that does not change anything passed:
        // one confirmation, one request, however many arrive at once (M1).
        // Spent even if the request is refused further on (a second administrator not
        // independent, the day's limit): the administrator confirms again (re-review N3).
        const claimed = await this.security.cache.setIfAbsent(
          cacheKey(
            'organisation',
            'two-step-step-up',
            admin.tenantId,
            admin.sessionId,
            String(confirmed),
          ),
          1,
          { ttl: reauthentication.windowMs },
        );
        if (!claimed) throw new Refused('reauthentication-required');

        let requestedBy: string | undefined;
        if (await this.privileged(admin.tenantId, userId)) {
          const pending = await this.pending(admin, userId);
          if (pending === undefined || pending.by === admin.userId) {
            // Asking again does not extend the window. The audit record is in this transaction;
            // the request itself is stored only after it commits (M2), so a request nobody can
            // find in the audit trail is never approvable.
            await this.record(admin, userId, 'two-step-reset.requested', {});
            return { kind: 'pending', at: pending?.at ?? Date.now(), first: pending === undefined };
          }
          if (!(await this.independentApprover(admin, pending))) {
            throw new Refused('second-administrator-required');
          }
          requestedBy = pending.by;
        }

        const allowance = await this.withinDailyAllowance(admin);
        counted = allowance.key;
        if (!allowance.ok) throw new Refused('reset-limit');

        // The operator command's order and effect (`ops/operator.ts` `mfaReset`), here in one
        // transaction: nothing the account was signed in with survives, then the factor goes.
        const ended = await this.security.lockdown.suspectedCompromise(admin.tenantId, userId, {
          kind: 'user',
          id: admin.userId,
        });
        if (enrolled) {
          await mfa.enroller(admin.tenantId, userId).remove(admin.tenantId, userId, 'totp');
          await mfa.verifier(admin.tenantId, userId).remove(admin.tenantId, userId, 'totp');
        }
        // Every passkey goes too: the lost phone's among them, and the organisation's passkey
        // rule no longer applies to the person until they add a new one (owner rule 3).
        const passkeysRemoved =
          passkeys === 0 ? 0 : await this.passkeys.removeAll(admin.tenantId, userId);
        await this.security.audit.write(
          anonymousAuditEvent(admin.tenantId, toCorrelationId(admin.correlationId), {
            name: 'auth.mfa.removed',
            outcome: 'success',
            actor: { kind: 'user', id: admin.userId },
            target: { type: 'account', id: userId },
            payload: {
              method: enrolled ? (passkeysRemoved > 0 ? 'totp+passkey' : 'totp') : 'passkey',
              passkeysRemoved,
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
      // A reset counted against the day and then rolled back did not happen (L3).
      if (counted !== undefined) await this.uncount(counted).catch(() => undefined);
      if (!(error instanceof Refused)) throw error;
      return this.refused(admin, error.refusal, accountId);
    }

    const userId = accountId as UserId;
    await reauthentication.clear(admin.tenantId, admin.sessionId).catch(() => {});
    if (decision.kind === 'pending') {
      const expiresAt = decision.at + APPROVAL_WINDOW_MS;
      await this.security.cache.set(
        this.pendingKey(admin.tenantId, userId),
        { by: admin.userId, at: decision.at } satisfies PendingRequest,
        { ttl: Math.max(1_000, expiresAt - Date.now()) },
      );
      // The person hears of a first request at once, not only when it is carried out (L4).
      if (decision.first) {
        await this.security.recovery.notifyTwoStepReset(
          admin.tenantId,
          userId,
          toCorrelationId(admin.correlationId),
          'requested',
        );
      }
      return ok({
        accountId,
        result: 'approval-needed',
        expiresAt: new Date(expiresAt).toISOString(),
      });
    }

    // After the commit: none of this is the database, and none of it may undo the reset.
    await this.security.cache.delete(this.pendingKey(admin.tenantId, userId)).catch(() => false);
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
   * Whether this account is an administrator of any product, holds a role the second-factor
   * policy calls privileged, or lost any role in the last `DEMOTION_MEMORY_MS`: then one
   * administrator alone may not reset it. The last is what stops "demote, then reset" (H1); it
   * counts every revocation, by an administrator or by Munaxa staff, whatever the role was.
   */
  public async privileged(tenantId: TenantId, userId: UserId): Promise<boolean> {
    return privilegedAccount(this.security, this.prisma, tenantId, userId);
  }

  /**
   * Whether the two administrators are two independent people (H1, and the re-reviews' N1).
   *
   * - Each has administered for at least `ADMIN_SEASONING_MS` before the request.
   * - Each one's administration traces back, through who gave whom an administering role, to
   *   set-up or Munaxa staff (an assignment with no `assignedBy`, or `operator:…`) without passing
   *   the other one. A chain that loops, or runs into somebody who no longer administers, cannot be
   *   traced, and does not count.
   *
   * So an administrator cannot make an accomplice account, directly or through others, and have it
   * ask or agree in either order. When this refuses a real pair, Munaxa staff reset the factor
   * (`operator-cli mfa-reset`). Matched on a role's own permissions, as `lastAdministrator` is; a
   * role that only inherits the grant does not qualify (a refusal, never a bypass).
   */
  private async independentApprover(
    admin: Administrator,
    pending: PendingRequest,
  ): Promise<boolean> {
    const grant = admin.product.administrationGrant;
    const definitions = await this.security.roles.listRoles(admin.tenantId);
    const administering = new Set(
      definitions.filter((role) => role.permissions.includes(grant)).map((role) => role.id),
    );
    const now = Date.now();
    // Each person is looked up once, and at most `MAX_LOOKUPS` people in all: a web of
    // appointments built to be expensive becomes untraceable, never slow (re-review, cost).
    const looked = new Map<string, Promise<readonly RoleAssignment[]>>();
    const rolesOf = (userId: string): Promise<readonly RoleAssignment[]> => {
      const known = looked.get(userId);
      if (known !== undefined) return known;
      const found =
        looked.size >= MAX_LOOKUPS
          ? Promise.resolve([])
          : this.security.roles
              .listAssignments(admin.tenantId, userId as UserId)
              .then((held) =>
                held.filter(
                  (assignment) =>
                    administering.has(assignment.roleId) &&
                    (assignment.scope ?? '') === '' &&
                    (assignment.expiresAt === undefined || assignment.expiresAt > now),
                ),
              );
      looked.set(userId, found);
      return found;
    };
    /** People already found untraceable for this `other`; not walked again. */
    const dead = new Set<string>();
    /** Whether `userId`'s administration reaches a root without `other`, `seen` or a dead end. */
    const traced = async (
      userId: string,
      other: string,
      seen: ReadonlySet<string>,
    ): Promise<boolean> => {
      if (seen.size > MAX_LINEAGE) return false;
      for (const assignment of await rolesOf(userId)) {
        const from = assignment.assignedBy as string | undefined;
        if (from === undefined || from.startsWith('operator:')) return true;
        if (from === other || seen.has(from) || dead.has(`${other}:${from}`)) continue;
        if (await traced(from, other, new Set([...seen, from]))) return true;
        dead.add(`${other}:${from}`);
      }
      return false;
    };
    const independent = async (userId: string, other: string): Promise<boolean> => {
      const seasoned = (await rolesOf(userId)).some(
        (assignment) =>
          assignment.assignedAt <= pending.at - ADMIN_SEASONING_MS &&
          assignment.assignedBy !== other,
      );
      return seasoned && traced(userId, other, new Set([userId]));
    };
    return (
      (await independent(admin.userId, pending.by)) && (await independent(pending.by, admin.userId))
    );
  }

  /**
   * Whether the person's credential is used anywhere but this organisation: a linked membership
   * (its home is elsewhere), or a home with a membership elsewhere.
   */
  private async belongsElsewhere(tenantId: TenantId, userId: UserId): Promise<boolean> {
    const home = await this.security.homes.home(tenantId, userId);
    if (home === undefined || home.linked || home.tenantId !== tenantId) return true;
    const memberships = await this.security.homes.memberships(tenantId, userId);
    // In any state: a suspended or invited membership elsewhere may be active again tomorrow (L1).
    return memberships.some((membership) => membership.tenantId !== tenantId);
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
  private async withinDailyAllowance(
    admin: Administrator,
  ): Promise<{ readonly ok: boolean; readonly key: string }> {
    const day = new Date().toISOString().slice(0, 10);
    const key = cacheKey('organisation', 'two-step-resets', `${admin.tenantId}:${day}`);
    const used = await this.security.cache.increment(key, 1, { ttl: 26 * 60 * 60 * 1_000 });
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
    return { ok: used <= RESETS_PER_DAY, key };
  }

  /** Gives back a reset counted by `withinDailyAllowance` whose transaction rolled back. */
  private async uncount(key: string): Promise<void> {
    await this.security.cache.increment(key, -1, { ttl: 26 * 60 * 60 * 1_000 });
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
