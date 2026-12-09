import { Inject, Injectable } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import type { RoleDefinition } from '@munaxa/interfaces';
import {
  isIdentifierLike,
  toCorrelationId,
  type SessionId,
  type TenantId,
  type UserId,
} from '@munaxa/types';
import type { IdentityEnvironment } from '@identity/config';

import { ENVIRONMENT, SECURITY_STACK } from '../tokens.js';
import type { SecurityStack } from '../platform/security.js';
import { PrismaService } from '../persistence/prisma.service.js';
import { resolvePrincipal } from '../auth/principal.js';
import { accountSessionFits } from '../auth/session-size.js';

import { breaksSegregationOfDuties, grantsOfRoles } from './role-administration-policy.js';

/**
 * A product's roles, administered by the organisation's own administrator (ADR-0009, Work C-3,
 * L-2).
 *
 * Until this, a role was given by an operator with SQL or a one-off task and took effect after an
 * Identity restart. Here an organisation's administrator lists the product's roles and gives or
 * takes them away, in their own organisation and nowhere else, and the change reaches the product
 * on its next session check (Work: within 5 s), because the product's grants are answered by
 * introspection rather than frozen into a token.
 *
 * **The caller** is a person, never a product: the bearer of a live Identity access token (sent by
 * the product's API on their behalf, `Authorization: Bearer`; the cookie is never read here, so a
 * browser cannot be ridden cross-site into it). The token must be for the product (`aud`), its
 * account must hold the product's administration grant *now* (resolved fresh, not from the token),
 * and the session must have passed a second factor when the administrator has one turned on or
 * `MFA_POLICY` requires one (two-step is optional since the owner decision of 1 Dec 2026,
 * ADR-0014; until then it was required whatever `MFA_POLICY` said, security review H-1). The controller also requires the product's own credential
 * where one is configured (M-4).
 *
 * **What no administrator may do** (M-3): give themselves a role they do not hold, give one person
 * both sides of a pay decision, or give a privileged role on a sign-in older than the step-up
 * window (`POST /api/auth/reauthenticate`). Nor may any removal, by anybody, leave the
 * organisation without an administrator (L-2).
 *
 * **Every change is one transaction** (M-5), serialised per organisation by an advisory lock:
 * re-read under the lock, write, measure the next session's cookie against the written state, and
 * write the chained audit record. If any of it fails, nothing of it happened; an audit record that
 * cannot be written refuses the change rather than letting it through unrecorded. Refusals are
 * audited too, after the fact and best effort, and a failure to record one is logged loudly.
 *
 * **The scope** is the token's organisation. Every account and role is looked up inside it, under
 * row-level security, so another organisation's account id is simply "no such account".
 *
 * **Which roles.** Only those whose key carries the product's prefix (`work-`): an organisation
 * administrator for Work can never hand out a Control role, or any role that is not Work's.
 */
export interface AdministeredProduct {
  readonly key: string;
  /** The `aud` the product verifies with. The caller's token must carry it. */
  readonly audience: string;
  /** Only roles whose key starts with this are listed, given or removed. */
  readonly rolePrefix: string;
  /** The grant, in the product's own namespace, that makes somebody its administrator. */
  readonly administrationGrant: string;
  /**
   * The grant that lets somebody see who the product's members are (name, address, status): the
   * product's own member list. Administration implies it.
   */
  readonly directoryGrant: string;
  /**
   * The narrower grant that lets somebody give a new hire a login and nothing more (Work
   * walkthrough F5, 2 Dec 2026): an HR officer adds, re-sends or withdraws an employee login and
   * gives a setup code, without administering members or roles. Its holder acts only with
   * `employeeRole`, and only on accounts that hold nothing but that role here
   * (`OrganisationRolesService.employeeLoginOfficer`). Administration implies it.
   */
  readonly employeeLoginGrant: string;
  /** The one role an employee-login caller may give or take away. */
  readonly employeeRole: string;
}

export const ADMINISTERED_PRODUCTS: readonly AdministeredProduct[] = [
  {
    key: 'work',
    audience: 'munaxa-work',
    rolePrefix: 'work-',
    administrationGrant: 'work:identity:membership:manage',
    directoryGrant: 'work:identity:membership:read',
    employeeLoginGrant: 'work:identity:employee-login:manage',
    employeeRole: 'work-employee',
  },
];

/**
 * What a caller may do: `administer` is the product's administrator (every account route, every
 * role); `employee-login` is the narrower employee-login caller (F5): only `employeeRole`, only on
 * accounts holding nothing else in the organisation.
 */
export type CallerScope = 'administer' | 'employee-login';

export type RolesRefusal =
  | 'unauthenticated'
  | 'forbidden'
  | 'mfa-required'
  | 'unknown-product'
  | 'invalid-request'
  | 'account-not-found'
  | 'account-disabled'
  | 'role-not-found'
  | 'session-too-large'
  | 'last-administrator'
  | 'self-assignment'
  | 'segregation-of-duties'
  | 'reauthentication-required'
  | 'rate-limited'
  | 'invalid-email'
  | 'account-unavailable'
  | 'account-in-use'
  | 'invited-recently'
  | 'invitation-not-sent'
  | 'new-account-limit'
  // Two-step reset (`organisation-two-step.service.ts`).
  | 'not-enrolled'
  | 'self-reset'
  | 'account-elsewhere'
  | 'reset-limit'
  | 'reset-unavailable'
  | 'second-administrator-required'
  // Employee numbers and setup codes (ADR-0015).
  | 'invalid-employee-number'
  | 'employee-number-taken'
  | 'employee-number-required'
  | 'has-email'
  | 'privileged-account'
  | 'setup-code-limit'
  | 'setup-code-unavailable';

export type RolesOutcome<T> =
  { readonly ok: true; readonly value: T } | { readonly ok: false; readonly refusal: RolesRefusal };

export interface Administrator {
  readonly tenantId: TenantId;
  readonly userId: UserId;
  readonly sessionId: SessionId;
  /** When the session began; a fresh sign-in counts as a step-up for the window. */
  readonly sessionCreatedAt: number;
  readonly product: AdministeredProduct;
  readonly correlationId: string;
  /** `administer` unless the caller holds only the product's employee-login grant (F5). */
  readonly scope: CallerScope;
  /** Whether this session signed in with the second factor (a setup code then asks nothing more). */
  readonly mfaSatisfied?: boolean;
}

export interface ProductRole {
  readonly key: string;
  readonly name: string;
  readonly description: string | null;
  /** Whether holding it makes an account need a second factor (`MFA_PRIVILEGED_ROLES`). */
  readonly requiresMfa: boolean;
}

export interface MemberRoles {
  readonly accountId: string;
  /** The sign-in identifier (an email address), so an administrator can tell people apart. */
  readonly identifier: string;
  readonly status: string;
  readonly roles: readonly { readonly key: string; readonly assignedAt: string }[];
}

export interface RoleChange {
  readonly accountId: string;
  readonly role: string;
  /** False when the account already held (or already did not hold) the role. */
  readonly changed: boolean;
}

const refuse = <T>(refusal: RolesRefusal): RolesOutcome<T> => ({ ok: false, refusal });
const ok = <T>(value: T): RolesOutcome<T> => ({ ok: true, value });

/** An account id is opaque text Identity minted; a role key is the seed script's spelling. */
const ACCOUNT_ID = /^[A-Za-z0-9_-]{1,64}$/;
const ROLE_KEY = /^[a-z0-9][a-z0-9-]{0,63}$/;

const audienceIncludes = (aud: unknown, audience: string): boolean =>
  typeof aud === 'string'
    ? aud === audience
    : Array.isArray(aud) && aud.some((entry) => entry === audience);

/** Thrown inside the transaction to roll it back with a refusal; never escapes the service. */
class Refused extends Error {
  public constructor(public readonly refusal: RolesRefusal) {
    super(refusal);
  }
}

interface Target {
  readonly userId: UserId;
  readonly status: string;
  readonly role: RoleDefinition;
  readonly held: readonly string[];
  readonly definitions: readonly RoleDefinition[];
}

type Change = 'authz.role.assigned' | 'authz.role.revoked';

@Injectable()
export class OrganisationRolesService {
  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    @Inject(PrismaService) private readonly prisma: PrismaService,
  ) {}

  /** Who is asking, and whether they administer this product in their organisation right now. */
  public async administrator(
    accessToken: string | undefined,
    productKey: string,
    correlationId: string,
  ): Promise<RolesOutcome<Administrator>> {
    return this.caller(accessToken, productKey, correlationId, 'administer');
  }

  /**
   * Who is asking, and whether they may give employee logins in their organisation right now: the
   * administration grant (scope `administer`), or the narrower employee-login grant (scope
   * `employee-login`, Work walkthrough F5). The same second-factor rule as administering. Used by
   * the account and setup-code routes only; the role and two-step routes stay administrator-only.
   */
  public async employeeLoginOfficer(
    accessToken: string | undefined,
    productKey: string,
    correlationId: string,
  ): Promise<RolesOutcome<Administrator>> {
    return this.caller(accessToken, productKey, correlationId, 'employee-login');
  }

  /**
   * Whether this caller may act on this account: an administrator on any account of the
   * organisation; an employee-login caller only on one that holds no role here but the product's
   * employee role (any product's role counts, scoped or not), so they can never touch an
   * administrator's, an HR officer's or another product's sign-in.
   */
  public async withinScope(
    admin: Administrator,
    userId: UserId,
    { holdsEmployeeRole = false }: { readonly holdsEmployeeRole?: boolean } = {},
  ): Promise<boolean> {
    if (admin.scope === 'administer') return true;
    const held = await this.security.roles.listAssignments(admin.tenantId, userId);
    if (!held.every((assignment) => assignment.roleId === admin.product.employeeRole)) return false;
    // Resend, withdraw: only a login an employee-login caller could have made (review L-2).
    return !holdsEmployeeRole || held.length > 0;
  }

  /** Whether the caller still holds what their scope needs, read fresh. */
  private async stillAllowed(admin: Administrator): Promise<boolean> {
    const grants = await this.security.productGrants.current(admin.tenantId, admin.userId);
    if (grants.includes(admin.product.administrationGrant)) return true;
    return admin.scope === 'employee-login' && grants.includes(admin.product.employeeLoginGrant);
  }

  /**
   * Who is asking, and whether they may see the product's members (its directory grant, or its
   * administration grant) in their organisation right now. No second factor: this is what the
   * product's own member list shows them, and the product decides its own reads.
   */
  public async reader(
    accessToken: string | undefined,
    productKey: string,
    correlationId: string,
  ): Promise<RolesOutcome<Administrator>> {
    return this.caller(accessToken, productKey, correlationId, 'directory');
  }

  private async caller(
    accessToken: string | undefined,
    productKey: string,
    correlationId: string,
    purpose: 'administer' | 'directory' | 'employee-login',
  ): Promise<RolesOutcome<Administrator>> {
    const product = ADMINISTERED_PRODUCTS.find((candidate) => candidate.key === productKey);
    if (product === undefined) return refuse('unknown-product');

    const resolved = await resolvePrincipal(this.security, accessToken);
    if (!resolved.ok) return refuse('unauthenticated');
    const { tenantId, userId, sessionId, claims, session } = resolved.principal;
    const correlation = isIdentifierLike(correlationId) ? correlationId : `corr-${sessionId}`;

    // Per account and per organisation, before anything else is read (L-1, N-3): every product's
    // calls share one address at the edge, so the edge limit is sized for all of them, and these
    // contain a single person and a single customer.
    const decision = await this.security.organisationLimiter.check({
      method: 'PUT',
      path: '/api/auth/organisation/',
      tenantId,
      userId,
    });
    if (!decision.allowed) return refuse('rate-limited');

    if (!audienceIncludes(claims.aud, product.audience)) return refuse('forbidden');
    const grants = await this.security.productGrants.current(tenantId, userId);
    const administers = grants.includes(product.administrationGrant);
    const givesLogins = purpose === 'employee-login' && grants.includes(product.employeeLoginGrant);
    const allowed =
      administers ||
      givesLogins ||
      (purpose === 'directory' && grants.includes(product.directoryGrant));
    if (!allowed) {
      await this.recordRefusal(tenantId, userId, correlation, product, 'forbidden');
      return refuse('forbidden');
    }
    // Two-step is the person's choice (owner decision, 1 Dec 2026, ADR-0014): administering needs
    // a session that used the second factor when the administrator has one turned on, or when
    // `MFA_POLICY` requires it of them. Without either, a password session administers, which is
    // exactly what the product sees too (it no longer withholds sensitive permissions).
    if (
      purpose !== 'directory' &&
      !session.mfaSatisfied &&
      (await this.hasSecondFactor(tenantId, userId))
    ) {
      await this.recordRefusal(tenantId, userId, correlation, product, 'mfa-required');
      return refuse('mfa-required');
    }

    return ok({
      tenantId,
      userId,
      sessionId,
      sessionCreatedAt: session.createdAt,
      product,
      correlationId: correlation,
      scope: administers ? 'administer' : 'employee-login',
      mfaSatisfied: session.mfaSatisfied === true,
    });
  }

  /**
   * Whether this administrator has turned two-step on (their home credential's factor, ADR-0010)
   * or `MFA_POLICY` asks one of them here. Fails towards asking.
   */
  private async hasSecondFactor(tenantId: TenantId, userId: UserId): Promise<boolean> {
    if (await this.security.mfaPolicy.requires(tenantId, userId)) return true;
    const home = await this.security.homes.home(tenantId, userId);
    if (home === undefined) return true;
    const account = await this.security.directory.findById(home.tenantId, home.userId);
    return account === undefined || account.mfaEnrolled;
  }

  public async roles(admin: Administrator): Promise<readonly ProductRole[]> {
    return (await this.productRoles(admin)).map((role) => ({
      key: role.id,
      name: role.name,
      description: role.description ?? null,
      requiresMfa: this.security.mfaPolicy.isPrivilegedRole(role.id),
    }));
  }

  public async memberRoles(
    admin: Administrator,
    accountId: string,
  ): Promise<RolesOutcome<MemberRoles>> {
    if (!ACCOUNT_ID.test(accountId)) return refuse('invalid-request');
    const account = await this.security.directory.findById(admin.tenantId, accountId as UserId);
    if (account === undefined) return refuse('account-not-found');
    const held = await this.security.roles.listAssignments(admin.tenantId, account.userId);
    return ok({
      accountId: account.userId,
      identifier: account.identifier,
      status: account.status,
      roles: held
        .filter(
          (assignment) =>
            assignment.scope === undefined &&
            assignment.roleId.startsWith(admin.product.rolePrefix),
        )
        .map((assignment) => ({
          key: assignment.roleId,
          assignedAt: new Date(assignment.assignedAt).toISOString(),
        }))
        .sort((a, b) => a.key.localeCompare(b.key)),
    });
  }

  /**
   * Give a role. Refused when the account is not in the organisation or not active, when the role
   * is not one of the product's, when it is the administrator's own account, when the member would
   * then hold both sides of a pay decision, when a privileged role is given on a stale sign-in, and
   * when the account's next session would no longer fit in a browser cookie (Work H-2): measured
   * inside the transaction against the written state, with the real resolver and signer, and
   * rolled back when it does not fit, so no other request ever sees the role.
   */
  public async assign(
    admin: Administrator,
    accountId: string,
    roleKey: string,
  ): Promise<RolesOutcome<RoleChange>> {
    if (!ACCOUNT_ID.test(accountId) || !ROLE_KEY.test(roleKey)) return refuse('invalid-request');
    return this.change(admin, 'authz.role.assigned', accountId, roleKey, async () => {
      const target = await this.target(admin, accountId, roleKey);
      if (!target.ok) return target;
      const { userId, role, held, definitions } = target.value;
      if (target.value.status !== 'active') return refuse('account-disabled');
      // Before the "already held" answer, so an administrator cannot pass their own account through
      // a route that gives a role as one step of something else (Work security review 02, S2-2).
      if (userId === admin.userId) return refuse('self-assignment');
      if (held.includes(role.id)) return ok({ accountId: userId, role: role.id, changed: false });
      if (breaksSegregationOfDuties(grantsOfRoles(definitions, [...held, role.id]))) {
        return refuse('segregation-of-duties');
      }
      if (this.security.mfaPolicy.isPrivilegedRole(role.id) && !(await this.steppedUp(admin))) {
        return refuse('reauthentication-required');
      }

      await this.security.roles.assign({
        tenantId: admin.tenantId,
        userId,
        roleId: role.id,
        assignedAt: Date.now(),
        assignedBy: admin.userId,
      });
      if (!(await this.fitsInCookie(admin.tenantId, userId)))
        throw new Refused('session-too-large');
      await this.record(admin, 'authz.role.assigned', userId, role.id);
      return ok({ accountId: userId, role: role.id, changed: true });
    });
  }

  /**
   * Take a role away. No removal, by the administrator themselves or anybody else, may leave the
   * organisation with nobody holding the product's administration grant: that would lock it out of
   * its own administration with no way back except an operator. Counted under the organisation's
   * lock, so two administrators removing each other at once cannot both succeed (L-2).
   */
  public async remove(
    admin: Administrator,
    accountId: string,
    roleKey: string,
  ): Promise<RolesOutcome<RoleChange>> {
    if (!ACCOUNT_ID.test(accountId) || !ROLE_KEY.test(roleKey)) return refuse('invalid-request');
    return this.change(admin, 'authz.role.revoked', accountId, roleKey, async () => {
      const target = await this.target(admin, accountId, roleKey);
      if (!target.ok) return target;
      const { userId, role, held } = target.value;
      if (!held.includes(role.id)) return ok({ accountId: userId, role: role.id, changed: false });
      if (await this.lastAdministrator(admin, target.value)) return refuse('last-administrator');

      await this.security.roles.revoke(admin.tenantId, userId, role.id);
      await this.record(admin, 'authz.role.revoked', userId, role.id);
      return ok({ accountId: userId, role: role.id, changed: true });
    });
  }

  /**
   * One change: locked, transactional, audited. A refusal from inside rolls back whatever was
   * written and is then recorded; a dependency failure (the database, the signer, the audit
   * write) rolls back too and reaches the controller as a 503.
   */
  private async change(
    admin: Administrator,
    name: Change,
    accountId: string,
    roleKey: string,
    work: () => Promise<RolesOutcome<RoleChange>>,
  ): Promise<RolesOutcome<RoleChange>> {
    let outcome: RolesOutcome<RoleChange>;
    try {
      // A refusal decided before any write returns from here and commits nothing; one decided
      // after a write (`session-too-large`) is thrown, so the write is rolled back with it.
      outcome = await this.prisma.unitOfWork(admin.tenantId, async () => {
        await this.lock(admin.tenantId);
        // Under the lock, again: an administrator another one just removed administers no more.
        if (!(await this.stillAllowed(admin))) return refuse('forbidden');
        // An employee-login caller (F5) gives or takes away the employee role only, and only on
        // an account that holds nothing else here; decided under the lock, like the rest.
        if (admin.scope === 'employee-login') {
          if (roleKey !== admin.product.employeeRole) return refuse('forbidden');
          if (!ACCOUNT_ID.test(accountId)) return refuse('invalid-request');
          if (!(await this.withinScope(admin, accountId as UserId))) return refuse('forbidden');
        }
        return work();
      });
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      outcome = refuse(error.refusal);
    }
    if (!outcome.ok) {
      await this.recordRefusal(
        admin.tenantId,
        admin.userId,
        admin.correlationId,
        admin.product,
        outcome.refusal,
        { change: name, account: accountId, role: roleKey },
      );
      return outcome;
    }
    // After the commit as well as inside it: a resolution cached by a concurrent read between the
    // write and the commit would otherwise outlive the change.
    if (outcome.value.changed) {
      await this.security.resolver.invalidateUser(
        admin.tenantId,
        outcome.value.accountId as UserId,
      );
    }
    return outcome;
  }

  /** Role administration in one organisation is serialised: the checks then see what they guard. */
  private async lock(tenantId: TenantId): Promise<void> {
    const key = `identity.role-administration:${tenantId}`;
    await this.prisma.withTenant(
      tenantId,
      (tx) => tx.$executeRaw`select pg_advisory_xact_lock(hashtext(${key}))`,
    );
  }

  private async productRoles(admin: Administrator): Promise<readonly RoleDefinition[]> {
    return (await this.security.roles.listRoles(admin.tenantId)).filter((role) =>
      role.id.startsWith(admin.product.rolePrefix),
    );
  }

  private async target(
    admin: Administrator,
    accountId: string,
    roleKey: string,
  ): Promise<RolesOutcome<Target>> {
    const account = await this.security.directory.findById(admin.tenantId, accountId as UserId);
    if (account === undefined) return refuse('account-not-found');
    const definitions = await this.security.roles.listRoles(admin.tenantId);
    const role = definitions.find(
      (candidate) => candidate.id === roleKey && candidate.id.startsWith(admin.product.rolePrefix),
    );
    if (role === undefined) return refuse('role-not-found');
    const held = (await this.security.roles.listAssignments(admin.tenantId, account.userId))
      .filter((assignment) => assignment.scope === undefined)
      .map((assignment) => assignment.roleId);
    return ok({ userId: account.userId, status: account.status, role, held, definitions });
  }

  /** Whether the administrator confirmed it is them within the step-up window (M-3). */
  private steppedUp(admin: Administrator): Promise<boolean> {
    return this.security.reauthentication.isRecent(
      admin.tenantId,
      admin.sessionId,
      admin.sessionCreatedAt,
    );
  }

  private fitsInCookie(tenantId: TenantId, userId: UserId): Promise<boolean> {
    return accountSessionFits(this.security, this.environment, { tenantId, userId });
  }

  /**
   * Whether removing this role from this account would leave no active account in the organisation
   * holding the administration grant through any other role (L-2).
   */
  private async lastAdministrator(admin: Administrator, target: Target): Promise<boolean> {
    const grant = admin.product.administrationGrant;
    if (!target.role.permissions.includes(grant)) return false;
    const administering = target.definitions
      .filter((role) => role.permissions.includes(grant))
      .map((role) => role.id);
    const holders = await this.prisma.withTenant(admin.tenantId, (tx) =>
      tx.identityRoleAssignment.findMany({
        where: {
          tenantId: admin.tenantId,
          scope: '',
          role: { key: { in: administering } },
          account: { status: 'active' },
          OR: [{ expiresAt: null }, { expiresAt: { gt: new Date() } }],
        },
        select: { accountId: true, role: { select: { key: true } } },
      }),
    );
    return !holders.some(
      (holder) => holder.accountId !== target.userId || holder.role.key !== target.role.id,
    );
  }

  /**
   * The chained audit record of a role change, with the administrator who made it, in the change's
   * own transaction: if it cannot be written, the change does not happen (M-5).
   */
  private async record(
    admin: Administrator,
    name: Change,
    accountId: UserId,
    role: string,
  ): Promise<void> {
    await this.security.audit.write(
      anonymousAuditEvent(admin.tenantId, toCorrelationId(admin.correlationId), {
        name,
        outcome: 'success',
        actor: { kind: 'user', id: admin.userId },
        target: { type: 'account', id: accountId },
        payload: { role, scope: null, product: admin.product.key, via: 'organisation-api' },
      }),
    );
  }

  /** A refused administration attempt, recorded after the fact. Never throws; logs if it fails. */
  public async recordRefusal(
    tenantId: TenantId,
    userId: UserId,
    correlationId: string,
    product: AdministeredProduct,
    refusal: RolesRefusal,
    detail: Record<string, string> = {},
  ): Promise<void> {
    await this.security.audit
      .write(
        anonymousAuditEvent(tenantId, toCorrelationId(correlationId), {
          name: 'authz.policy.denied',
          outcome: 'denied',
          actor: { kind: 'user', id: userId },
          target: { type: 'product', id: product.key },
          payload: { refusal, product: product.key, via: 'organisation-api', ...detail },
        }),
      )
      .catch((error: unknown) => {
        process.stderr.write(
          `${JSON.stringify({
            level: 'error',
            event: 'organisation.roles_refusal_audit_failed',
            refusal,
            correlationId,
            errorName: error instanceof Error ? error.name : 'unknown',
          })}\n`,
        );
      });
  }
}
