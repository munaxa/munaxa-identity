import { Inject, Injectable } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import type { RoleDefinition } from '@munaxa/interfaces';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import type { IdentityEnvironment } from '@identity/config';

import { ENVIRONMENT, SECURITY_STACK } from '../tokens.js';
import type { SecurityStack } from '../platform/security.js';
import { resolvePrincipal } from '../auth/principal.js';
import { accountSessionFits } from '../auth/session-size.js';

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
 * and, whenever MFA is enforced at all, the session must have passed a second factor.
 *
 * **The scope** is the token's organisation. Every account and role is looked up inside it, under
 * row-level security, so another organisation's account id is simply "no such account".
 *
 * **Which roles.** Only those whose key carries the product's prefix (`work-`): an organisation
 * administrator for Work can never hand out a Control role, or any role that is not Work's.
 *
 * Generic on purpose: the table below is the only place Work is named, so another product (or the
 * Work "add employee login" flow, C-1) uses the same routes with its own row.
 */
export interface AdministeredProduct {
  readonly key: string;
  /** The `aud` the product verifies with. The caller's token must carry it. */
  readonly audience: string;
  /** Only roles whose key starts with this are listed, given or removed. */
  readonly rolePrefix: string;
  /** The grant, in the product's own namespace, that makes somebody its administrator. */
  readonly administrationGrant: string;
}

export const ADMINISTERED_PRODUCTS: readonly AdministeredProduct[] = [
  {
    key: 'work',
    audience: 'munaxa-work',
    rolePrefix: 'work-',
    administrationGrant: 'work:identity:membership:manage',
  },
];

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
  | 'last-administrator';

export type RolesOutcome<T> =
  { readonly ok: true; readonly value: T } | { readonly ok: false; readonly refusal: RolesRefusal };

export interface Administrator {
  readonly tenantId: TenantId;
  readonly userId: UserId;
  readonly product: AdministeredProduct;
  readonly correlationId: string;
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

@Injectable()
export class OrganisationRolesService {
  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
  ) {}

  /** Who is asking, and whether they administer this product in their organisation right now. */
  public async administrator(
    accessToken: string | undefined,
    productKey: string,
    correlationId: string,
  ): Promise<RolesOutcome<Administrator>> {
    const product = ADMINISTERED_PRODUCTS.find((candidate) => candidate.key === productKey);
    if (product === undefined) return refuse('unknown-product');

    const resolved = await resolvePrincipal(this.security, accessToken);
    if (!resolved.ok) return refuse('unauthenticated');
    const { tenantId, userId, claims, session } = resolved.principal;

    if (!audienceIncludes(claims.aud, product.audience)) return refuse('forbidden');
    const grants = await this.security.productGrants.current(tenantId, userId);
    if (!grants.includes(product.administrationGrant)) return refuse('forbidden');
    // Giving somebody access to payroll is at least as sensitive as reading it, so an administrator
    // who has not passed a second factor is refused whenever this deployment enforces MFA at all.
    if (this.security.mfaPolicy.enforcing && !session.mfaSatisfied) return refuse('mfa-required');

    return ok({ tenantId, userId, product, correlationId });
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
   * is not one of the product's, and when the account's next session would no longer fit in a
   * browser cookie (Work H-2): checked after the write, with the real resolver and signer, and
   * undone when it fails, so what is measured is exactly what sign-in would issue.
   */
  public async assign(
    admin: Administrator,
    accountId: string,
    roleKey: string,
  ): Promise<RolesOutcome<RoleChange>> {
    const target = await this.target(admin, accountId, roleKey);
    if (!target.ok) return target;
    const { userId, role } = target.value;
    if (target.value.status !== 'active') return refuse('account-disabled');
    if (target.value.held) return ok({ accountId: userId, role: role.id, changed: false });

    await this.security.roles.assign({
      tenantId: admin.tenantId,
      userId,
      roleId: role.id,
      assignedAt: Date.now(),
      assignedBy: admin.userId,
    });
    if (!(await this.fitsInCookie(admin.tenantId, userId))) {
      await this.security.roles.revoke(admin.tenantId, userId, role.id);
      return refuse('session-too-large');
    }
    await this.record(admin, 'authz.role.assigned', userId, role.id);
    return ok({ accountId: userId, role: role.id, changed: true });
  }

  /**
   * Take a role away. An administrator cannot take away the last role that makes *them* the
   * product's administrator: that would lock the organisation out of its own administration with
   * no way back except an operator. Another administrator can.
   */
  public async remove(
    admin: Administrator,
    accountId: string,
    roleKey: string,
  ): Promise<RolesOutcome<RoleChange>> {
    const target = await this.target(admin, accountId, roleKey);
    if (!target.ok) return target;
    const { userId, role } = target.value;
    if (!target.value.held) return ok({ accountId: userId, role: role.id, changed: false });
    if (userId === admin.userId && (await this.lastAdministrativeRole(admin, role.id))) {
      return refuse('last-administrator');
    }

    await this.security.roles.revoke(admin.tenantId, userId, role.id);
    await this.record(admin, 'authz.role.revoked', userId, role.id);
    return ok({ accountId: userId, role: role.id, changed: true });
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
  ): Promise<
    RolesOutcome<{
      readonly userId: UserId;
      readonly status: string;
      readonly role: RoleDefinition;
      readonly held: boolean;
    }>
  > {
    if (!ACCOUNT_ID.test(accountId) || !ROLE_KEY.test(roleKey)) return refuse('invalid-request');
    const account = await this.security.directory.findById(admin.tenantId, accountId as UserId);
    if (account === undefined) return refuse('account-not-found');
    const role = (await this.productRoles(admin)).find((candidate) => candidate.id === roleKey);
    if (role === undefined) return refuse('role-not-found');
    const held = (await this.security.roles.listAssignments(admin.tenantId, account.userId)).some(
      (assignment) => assignment.roleId === role.id && assignment.scope === undefined,
    );
    return ok({ userId: account.userId, status: account.status, role, held });
  }

  private fitsInCookie(tenantId: TenantId, userId: UserId): Promise<boolean> {
    return accountSessionFits(this.security, this.environment, { tenantId, userId });
  }

  /** Whether, without this role, the administrator would no longer hold the administration grant. */
  private async lastAdministrativeRole(admin: Administrator, roleKey: string): Promise<boolean> {
    const roles = await this.security.roles.listRoles(admin.tenantId);
    const grantsOf = (key: string): readonly string[] =>
      roles.find((role) => role.id === key)?.permissions ?? [];
    if (!grantsOf(roleKey).includes(admin.product.administrationGrant)) return false;
    const others = (await this.security.roles.listAssignments(admin.tenantId, admin.userId)).filter(
      (assignment) => assignment.roleId !== roleKey && assignment.scope === undefined,
    );
    return !others.some((assignment) =>
      grantsOf(assignment.roleId).includes(admin.product.administrationGrant),
    );
  }

  /** The chained audit record of a role change, with the administrator who made it. */
  private async record(
    admin: Administrator,
    name: 'authz.role.assigned' | 'authz.role.revoked',
    accountId: UserId,
    role: string,
  ): Promise<void> {
    await this.security.audit
      .write(
        anonymousAuditEvent(admin.tenantId, toCorrelationId(admin.correlationId), {
          name,
          outcome: 'success',
          actor: { kind: 'user', id: admin.userId },
          target: { type: 'account', id: accountId },
          payload: { role, scope: null, product: admin.product.key, via: 'organisation-api' },
        }),
      )
      .catch((error: unknown) => {
        process.stderr.write(`[identity] role change audit write failed: ${String(error)}\n`);
      });
  }
}
