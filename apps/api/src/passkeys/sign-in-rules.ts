import { sha256Hex } from '@munaxa/crypto';
import { Inject, Injectable } from '@nestjs/common';
import { WORK_PRIVILEGED_ROLES } from '@identity/config';
import { cacheKey, type TenantId, type UserId } from '@munaxa/types';

import { ADMINISTERED_PRODUCTS } from '../organisation/organisation-roles.service.js';
import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import { SECURITY_STACK } from '../tokens.js';
import { PasskeyStore } from './passkey-store.js';

/**
 * Each organisation's rule for passwords once a person has a passkey (ADR-0018, owner 14 Dec 2026):
 *
 * - `everyone` (the default, and what no row means): passkey or password, the person chooses;
 * - `admins-and-hr`: a person who has a passkey and is an administrator or holds an HR, payroll or
 *   salary role here signs in with the passkey only;
 * - `passkey-holders`: everyone who has a passkey signs in with it only.
 *
 * The rule never touches anybody without a passkey: they keep signing in with their password, and
 * are offered a passkey. It is checked **after** the password was proven right, so the refusal tells
 * nobody who does not already hold the password anything about the account.
 *
 * **Lost phone.** An employee's administrator or HR gives a setup code (ADR-0015, ADR-0016). Spending
 * it opens a {@link SETUP_GRACE_MS} window in which that person's new password signs in once more, so
 * they can add a passkey on the new phone; the window closes as soon as they do, and the password is
 * refused again after it either way. An administrator or a holder of an HR role cannot be given a
 * setup code (review M-1); another administrator resets their sign-in (two administrators, as for
 * two-step), which also removes their passkeys, so the rule no longer applies until they add one.
 */
export type PasswordRule = 'everyone' | 'admins-and-hr' | 'passkey-holders';

export const PASSWORD_RULES: readonly PasswordRule[] = [
  'everyone',
  'admins-and-hr',
  'passkey-holders',
];

export const isPasswordRule = (value: unknown): value is PasswordRule =>
  typeof value === 'string' && (PASSWORD_RULES as readonly string[]).includes(value);

/** How long a spent setup code lets a passkey-only person's new password sign in. */
export const SETUP_GRACE_MS = 30 * 60 * 1_000;

/** Longer than any reset token lives, so a setup code's token is always known as one. */
export const SETUP_TOKEN_MS = 24 * 60 * 60 * 1_000;

/** The roles that make somebody "admins and HR" for the rule, besides an administration grant. */
const ADMIN_AND_HR_ROLES: ReadonlySet<string> = new Set<string>(WORK_PRIVILEGED_ROLES);

export interface SignInRuleStats {
  readonly people: number;
  readonly peopleWithPasskey: number;
  readonly adminsAndHr: number;
  readonly adminsAndHrWithPasskey: number;
}

@Injectable()
export class SignInRules {
  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    private readonly prisma: PrismaService,
    private readonly passkeys: PasskeyStore,
  ) {}

  public async rule(tenantId: TenantId): Promise<PasswordRule> {
    const row = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityOrganisationSignIn.findUnique({ where: { tenantId } }),
    );
    return isPasswordRule(row?.passwordRule) ? row.passwordRule : 'everyone';
  }

  public async setRule(tenantId: TenantId, rule: PasswordRule, by: string): Promise<void> {
    await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityOrganisationSignIn.upsert({
        where: { tenantId },
        create: { tenantId, passwordRule: rule, updatedBy: by },
        update: { passwordRule: rule, updatedBy: by, updatedAt: new Date() },
      }),
    );
  }

  /**
   * Whether a password this person just proved must still be refused, because this organisation
   * asks them to use their passkey. `member` is the account in the organisation being signed in to;
   * `home` holds the credential (the same account unless it is a linked membership, ADR-0010).
   */
  public async passwordRefused(
    member: { readonly tenantId: TenantId; readonly userId: UserId },
    home: { readonly tenantId: TenantId; readonly userId: UserId },
  ): Promise<boolean> {
    const rule = await this.rule(member.tenantId);
    if (rule === 'everyone') return false;
    if ((await this.passkeys.count(home.tenantId, home.userId)) === 0) return false;
    if (await this.inSetupGrace(home)) return false;
    if (rule === 'passkey-holders') return true;
    return this.adminOrHr(member.tenantId, member.userId);
  }

  /** Whether this organisation's rule covers this person's password (ignoring the setup grace). */
  public async covers(
    member: { readonly tenantId: TenantId; readonly userId: UserId },
    home: { readonly tenantId: TenantId; readonly userId: UserId },
  ): Promise<boolean> {
    const rule = await this.rule(member.tenantId);
    if (rule === 'everyone') return false;
    if ((await this.passkeys.count(home.tenantId, home.userId)) === 0) return false;
    return rule === 'passkey-holders' || this.adminOrHr(member.tenantId, member.userId);
  }

  /**
   * Whether this account is an administrator or holds an HR, payroll or salary role here: a product
   * administration grant held now, or one of Munaxa Work's privileged roles, or a role
   * `MFA_PRIVILEGED_ROLES` names (Control's operators).
   */
  public async adminOrHr(tenantId: TenantId, userId: UserId): Promise<boolean> {
    const grants = await this.security.productGrants.current(tenantId, userId);
    if (ADMINISTERED_PRODUCTS.some((product) => grants.includes(product.administrationGrant))) {
      return true;
    }
    const held = await this.security.roles.listAssignments(tenantId, userId);
    return held.some(
      (assignment) =>
        ADMIN_AND_HR_ROLES.has(assignment.roleId) ||
        this.security.mfaPolicy.isPrivilegedRole(assignment.roleId),
    );
  }

  /**
   * A setup code was spent for this credential (owner rule 3): for `SETUP_GRACE_MS` its new
   * password may sign in, so the person adds a passkey on the new phone; adding one closes the
   * window. `resetToken`: the reset token the code was exchanged for, the only one that may set a
   * password while the organisation asks for a passkey (security review L-1).
   */
  public async openSetupGrace(
    home: { readonly tenantId: TenantId; readonly userId: UserId },
    resetToken?: string,
  ): Promise<void> {
    await this.security.cache.set(
      this.graceKey(home),
      { at: Date.now(), token: resetToken === undefined ? '' : sha256Hex(resetToken) },
      { ttl: SETUP_GRACE_MS },
    );
  }

  public async closeSetupGrace(home: {
    readonly tenantId: TenantId;
    readonly userId: UserId;
  }): Promise<void> {
    await this.security.cache.delete(this.graceKey(home)).catch(() => false);
  }

  public async inSetupGrace(home: {
    readonly tenantId: TenantId;
    readonly userId: UserId;
  }): Promise<boolean> {
    return (await this.security.cache.get<unknown>(this.graceKey(home))) !== undefined;
  }

  /** Whether `resetToken` is the one the open setup code window was made for. */
  public async setupGraceToken(
    home: { readonly tenantId: TenantId; readonly userId: UserId },
    resetToken: string,
  ): Promise<boolean> {
    const grace = await this.security.cache.get<{ token?: unknown }>(this.graceKey(home));
    return (
      typeof grace === 'object' &&
      grace !== null &&
      typeof grace.token === 'string' &&
      grace.token !== '' &&
      grace.token === sha256Hex(resetToken)
    );
  }

  /**
   * How many people of this organisation have a passkey, for its administrator's settings page.
   * Active accounts only. A linked membership's passkeys are its home's. "Admins and HR" counts
   * direct role assignments (a role's own key or permissions), which is what the page needs to
   * show; the sign-in check itself (`adminOrHr`) resolves inherited grants too.
   */
  public async stats(tenantId: TenantId): Promise<SignInRuleStats> {
    const administrationGrants = ADMINISTERED_PRODUCTS.map(
      (product) => product.administrationGrant,
    );
    const roleKeys = [...ADMIN_AND_HR_ROLES];
    const rows = await this.prisma.withTenant(
      tenantId,
      (tx) =>
        tx.$queryRaw<
          { id: string; linked: boolean; own_passkeys: bigint; admin_or_hr: boolean }[]
        >`select a.id,
               a.linked_person_id is not null as linked,
               (select count(*) from identity_passkey p
                 where p.tenant_id = a.tenant_id and p.account_id = a.id) as own_passkeys,
               exists (select 1 from identity_role_assignment ra
                         join identity_role r on r.id = ra.role_id and r.tenant_id = ra.tenant_id
                        where ra.tenant_id = a.tenant_id and ra.account_id = a.id
                          and (ra.expires_at is null or ra.expires_at > now())
                          and (r.key = any(${roleKeys}::text[])
                               or r.permissions && ${administrationGrants}::text[])) as admin_or_hr
          from identity_account a
         where a.tenant_id = ${tenantId} and a.status = 'active'`,
    );
    let peopleWithPasskey = 0;
    let adminsAndHr = 0;
    let adminsAndHrWithPasskey = 0;
    for (const row of rows) {
      let has = Number(row.own_passkeys) > 0;
      if (row.linked) {
        const home = await this.security.homes.home(tenantId, row.id as UserId);
        has = home !== undefined && (await this.passkeys.count(home.tenantId, home.userId)) > 0;
      }
      if (has) peopleWithPasskey += 1;
      if (row.admin_or_hr) {
        adminsAndHr += 1;
        if (has) adminsAndHrWithPasskey += 1;
      }
    }
    return { people: rows.length, peopleWithPasskey, adminsAndHr, adminsAndHrWithPasskey };
  }

  /**
   * Remembers that `resetToken` came from a setup code, not an emailed link, for as long as such a
   * token can be used: an emailed reset removes the person's passkeys (owner, 14 Dec 2026), a setup
   * code's does not (it is how a person adds one on a new phone).
   */
  public async markSetupToken(resetToken: string): Promise<void> {
    await this.security.cache.set(this.setupTokenKey(resetToken), 1, { ttl: SETUP_TOKEN_MS });
  }

  public async fromSetupCode(resetToken: string): Promise<boolean> {
    return (await this.security.cache.get<unknown>(this.setupTokenKey(resetToken))) !== undefined;
  }

  private setupTokenKey(resetToken: string): string {
    return cacheKey('auth', 'passkey-setup-token', sha256Hex(resetToken));
  }

  private graceKey(home: { readonly tenantId: TenantId; readonly userId: UserId }): string {
    return cacheKey('auth', 'passkey-setup-grace', home.tenantId, home.userId);
  }
}
