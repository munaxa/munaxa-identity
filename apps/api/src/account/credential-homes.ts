import type { TenantId, UserId } from '@munaxa/types';

import type { PrismaService, TenantClient } from '../persistence/prisma.service.js';

/**
 * One account per person, a member of several organisations (ADR-0010).
 *
 * A person's credential (password, second factor, recovery codes, checked address) lives in one
 * account, their **home**. Every other organisation they joined holds a **linked membership**: an
 * account row of that organisation with its own id, roles and status and no credential. This class
 * answers the three questions the rest of Identity asks about that, each through one SECURITY
 * DEFINER function in migration `20261202090000_identity_person_memberships`, so no runtime query
 * ever reads accounts across organisations:
 *
 * - `home`: whose credential does this account use? Itself, or its person's home.
 * - `memberships`: which organisations does this person belong to? Only ever asked for the account
 *   that just proved its credential, or holds a live session.
 * - `signInHome`: where is this address's credential, for a sign-in that names no organisation?
 *
 * Every rule that changes a credential (password change, reset, second factor) acts on the home;
 * every rule about access (status, roles, sessions, tokens) acts on the membership.
 */

export interface CredentialHome {
  readonly tenantId: TenantId;
  readonly userId: UserId;
  /** True when the account asked about is a linked membership, and this is its person's home. */
  readonly linked: boolean;
}

/** The home credential's state, for a linked membership. */
export interface HomeCredentialState extends CredentialHome {
  readonly status: string;
  readonly tokenVersion: number;
  readonly mfaEnrolled: boolean;
  readonly mustChangePassword: boolean;
  readonly emailVerifiedAt: Date | null;
  readonly passwordUpdatedAt: Date | null;
  readonly identitySource: string;
}

export interface Membership {
  readonly tenantId: TenantId;
  readonly organisationKey: string;
  readonly organisationName: string;
  readonly accountId: UserId;
  readonly status: string;
  /** The account that holds the person's credential. */
  readonly home: boolean;
}

interface HomeRow {
  home_tenant_id: string;
  home_account_id: string;
  linked: boolean;
  status: string | null;
  token_version: number | null;
  mfa_enrolled: boolean | null;
  must_change_password: boolean | null;
  email_verified_at: Date | null;
  password_updated_at: Date | null;
  identity_source: string | null;
}

type Raw = Pick<TenantClient, '$queryRaw'>;

/** The home's state for a linked membership; `undefined` when the account or its home is gone. */
export const homeCredentialState = async (
  client: Raw,
  tenantId: string,
  accountId: string,
): Promise<HomeCredentialState | undefined> => {
  const rows = await client.$queryRaw<HomeRow[]>`
    select * from identity_credential_home(${tenantId}, ${accountId})`;
  const row = rows[0];
  if (row === undefined || !row.linked) return undefined;
  return {
    tenantId: row.home_tenant_id as TenantId,
    userId: row.home_account_id as UserId,
    linked: true,
    status: row.status ?? 'disabled',
    tokenVersion: row.token_version ?? 0,
    mfaEnrolled: row.mfa_enrolled === true,
    mustChangePassword: row.must_change_password === true,
    emailVerifiedAt: row.email_verified_at,
    passwordUpdatedAt: row.password_updated_at,
    identitySource: row.identity_source ?? 'local',
  };
};

export class CredentialHomes {
  public constructor(private readonly prisma: PrismaService) {}

  /**
   * The account whose credential `(tenantId, userId)` signs in with: itself, or for a linked
   * membership its person's home. `undefined` when the account does not exist, or it is a linked
   * membership whose home is gone (which nothing can sign in with).
   *
   * Runs outside any unit of work on purpose (a read the function makes in its own transaction), so
   * it can be asked from inside one organisation's unit of work about another's home.
   */
  public async home(tenantId: TenantId, userId: UserId): Promise<CredentialHome | undefined> {
    const rows = await this.prisma.$queryRaw<HomeRow[]>`
      select * from identity_credential_home(${tenantId}, ${userId})`;
    const row = rows[0];
    if (row === undefined) return undefined;
    if (row.linked && row.status === null) return undefined;
    return {
      tenantId: row.home_tenant_id as TenantId,
      userId: row.home_account_id as UserId,
      linked: row.linked,
    };
  }

  /** Every organisation this account's person belongs to, the home first. */
  public async memberships(tenantId: TenantId, userId: UserId): Promise<readonly Membership[]> {
    const rows = await this.prisma.$queryRaw<
      {
        tenant_id: string;
        organisation_key: string;
        organisation_name: string;
        account_id: string;
        status: string;
        home: boolean;
      }[]
    >`select * from identity_person_memberships(${tenantId}, ${userId})`;
    return rows.map((row) => ({
      tenantId: row.tenant_id as TenantId,
      organisationKey: row.organisation_key,
      organisationName: row.organisation_name,
      accountId: row.account_id as UserId,
      status: row.status,
      home: row.home,
    }));
  }

  /** Where this address's credential lives, for a sign-in that names no organisation. */
  public async signInHome(identifier: string): Promise<CredentialHome | undefined> {
    const rows = await this.prisma.$queryRaw<
      { home_tenant_id: string; home_account_id: string }[]
    >`select * from identity_sign_in_home(${identifier.trim().toLowerCase()})`;
    const row = rows[0];
    return row === undefined
      ? undefined
      : {
          tenantId: row.home_tenant_id as TenantId,
          userId: row.home_account_id as UserId,
          linked: false,
        };
  }

  /**
   * Turn an invitation into a linked membership of the person's existing account. Must run inside
   * the unit of work that consumed the invitation link, under its organisation (`withTenant`).
   */
  public async join(
    tx: Raw,
    tenantId: TenantId,
    userId: UserId,
    actor: string,
  ): Promise<'joined' | 'not-invitation' | 'no-account' | 'ambiguous' | 'unavailable'> {
    const rows = await tx.$queryRaw<{ result: string }[]>`
      select identity_join_organisation(${tenantId}, ${userId}, ${actor}) as result`;
    const result = rows[0]?.result;
    switch (result) {
      case 'joined':
      case 'no-account':
      case 'ambiguous':
      case 'unavailable':
        return result;
      default:
        return 'not-invitation';
    }
  }

  /**
   * Whether this address already has an account a person uses somewhere other than `tenantId`: the
   * one an invitation into `tenantId` would join. One boolean, never which organisation.
   */
  public async inUseElsewhere(tenantId: TenantId, email: string): Promise<boolean> {
    const rows = await this.prisma.$queryRaw<{ elsewhere: boolean }[]>`
      select identity_identifier_elsewhere(${tenantId}, ${email}) as elsewhere`;
    return rows[0]?.elsewhere === true;
  }
}
