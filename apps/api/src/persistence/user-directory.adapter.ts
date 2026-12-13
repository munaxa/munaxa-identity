import type { AccountStatus, CredentialRecord, UserDirectoryPort } from '@munaxa/interfaces';
import type { TenantId, UserId } from '@munaxa/types';

import { homeCredentialState } from '../account/credential-homes.js';
import type { PrismaService, TenantClient } from './prisma.service.js';

/**
 * Accounts, as Platform's `CredentialRecord` projection of them.
 *
 * One property here is a security control rather than a detail: **`findByIdentifier` must cost the
 * same whether or not the account exists.** `LoginService` verifies against a dummy hash on the
 * miss path so the *password* comparison is constant-time, but a directory that short-circuits
 * earlier — an index probe that returns in a microsecond versus a row read that does not — narrows
 * that defence back down. A single indexed lookup on `(tenant_id, identifier_normalized)` is the
 * same query shape either way, which is why the normalised column exists and why nothing here
 * branches before the query.
 *
 * **A linked membership** (ADR-0010) is projected with its person's home credential, so every check
 * Platform and Identity make against this record holds the membership to the credential it signs in
 * with:
 *
 * - `passwordHash` is **null**: nothing verifies a password against a membership. Sign-in checks the
 *   home's (`AuthService`), so a Platform call that reached a membership directly fails closed.
 * - `status` is the membership's own unless the home is not active, in which case it is the home's:
 *   a person disabled at home is disabled everywhere; an organisation disabling its membership
 *   affects that organisation only.
 * - `tokenVersion` is the membership's **plus** the home's. Both only ever increase, so a password
 *   change, reset, factor change or disablement at home moves the version of every membership, and
 *   every token and session minted before it fails its next check; a bump of the membership alone
 *   moves only that organisation's.
 * - `mfaEnrolled` and `mustChangePassword` are the home's: the factor is the person's.
 */
export class PrismaUserDirectory implements UserDirectoryPort {
  public constructor(private readonly prisma: PrismaService) {}

  public async findByIdentifier(
    tenantId: TenantId,
    identifier: string,
  ): Promise<CredentialRecord | undefined> {
    return this.prisma.withTenant(tenantId, async (tx) => {
      const row = await tx.identityAccount.findFirst({
        where: { tenantId, identifierNormalized: identifier.trim().toLowerCase() },
      });
      return row === null ? undefined : projected(tx, row);
    });
  }

  public async findById(tenantId: TenantId, userId: UserId): Promise<CredentialRecord | undefined> {
    return this.prisma.withTenant(tenantId, async (tx) => {
      const row = await tx.identityAccount.findFirst({ where: { tenantId, id: userId } });
      return row === null ? undefined : projected(tx, row);
    });
  }

  public async updatePasswordHash(
    tenantId: TenantId,
    userId: UserId,
    passwordHash: string,
  ): Promise<void> {
    // Never on a linked membership (the constraint would refuse it too): its password is its home's,
    // and changes there (`CredentialHomes.home`).
    await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityAccount.updateMany({
        where: { tenantId, id: userId, linkedPersonId: null },
        data: {
          passwordHash,
          passwordAlgorithm: algorithmOf(passwordHash),
          passwordUpdatedAt: new Date(),
          mustChangePassword: false,
        },
      }),
    );
  }

  /**
   * Advance the token version, invalidating every token minted before now.
   *
   * `increment` rather than read-then-write: two administrators disabling an account at once must
   * not both read 3 and both write 4, leaving tokens carrying 4 valid.
   */
  public async incrementTokenVersion(tenantId: TenantId, userId: UserId): Promise<number> {
    return this.prisma.withTenant(tenantId, async (tx) => {
      const updated = await tx.identityAccount.update({
        where: { id: userId },
        data: { tokenVersion: { increment: 1 } },
        select: { tokenVersion: true, linkedPersonId: true },
      });
      if (updated.linkedPersonId === null) return updated.tokenVersion;
      const home = await homeCredentialState(tx, tenantId, userId);
      return updated.tokenVersion + (home?.tokenVersion ?? 0);
    });
  }

  public async setStatus(tenantId: TenantId, userId: UserId, status: AccountStatus): Promise<void> {
    await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityAccount.updateMany({
        where: { tenantId, id: userId },
        data: {
          status: storedStatus(status),
          // A disable from here (operator-cli, an automatic lockdown) is never one an organisation
          // may lift: it overwrites the organisation's block marker (`OrganisationSignInBlockService`,
          // which writes its marker after this), so "let them sign in again" refuses it (review L-4).
          ...(status === 'disabled'
            ? { disabledAt: new Date(), updatedBy: 'system:lockdown' }
            : {}),
        },
      }),
    );
  }
}

/** The enum PostgreSQL holds cannot contain a hyphen, so one value is spelled differently there. */
const storedStatus = (
  status: AccountStatus,
): 'active' | 'disabled' | 'locked' | 'pending_verification' =>
  status === 'pending-verification' ? 'pending_verification' : status;

const platformStatus = (status: string): AccountStatus =>
  status === 'pending_verification' ? 'pending-verification' : (status as AccountStatus);

/** Encoded hashes carry their algorithm as a prefix; this records which one wrote the row. */
const algorithmOf = (encoded: string): string => encoded.split('$')[1] ?? 'unknown';

interface AccountRow {
  id: string;
  linkedPersonId: string | null;
  tenantId: string;
  identifier: string;
  passwordHash: string | null;
  status: string;
  tokenVersion: number;
  mfaEnrolled: boolean;
  mustChangePassword: boolean;
  passwordUpdatedAt: Date | null;
}

/** The record Platform sees: the row itself, or for a linked membership its home's credential. */
const projected = async (tx: TenantClient, row: AccountRow): Promise<CredentialRecord> => {
  if (row.linkedPersonId === null) return credentialOf(row);
  const home = await homeCredentialState(tx, row.tenantId, row.id);
  if (home === undefined) {
    // The home is gone: nothing can sign in as this membership.
    return { ...credentialOf(row), passwordHash: null, status: 'disabled', mfaEnrolled: false };
  }
  return {
    ...credentialOf(row),
    passwordHash: null,
    status: row.status !== 'active' ? platformStatus(row.status) : platformStatus(home.status),
    tokenVersion: row.tokenVersion + home.tokenVersion,
    mfaEnrolled: home.mfaEnrolled,
    mustChangePassword: home.mustChangePassword,
    ...(home.passwordUpdatedAt === null
      ? {}
      : { passwordUpdatedAt: home.passwordUpdatedAt.getTime() }),
  };
};

const credentialOf = (row: AccountRow): CredentialRecord => ({
  userId: row.id as UserId,
  tenantId: row.tenantId as TenantId,
  identifier: row.identifier,
  passwordHash: row.passwordHash,
  status: platformStatus(row.status),
  tokenVersion: row.tokenVersion,
  mfaEnrolled: row.mfaEnrolled,
  mustChangePassword: row.mustChangePassword,
  ...(row.passwordUpdatedAt === null ? {} : { passwordUpdatedAt: row.passwordUpdatedAt.getTime() }),
});
