import { randomUUID } from 'node:crypto';

import { Injectable } from '@nestjs/common';
import type { TenantId, UserId } from '@munaxa/types';

import { PrismaService } from '../persistence/prisma.service.js';

/**
 * The passkeys of people's credentials (ADR-0018), in `identity_passkey`.
 *
 * A passkey belongs to the person's **home** account (ADR-0010), like their password: whoever
 * calls this with a linked membership first asks `CredentialHomes.home`. Every statement runs inside
 * `withTenant`, under row-level security, except `owner`, which reads the directory through
 * `identity_passkey_owner` because a passkey sign-in knows no organisation yet.
 */
export interface StoredPasskey {
  readonly id: string;
  readonly tenantId: TenantId;
  readonly accountId: UserId;
  /** base64url. */
  readonly credentialId: string;
  readonly publicKey: Uint8Array;
  readonly signCount: number;
  readonly transports: readonly string[];
  readonly aaguid: string | null;
  readonly deviceType: 'singleDevice' | 'multiDevice';
  readonly backedUp: boolean;
  readonly name: string;
  readonly addedVia: 'web' | 'app' | 'setup-code';
  readonly createdAt: Date;
  readonly lastUsedAt: Date | null;
}

export interface NewPasskey {
  readonly tenantId: TenantId;
  readonly accountId: UserId;
  readonly credentialId: string;
  readonly publicKey: Uint8Array;
  readonly signCount: number;
  readonly transports: readonly string[];
  readonly aaguid: string | undefined;
  readonly deviceType: 'singleDevice' | 'multiDevice';
  readonly backedUp: boolean;
  readonly name: string;
  readonly addedVia: 'web' | 'app' | 'setup-code';
}

/** At most this many passkeys per person: more than anyone's phones, laptops and keys. */
export const PASSKEYS_PER_PERSON = 20;

type Row = {
  id: string;
  tenantId: string;
  accountId: string;
  credentialId: string;
  publicKey: Uint8Array;
  signCount: bigint;
  transports: string[];
  aaguid: string | null;
  deviceType: string;
  backedUp: boolean;
  name: string;
  addedVia: string;
  createdAt: Date;
  lastUsedAt: Date | null;
};

const stored = (row: Row): StoredPasskey => ({
  id: row.id,
  tenantId: row.tenantId as TenantId,
  accountId: row.accountId as UserId,
  credentialId: row.credentialId,
  publicKey: new Uint8Array(row.publicKey),
  signCount: Number(row.signCount),
  transports: row.transports,
  aaguid: row.aaguid,
  deviceType: row.deviceType === 'multiDevice' ? 'multiDevice' : 'singleDevice',
  backedUp: row.backedUp,
  name: row.name,
  addedVia: row.addedVia === 'app' ? 'app' : row.addedVia === 'setup-code' ? 'setup-code' : 'web',
  createdAt: row.createdAt,
  lastUsedAt: row.lastUsedAt,
});

/** A Postgres unique violation: the credential id is already some passkey's, anywhere. */
const isUniqueViolation = (error: unknown): boolean => {
  const code = (error as { code?: unknown } | null)?.code;
  const meta = (error as { meta?: { code?: unknown } } | null)?.meta;
  return code === 'P2002' || code === '23505' || meta?.code === '23505';
};

@Injectable()
export class PasskeyStore {
  public constructor(private readonly prisma: PrismaService) {}

  public async list(tenantId: TenantId, accountId: UserId): Promise<readonly StoredPasskey[]> {
    const rows = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityPasskey.findMany({
        where: { tenantId, accountId },
        orderBy: { createdAt: 'asc' },
      }),
    );
    return rows.map(stored);
  }

  public async count(tenantId: TenantId, accountId: UserId): Promise<number> {
    return this.prisma.withTenant(tenantId, (tx) =>
      tx.identityPasskey.count({ where: { tenantId, accountId } }),
    );
  }

  /** Where a passkey belongs, by its credential id, in an active organisation; or nothing. */
  public async owner(
    credentialId: string,
  ): Promise<{ readonly tenantId: TenantId; readonly accountId: UserId } | undefined> {
    const rows = await this.prisma.$queryRaw<{ tenant_id: string; account_id: string }[]>`
      select * from identity_passkey_owner(${credentialId})`;
    const row = rows[0];
    return row === undefined
      ? undefined
      : { tenantId: row.tenant_id as TenantId, accountId: row.account_id as UserId };
  }

  public async find(tenantId: TenantId, credentialId: string): Promise<StoredPasskey | undefined> {
    const row = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityPasskey.findFirst({ where: { tenantId, credentialId } }),
    );
    return row === null ? undefined : stored(row);
  }

  /**
   * Save a new passkey. `duplicate`: this credential is already a passkey (of this person or,
   * however unlikely, anyone). `full`: the person already has {@link PASSKEYS_PER_PERSON}.
   */
  public async add(passkey: NewPasskey): Promise<StoredPasskey | 'duplicate' | 'full'> {
    try {
      return await this.prisma.withTenant(passkey.tenantId, async (tx) => {
        // Serialise additions for one person, so two at once cannot pass the count together.
        await tx.$executeRaw`select 1 from identity_account
          where tenant_id = ${passkey.tenantId} and id = ${passkey.accountId} for update`;
        const held = await tx.identityPasskey.count({
          where: { tenantId: passkey.tenantId, accountId: passkey.accountId },
        });
        if (held >= PASSKEYS_PER_PERSON) return 'full' as const;
        const row = await tx.identityPasskey.create({
          data: {
            id: randomUUID(),
            tenantId: passkey.tenantId,
            accountId: passkey.accountId,
            credentialId: passkey.credentialId,
            publicKey: Buffer.from(passkey.publicKey),
            signCount: BigInt(passkey.signCount),
            transports: [...passkey.transports],
            aaguid: passkey.aaguid ?? null,
            deviceType: passkey.deviceType,
            backedUp: passkey.backedUp,
            name: passkey.name,
            addedVia: passkey.addedVia,
          },
        });
        return stored(row);
      });
    } catch (error) {
      if (isUniqueViolation(error)) return 'duplicate';
      throw error;
    }
  }

  /**
   * Record a sign-in with this passkey. The counter only moves forward: an authenticator that
   * keeps one (most synced passkeys send 0 for ever) must send a larger number each time, and a
   * smaller or equal non-zero one means a copy of the key exists (`verifyAuthenticationResponse`
   * refuses that before this is reached). The update is conditional on the counter read, so two
   * sign-ins with one counter value cannot both be recorded.
   */
  public async recordUse(
    tenantId: TenantId,
    id: string,
    previousCount: number,
    newCount: number,
    backedUp: boolean,
  ): Promise<boolean> {
    const updated = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityPasskey.updateMany({
        where: { tenantId, id, signCount: BigInt(previousCount) },
        data: { signCount: BigInt(newCount), lastUsedAt: new Date(), backedUp },
      }),
    );
    return updated.count === 1;
  }

  public async rename(
    tenantId: TenantId,
    accountId: UserId,
    id: string,
    name: string,
  ): Promise<boolean> {
    const updated = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityPasskey.updateMany({ where: { tenantId, accountId, id }, data: { name } }),
    );
    return updated.count === 1;
  }

  public async remove(tenantId: TenantId, accountId: UserId, id: string): Promise<boolean> {
    const removed = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityPasskey.deleteMany({ where: { tenantId, accountId, id } }),
    );
    return removed.count === 1;
  }

  /** Every passkey of this account; inside the caller's unit of work when there is one. */
  public async removeAll(tenantId: TenantId, accountId: UserId): Promise<number> {
    const removed = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityPasskey.deleteMany({ where: { tenantId, accountId } }),
    );
    return removed.count;
  }
}
