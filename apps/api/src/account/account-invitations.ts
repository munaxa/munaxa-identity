import { randomBytes, randomUUID } from 'node:crypto';

import { defaultPasswordHasher, sha256Hex } from '@munaxa/crypto';
import { cacheKey, type CorrelationId, type TenantId, type UserId } from '@munaxa/types';

import type { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import { SsoDirectory } from '../sso/sso-directory.js';
import { domainOf } from '../sso/providers.js';
import type { EmailLocale, InvitingProduct } from '../delivery/messages.js';
import { isWithoutEmail, withoutEmailIdentifier, type EmployeeNumber } from './employee-numbers.js';

/**
 * Inviting a person into an organisation's Munaxa sign-in: the building blocks every inviter uses
 * (identity#38's rules, shared rather than copied, Work walkthrough C-1).
 *
 * Two callers compose them, each with its own authentication and its own answer:
 *
 * - `POST /api/auth/oidc/accounts` (School, Docs): an OIDC client invites into its own
 *   organisation (`OidcAccountsService`);
 * - `POST /api/auth/organisation/products/work/accounts` (Munaxa Work): an organisation's own
 *   administrator, through the product, adds a login (`OrganisationAccountsService`);
 *
 * and the operator's `work-customer-create` invites a new customer's owner the same way.
 *
 * The rules, wherever they are called from:
 *
 * - **Nobody chooses a password for anybody.** A new local account gets a random password nobody
 *   knows (`unusablePassword`); the person chooses their own through the emailed link, which also
 *   marks the address checked. Until then the account cannot sign in.
 * - **An existing person is not taken over.** An account is invited again only while nobody has
 *   used it (`unusedInvitation`): made by an invitation and no password set since. No existing
 *   password, status or binding is changed here.
 * - **Company sign-in wins** for an address on a domain an enabled connection of this
 *   organisation owns; a domain another organisation's connection owns is refused.
 * - **At most one email per address per organisation per window** (`claimSend`), so a resend
 *   button is not a way to flood a mailbox.
 */

/** One invitation email per address and organisation in this window, whatever the outcome. */
export const INVITE_INTERVAL_MS = 10 * 60 * 1_000;

/** Same shape the rest of Identity accepts for an email identifier, bounded. */
const EMAIL = /^[^\s@<>"]{1,64}@[^\s@<>"]+\.[^\s@<>"]+$/;

/** `createdBy` prefixes of accounts an invitation made, which may therefore be invited again. */
const INVITERS = ['oidc-client:', 'organisation-api:', 'operator-invite:'] as const;

export interface InvitedAddress {
  /** As typed, trimmed: stored and written to. */
  readonly identifier: string;
  /** Lower-cased: the only form ever matched. */
  readonly email: string;
}

/**
 * Where a product's people open it, from the client's own registered redirect address (operator
 * configuration, never a request): its origin, and for Docs the page that names the organisation.
 * `undefined` for a client with no https address.
 */
export const productHomeOf = (
  client: { readonly redirectUris: readonly string[] },
  product: InvitingProduct | undefined,
  organisation: string,
): string | undefined => {
  const registered = client.redirectUris
    .map((uri) => {
      try {
        return new URL(uri);
      } catch {
        return undefined;
      }
    })
    .find((url) => url?.protocol === 'https:');
  if (registered === undefined) return undefined;
  // Docs' Munaxa sign-in page: one button, and Munaxa finds the person's organisation (docs#219).
  if (product === 'docs') return new URL('/login/company', registered.origin).toString();
  void organisation;
  return `${registered.origin}/`;
};

/**
 * Where a product opens for an organisation, from the configured clients alone: that product's
 * client bound to this organisation, else its client that serves many. `undefined` when none.
 */
export const productHomeFor = (
  clients: readonly {
    readonly clientId: string;
    readonly organisation: string;
    readonly redirectUris: readonly string[];
  }[],
  product: InvitingProduct | undefined,
  organisation: string | undefined,
): string | undefined => {
  if (product === undefined) return undefined;
  const own = clients.filter((client) => client.clientId.split('-')[0] === product);
  const key = organisation?.trim().toLowerCase();
  const client =
    own.find(
      (candidate) => key !== undefined && candidate.organisation.trim().toLowerCase() === key,
    ) ?? own.find((candidate) => candidate.organisation === '*');
  return client === undefined ? undefined : productHomeOf(client, product, organisation ?? '');
};

/** The address, if it is one an invitation can be sent to. */
export const invitableAddress = (raw: unknown): InvitedAddress | undefined => {
  const identifier = typeof raw === 'string' ? raw.trim() : '';
  const email = identifier.toLowerCase();
  if (identifier.length > 254 || !EMAIL.test(identifier) || domainOf(email) === undefined) {
    return undefined;
  }
  return { identifier, email };
};

/** A display name: printable, trimmed, at most 200 characters. Anything else is no name. */
export const displayNameOf = (raw: unknown): string | undefined => {
  if (typeof raw !== 'string') return undefined;
  const name = raw.trim().replace(/\s+/g, ' ');
  if (name === '' || name.length > 200 || /[\u0000-\u001f\u007f-\u009f]/.test(name)) {
    return undefined;
  }
  return name;
};

export const localeOf = (raw: unknown): EmailLocale | undefined =>
  raw === 'ar' || raw === 'en' ? raw : undefined;

export interface ExistingAccount {
  readonly id: UserId;
  /** The address, or `employee:<id>` for an account with no email address (ADR-0015). */
  readonly identifier?: string | undefined;
  readonly employeeNumber?: string | null | undefined;
  readonly status: string;
  readonly identitySource: string;
  readonly passwordHash: string | null;
  readonly emailVerifiedAt: Date | null;
  readonly createdBy: string | null;
  readonly passwordUpdatedAt: Date | null;
  readonly createdAt: Date;
  readonly displayName: string | null;
  readonly locale: string | null;
}

/**
 * Whether an account is an invitation nobody has used yet: an inviter made it, its address is not
 * checked, it has a (random) password and nobody set one since. Only such an account is ever sent
 * a link by an inviter; an account an operator made, or one in use, never is.
 */
export const unusedInvitation = (account: ExistingAccount): boolean =>
  INVITERS.some((prefix) => account.createdBy?.startsWith(prefix) === true) &&
  account.status === 'active' &&
  account.identitySource === 'local' &&
  account.emailVerifiedAt === null &&
  account.passwordHash !== null &&
  (account.passwordUpdatedAt === null ||
    account.passwordUpdatedAt.getTime() <= account.createdAt.getTime() + 60_000);

export interface NewAccount {
  readonly tenantId: TenantId;
  readonly address: InvitedAddress;
  /** `oidc-client:<id>`, `organisation-api:<product>:<administrator>` or `operator-invite:<ref>`. */
  readonly createdBy: string;
  readonly displayName?: string | undefined;
  readonly locale?: EmailLocale | undefined;
}

export interface InvitationDelivery {
  readonly tenantId: TenantId;
  readonly organisation: string;
  readonly identifier: string;
  readonly invitedBy: string;
  readonly correlationId: CorrelationId;
  readonly product?: InvitingProduct | undefined;
  readonly locale?: EmailLocale | undefined;
}

export class AccountInvitations {
  private readonly sso: SsoDirectory;

  public constructor(
    private readonly security: SecurityStack,
    private readonly prisma: PrismaService,
  ) {
    this.sso = new SsoDirectory(prisma);
  }

  /** Whether an invitation link can be delivered at all on this deployment. */
  public get deliverable(): boolean {
    return this.security.recovery.availability === 'available';
  }

  /**
   * Take this address's one email in the window. `false`: one was sent (or tried) recently. Keyed by
   * a digest of organisation and address, never by an account, so it says nothing about which
   * addresses exist.
   */
  public claimSend(tenantId: TenantId, email: string): Promise<boolean> {
    return this.security.cache.setIfAbsent(
      cacheKey('oidc', 'invite', sha256Hex(`${tenantId}\n${email}`)),
      1,
      { ttl: INVITE_INTERVAL_MS },
    );
  }

  /**
   * Gives the window back after an email that did not leave (review 02 Addendum 1, A1-6): nothing
   * reached the mailbox, and the earlier links are already dead, so the administrator may retry
   * at once instead of leaving the person with no live link for ten minutes.
   */
  public async releaseSend(tenantId: TenantId, email: string): Promise<void> {
    await this.security.cache.delete(
      cacheKey('oidc', 'invite', sha256Hex(`${tenantId}\n${email}`)),
    );
  }

  public async find(tenantId: TenantId, email: string): Promise<ExistingAccount | undefined> {
    return this.findWhere(tenantId, { identifierNormalized: email });
  }

  public async findById(tenantId: TenantId, id: string): Promise<ExistingAccount | undefined> {
    return this.findWhere(tenantId, { id });
  }

  /** The account holding this employee number here (ADR-0015). */
  public async findByEmployeeNumber(
    tenantId: TenantId,
    number: EmployeeNumber,
  ): Promise<ExistingAccount | undefined> {
    return this.findWhere(tenantId, { employeeNumberNormalized: number.normalized });
  }

  /**
   * Whether this address signs in to another organisation already. One boolean from a function
   * that reads nothing else (migration 20261130120000); never which organisation.
   */
  public async elsewhere(tenantId: TenantId, email: string): Promise<boolean> {
    const rows = await this.prisma.$queryRaw<{ elsewhere: boolean }[]>`
      select identity_identifier_elsewhere(${tenantId}, ${email}) as elsewhere`;
    return rows[0]?.elsewhere === true;
  }

  /** The enabled company sign-in connection that owns this address's domain, if any. */
  public connectionFor(
    email: string,
  ): Promise<{ readonly id: string; readonly tenantId: string } | undefined> {
    return this.sso.forEmail(email);
  }

  /** A password-less account bound to a company connection at first company sign-in. */
  public async createFederated(
    account: NewAccount,
    connectionId: string,
  ): Promise<UserId | undefined> {
    const id = randomUUID() as UserId;
    const made = await createOnce(() =>
      this.prisma.withTenant(account.tenantId, (tx) =>
        tx.identityAccount.create({
          data: {
            ...this.common(account, id),
            passwordHash: null,
            identitySource: 'federated',
            identityProviderId: connectionId,
            externalId: null,
          },
        }),
      ),
    );
    return made ? id : undefined;
  }

  /**
   * A local account with a password nobody knows, never shown or stored anywhere but as this hash:
   * it cannot sign in until its owner chooses a password through the invitation. `undefined` when
   * another request made the same account first (unique key).
   */
  public async createLocal(account: NewAccount): Promise<UserId | undefined> {
    const id = randomUUID() as UserId;
    const unusable = await defaultPasswordHasher.hash(randomBytes(48).toString('base64url'));
    const made = await createOnce(() =>
      this.prisma.withTenant(account.tenantId, (tx) =>
        tx.identityAccount.create({
          data: {
            ...this.common(account, id),
            passwordHash: unusable,
            passwordAlgorithm: unusable.split('$')[1] ?? 'unknown',
            identitySource: 'local',
          },
        }),
      ),
    );
    return made ? id : undefined;
  }

  /**
   * A local account with no email address (ADR-0015): its identifier is `employee:<id>`, it signs in
   * only with its organisation and `employeeNumber`, and its password is one nobody knows until the
   * person sets theirs with a setup code from their administrator. `undefined` when another
   * request took the number first (unique key).
   */
  public async createWithoutEmail(account: {
    readonly tenantId: TenantId;
    readonly employeeNumber: EmployeeNumber;
    readonly createdBy: string;
    readonly displayName?: string | undefined;
    readonly locale?: EmailLocale | undefined;
  }): Promise<UserId | undefined> {
    const id = randomUUID() as UserId;
    const identifier = withoutEmailIdentifier(id);
    const unusable = await defaultPasswordHasher.hash(randomBytes(48).toString('base64url'));
    const made = await createOnce(() =>
      this.prisma.withTenant(account.tenantId, (tx) =>
        tx.identityAccount.create({
          data: {
            ...this.common(
              {
                tenantId: account.tenantId,
                address: { identifier, email: identifier },
                createdBy: account.createdBy,
                displayName: account.displayName,
                locale: account.locale,
              },
              id,
            ),
            employeeNumber: account.employeeNumber.number,
            employeeNumberNormalized: account.employeeNumber.normalized,
            passwordHash: unusable,
            passwordAlgorithm: unusable.split('$')[1] ?? 'unknown',
            identitySource: 'local',
          },
        }),
      ),
    );
    return made ? id : undefined;
  }

  /**
   * Give an account of this organisation an employee number, change it, or (`undefined`) take it
   * away. `taken`: another account here has it. An account with no email address keeps one always.
   */
  public async setEmployeeNumber(
    tenantId: TenantId,
    id: UserId,
    number: EmployeeNumber | undefined,
    updatedBy: string,
  ): Promise<'set' | 'unchanged' | 'taken' | 'required' | 'not-found'> {
    return this.prisma.withTenant(tenantId, async (tx) => {
      const row = await tx.identityAccount.findFirst({
        where: { tenantId, id },
        select: { identifier: true, employeeNumber: true },
      });
      if (row === null) return 'not-found';
      if (number === undefined && isWithoutEmail(row.identifier)) return 'required';
      if ((row.employeeNumber ?? undefined) === number?.number) return 'unchanged';
      if (number !== undefined) {
        const holder = await tx.identityAccount.findFirst({
          where: { tenantId, employeeNumberNormalized: number.normalized, NOT: { id } },
          select: { id: true },
        });
        if (holder !== null) return 'taken';
      }
      try {
        await tx.identityAccount.updateMany({
          where: { tenantId, id },
          data: {
            employeeNumber: number?.number ?? null,
            employeeNumberNormalized: number?.normalized ?? null,
            updatedBy,
          },
        });
      } catch (error) {
        if ((error as { code?: string }).code === 'P2002') return 'taken';
        throw error;
      }
      return 'set';
    });
  }

  /**
   * Fill in a name or language an account does not have yet. Never overwrites one: what the person
   * or an earlier inviter recorded stands.
   */
  public async completeProfile(
    tenantId: TenantId,
    id: UserId,
    profile: {
      readonly displayName?: string | undefined;
      readonly locale?: EmailLocale | undefined;
    },
  ): Promise<void> {
    if (profile.displayName !== undefined) {
      await this.prisma.withTenant(tenantId, (tx) =>
        tx.identityAccount.updateMany({
          where: { tenantId, id, displayName: null },
          data: { displayName: profile.displayName ?? null },
        }),
      );
    }
    if (profile.locale !== undefined) {
      await this.prisma.withTenant(tenantId, (tx) =>
        tx.identityAccount.updateMany({
          where: { tenantId, id, locale: null },
          data: { locale: profile.locale ?? null },
        }),
      );
    }
  }

  /**
   * Tell somebody who already has an account here that a product was added for them (owner test
   * of 23 Dec 2026): a customer's admin given Docs and then Work otherwise hears only about Docs.
   * At most one notice per address, organisation and product in the invitation window, so a
   * product's retry is not a way to flood a mailbox. `false` when none was sent.
   */
  public async notifyAccess(
    tenantId: TenantId,
    account: ExistingAccount,
    access: { readonly product: InvitingProduct | undefined; readonly link: string | undefined },
    correlationId: CorrelationId,
  ): Promise<boolean> {
    if (access.product === undefined || access.link === undefined) return false;
    const email = account.identifier?.trim().toLowerCase();
    if (email === undefined || !EMAIL.test(email)) return false;
    if (!(await this.claimAccessNotice(tenantId, email, access.product))) return false;
    return this.security.recovery.notifyProductAccess(tenantId, account.id, correlationId, {
      product: access.product,
      link: access.link,
    });
  }

  /**
   * Take this address's one product notice in the window. An invitation that named the product
   * takes it too, so a product's retry after its own invitation sends nothing more.
   */
  public claimAccessNotice(
    tenantId: TenantId,
    email: string,
    product: InvitingProduct | undefined,
  ): Promise<boolean> {
    return this.security.cache.setIfAbsent(
      cacheKey(
        'oidc',
        'access',
        sha256Hex(`${tenantId}\n${email.trim().toLowerCase()}\n${product ?? ''}`),
      ),
      1,
      { ttl: INVITE_INTERVAL_MS },
    );
  }

  /** Email the invitation link (`PasswordRecovery.invite`): `sent` is the only success. */
  public send(delivery: InvitationDelivery): ReturnType<SecurityStack['recovery']['invite']> {
    return this.security.recovery.invite(delivery);
  }

  private common(account: NewAccount, id: UserId) {
    return {
      id,
      tenantId: account.tenantId,
      identifier: account.address.identifier,
      identifierNormalized: account.address.email,
      status: 'active' as const,
      displayName: account.displayName ?? null,
      locale: account.locale ?? null,
      createdBy: account.createdBy,
      updatedBy: account.createdBy,
    };
  }

  private async findWhere(
    tenantId: TenantId,
    where:
      | { readonly identifierNormalized: string }
      | { readonly id: string }
      | { readonly employeeNumberNormalized: string },
  ): Promise<ExistingAccount | undefined> {
    const row = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityAccount.findFirst({
        where: { tenantId, ...where },
        select: {
          id: true,
          identifier: true,
          employeeNumber: true,
          status: true,
          identitySource: true,
          passwordHash: true,
          emailVerifiedAt: true,
          createdBy: true,
          passwordUpdatedAt: true,
          createdAt: true,
          displayName: true,
          locale: true,
        },
      }),
    );
    return row === null ? undefined : { ...row, id: row.id as UserId };
  }
}

/** Run a create; `false` when another request made the same account first (unique key). */
const createOnce = async (create: () => Promise<unknown>): Promise<boolean> => {
  try {
    await create();
    return true;
  } catch (error) {
    if ((error as { code?: string }).code === 'P2002') return false;
    throw error;
  }
};

/**
 * Whether this account is **in use** for its address, as seen from any other organisation: every
 * account except an invitation nobody has used, whoever made it; status does not matter. Since
 * ADR-0010 this no longer refuses anything: it decides whether an invitation elsewhere joins this
 * account, so it must never pick an account nobody can sign in to yet. An operator's unused
 * invitation (a new customer's owner) used to count, which let a join elsewhere make it the
 * person's home and left them unable to use either link (review R-3). The same rule as
 * `identity_identifier_elsewhere` (migration 20261202090000); the integration suite checks both.
 */
export const reservesAddress = (account: ExistingAccount): boolean =>
  !(
    INVITERS.some((prefix) => account.createdBy?.startsWith(prefix) === true) &&
    account.identitySource === 'local' &&
    account.emailVerifiedAt === null &&
    account.passwordHash !== null &&
    (account.passwordUpdatedAt === null ||
      account.passwordUpdatedAt.getTime() <= account.createdAt.getTime() + 60_000)
  );
