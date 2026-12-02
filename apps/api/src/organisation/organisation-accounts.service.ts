import { Inject, Injectable } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import { sha256Hex } from '@munaxa/crypto';
import { cacheKey, toCorrelationId, type TenantId, type UserId } from '@munaxa/types';

import { SECURITY_STACK } from '../tokens.js';
import type { SecurityStack } from '../platform/security.js';
import { PrismaService } from '../persistence/prisma.service.js';
import {
  AccountInvitations,
  INVITE_INTERVAL_MS,
  displayNameOf,
  invitableAddress,
  localeOf,
  unusedInvitation,
  type ExistingAccount,
  type InvitedAddress,
} from '../account/account-invitations.js';
import type { InvitingProduct } from '../delivery/messages.js';
import {
  employeeNumberOf,
  isWithoutEmail,
  type EmployeeNumber,
} from '../account/employee-numbers.js';

import {
  OrganisationRolesService,
  type Administrator,
  type RoleChange,
  type RolesOutcome,
  type RolesRefusal,
} from './organisation-roles.service.js';
import { loginLabel, tellAdministrators } from './administrator-notice.js';

/**
 * Sign-in accounts in the caller's own organisation, added by its administrator through a product
 * (Munaxa Work walkthrough C-1; contract in `docs/runbooks/organisation-roles.md`).
 *
 *     POST   …/products/:product/accounts                         add (invite or link) a login
 *     GET    …/products/:product/accounts?ids=a,b                 who those accounts are
 *     POST   …/products/:product/accounts/:accountId/invitation   send the invitation again
 *     DELETE …/products/:product/accounts/:accountId/invitation   withdraw an unused invitation
 *
 * The caller is the same as for roles (`OrganisationRolesService.administrator`): the product's
 * credential, the administrator's own bearer token, the product's administration grant held now,
 * and a second factor. The read is the exception: any member holding the product's membership
 * read grant may see the people of their own organisation's product, without a second factor,
 * because that is what the product's own member list shows them.
 *
 * Adding a login follows identity#38's invitation rules exactly (`account-invitations.ts`): nobody
 * chooses a password, the emailed link marks the address checked, at most one email per address
 * per ten minutes, an account already in the organisation is linked rather than duplicated, and
 * one in use is never sent a link. Two rules are added because the caller is a person, not a
 * configured client:
 *
 * - **An address that already signs in elsewhere joins with that account** (ADR-0010). It is invited
 *   like any other address; its link offers to join this organisation with the existing account and
 *   changes nothing about it. Only a disabled account here, or a domain another organisation's
 *   company sign-in owns, answers `ACCOUNT_UNAVAILABLE`.
 * - **The default role is given in the same request, before any email**, through the role rules
 *   (`OrganisationRolesService.assign`: self-assignment, separation of duties, step-up for a
 *   privileged role, cookie size). A refused role sends nothing.
 *
 * Retrying is safe: the account found the second time is the one made the first time.
 */

export type AccountResult =
  | 'invited'
  | 'reinvited'
  | 'already-invited'
  | 'exists'
  | 'company-sign-in'
  /** A login with no email address (ADR-0015): the person sets a password with a setup code. */
  | 'without-email';

export interface AddedAccount {
  readonly accountId: string;
  readonly result: AccountResult;
  /** Whether the address is known to belong to the person (a used link, or company sign-in). */
  readonly emailVerified: boolean;
  readonly role?: { readonly key: string; readonly changed: boolean };
  /** 201 when this request created the account. */
  readonly created: boolean;
  /** The number the person signs in with, with the organisation (ADR-0015), when they have one. */
  readonly employeeNumber?: string;
}

export interface DirectoryEntry {
  readonly accountId: string;
  /** Null for a login with no email address (ADR-0015). */
  readonly email: string | null;
  /** The number the person signs in with, with the organisation; null when none. */
  readonly employeeNumber: string | null;
  readonly displayName: string | null;
  readonly status: string;
  readonly emailVerified: boolean;
  /** An invitation nobody has used yet: the person has not chosen a password. */
  readonly invitationPending: boolean;
}

/**
 * At most this many new accounts per organisation per UTC day through this API (Work security
 * review 02, S2-1, S2-4): enough for any real onboarding day, and a ceiling on how many addresses
 * one administrator (or a stolen session) can probe or email. Reaching it is logged as an alert.
 */
export const NEW_ACCOUNTS_PER_DAY = 200;

/**
 * At most this many emails again to one address per organisation per UTC day, by add or resend
 * (review 02 Addendum 2, L-1). Without it the ten-minute window alone allows 144 a day.
 */
export const REINVITES_PER_ADDRESS_PER_DAY = 5;

/** Whether an email may go out again to an address that already has an unused invitation here. */
type Reinvite = 'claimed' | 'recent';

/** At most this many accounts per directory read: one page of a member list. */
export const DIRECTORY_PAGE = 100;
const ACCOUNT_ID = /^[A-Za-z0-9_-]{1,64}$/;

const refuse = <T>(refusal: RolesRefusal): RolesOutcome<T> => ({ ok: false, refusal });
const ok = <T>(value: T): RolesOutcome<T> => ({ ok: true, value });

/** The job a product names a login for (Work: the employment number); only shown in a notice. */
const JOB = /^[\p{L}\p{N} ._/-]{1,40}$/u;
const jobOf = (value: unknown): string | undefined =>
  typeof value === 'string' && JOB.test(value.trim()) ? value.trim() : undefined;

const verified = (account: ExistingAccount): boolean =>
  account.emailVerifiedAt !== null || account.identitySource === 'federated';

@Injectable()
export class OrganisationAccountsService {
  private readonly invitations: AccountInvitations;

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(PrismaService) private readonly prisma: PrismaService,
    private readonly roles: OrganisationRolesService,
  ) {
    this.invitations = new AccountInvitations(security, prisma);
  }

  /**
   * Add a login: link the account this address already has in the organisation, or create one and
   * invite the person to choose a password. With `role`, give it first.
   */
  public async add(
    admin: Administrator,
    body: Readonly<Record<string, unknown>>,
  ): Promise<RolesOutcome<AddedAccount>> {
    const added = await this.addLogin(admin, body);
    // ADR-0016, owner decision of 2 Dec 2026: every login an employee-login caller gives is
    // emailed to the organisation's administrators, with who gave it, to whom and for which job.
    if (added.ok && admin.scope === 'employee-login') {
      const address = invitableAddress(body['email'])?.email;
      await tellAdministrators(this.security, this.prisma, admin, {
        action: 'login',
        login: loginLabel(
          address ?? added.value.employeeNumber ?? added.value.accountId,
          displayNameOf(body['displayName']),
        ),
        job: jobOf(body['job']),
      });
    }
    return added;
  }

  private async addLogin(
    admin: Administrator,
    body: Readonly<Record<string, unknown>>,
  ): Promise<RolesOutcome<AddedAccount>> {
    // ADR-0015: `employeeNumber` (optional) lets the person sign in with it and the organisation;
    // without an `email`, it is the only way they sign in.
    const rawNumber = body['employeeNumber'];
    const number = employeeNumberOf(rawNumber);
    if (rawNumber !== undefined && rawNumber !== null && number === undefined) {
      return this.refused(admin, 'invalid-employee-number', 'add');
    }
    const rawEmail = body['email'];
    const withoutEmail =
      (rawEmail === undefined || rawEmail === null || rawEmail === '') && number !== undefined;
    const address = withoutEmail ? undefined : invitableAddress(rawEmail);
    if (!withoutEmail && address === undefined) return this.refused(admin, 'invalid-email', 'add');
    const role = typeof body['role'] === 'string' ? body['role'] : undefined;
    if (role !== undefined && !role.startsWith(admin.product.rolePrefix)) {
      return this.refused(admin, 'role-not-found', 'add');
    }
    // An employee-login caller (Work walkthrough F5) adds employee logins and nothing else.
    if (admin.scope === 'employee-login' && role !== admin.product.employeeRole) {
      return this.refused(admin, 'forbidden', 'add');
    }
    // A sign-in number beside an address stays the administrator's (review M-2 of ADR-0015; F5
    // security review L-3): every number given is one more sign-in name to try.
    if (admin.scope === 'employee-login' && number !== undefined && !withoutEmail) {
      return this.refused(admin, 'forbidden', 'add');
    }
    const profile = {
      displayName: displayNameOf(body['displayName']),
      locale: localeOf(body['locale']),
    };
    if (address === undefined) {
      // `withoutEmail`, so `number` is set (checked above).
      return this.addWithoutEmail(admin, number as EmployeeNumber, profile, role);
    }
    // The number must be free, or already this address's, before anything is made or sent.
    if (number !== undefined) {
      const holder = await this.invitations.findByEmployeeNumber(admin.tenantId, number);
      const same = holder?.identifier?.trim().toLowerCase() === address.email;
      if (holder !== undefined && !same) {
        return this.refused(admin, 'employee-number-taken', 'add', holder.id);
      }
    }
    const found = await this.accountFor(admin, address, profile);
    if (!found.ok) return this.refused(admin, found.refusal, 'add');
    const { account, created } = found.value;
    // Audited when made, whatever happens next: a refused role must not leave an account nobody
    // recorded (Work security review 02, S2-5).
    if (created) await this.record(admin, 'account.created', account.id);
    if (number !== undefined) {
      const set = await this.invitations.setEmployeeNumber(
        admin.tenantId,
        account.id,
        number,
        `organisation-api:${admin.product.key}:${admin.userId}`,
      );
      if (set === 'taken') return this.refused(admin, 'employee-number-taken', 'add', account.id);
      if (set === 'set') await this.record(admin, 'account.employee-number.set', account.id);
    }
    // An existing unused invitation is emailed again only through the same gate as a resend, and
    // before the role, so an address in use elsewhere gets no role here either (Addendum 2, L-1).
    const again =
      !created && account.identitySource !== 'federated' && unusedInvitation(account)
        ? await this.reinvite(admin, address.email)
        : undefined;
    if (again !== undefined && !again.ok)
      return this.refused(admin, again.refusal, 'add', account.id);

    const given = role === undefined ? undefined : await this.roles.assign(admin, account.id, role);
    if (given !== undefined && !given.ok) {
      // Nothing was sent: a retry with a role that can be given sends the email.
      if (again?.value === 'claimed')
        await this.invitations.releaseSend(admin.tenantId, address.email);
      return given;
    }

    const result = await this.deliverIfNeeded(
      admin,
      account,
      address,
      profile.locale,
      created,
      again?.value,
    );
    if (!result.ok) return this.refused(admin, result.refusal, 'add', account.id);
    return ok({
      accountId: account.id,
      result: result.value,
      emailVerified: verified(account),
      created,
      ...(given === undefined ? {} : { role: roleOf(given.value) }),
      ...(number === undefined ? {} : { employeeNumber: number.number }),
    });
  }

  /**
   * A login with no email address (ADR-0015). The account this number already has here when it is
   * one with no address (a retry), or a new one; a number an account with an address holds is
   * refused. Nothing is emailed: the person sets a password with a setup code the administrator
   * asks for (`OrganisationSetupCodeService`).
   */
  private async addWithoutEmail(
    admin: Administrator,
    number: EmployeeNumber,
    profile: {
      readonly displayName?: string | undefined;
      readonly locale?: 'en' | 'ar' | undefined;
    },
    role: string | undefined,
  ): Promise<RolesOutcome<AddedAccount>> {
    const tenantId = admin.tenantId;
    // A privileged role is never given with a login nobody but a setup code can reset (review L-5):
    // its holder could not get one anyway, and would have no address for an emailed reset.
    if (role !== undefined && this.security.mfaPolicy.isPrivilegedRole(role)) {
      return this.refused(admin, 'privileged-account', 'add');
    }
    let account = await this.invitations.findByEmployeeNumber(tenantId, number);
    let created = false;
    if (account !== undefined) {
      if (account.id === admin.userId) return this.refused(admin, 'self-assignment', 'add');
      if (account.identifier === undefined || !isWithoutEmail(account.identifier)) {
        return this.refused(admin, 'employee-number-taken', 'add', account.id);
      }
      if (account.status !== 'active') return this.refused(admin, 'account-unavailable', 'add');
      if (!(await this.withinAddScope(admin, account))) {
        return this.refused(admin, 'forbidden', 'add', account.id);
      }
      await this.invitations.completeProfile(tenantId, account.id, profile);
    } else {
      if (!(await this.withinDailyAllowance(admin))) {
        return this.refused(admin, 'new-account-limit', 'add');
      }
      const id = await this.invitations.createWithoutEmail({
        tenantId,
        employeeNumber: number,
        createdBy: `organisation-api:${admin.product.key}:${admin.userId}`,
        ...profile,
      });
      // Another request took the number a moment ago: that one, if it is a login with no address.
      account = await this.invitations.findByEmployeeNumber(tenantId, number);
      if (
        account === undefined ||
        account.identifier === undefined ||
        !isWithoutEmail(account.identifier)
      ) {
        return this.refused(admin, 'employee-number-taken', 'add');
      }
      created = id !== undefined && account.id === id;
      if (created) await this.record(admin, 'account.created-without-email', account.id);
    }
    const given = role === undefined ? undefined : await this.roles.assign(admin, account.id, role);
    if (given !== undefined && !given.ok) return given;
    return ok({
      accountId: account.id,
      result: 'without-email',
      emailVerified: false,
      created,
      ...(given === undefined ? {} : { role: roleOf(given.value) }),
      employeeNumber: number.number,
    });
  }

  /**
   * Give a login of this organisation an employee number, change it, or (`null`) take it away
   * (ADR-0015). A login with no email address keeps one always.
   */
  public async setEmployeeNumber(
    admin: Administrator,
    accountId: string,
    body: Readonly<Record<string, unknown>>,
  ): Promise<
    RolesOutcome<{
      readonly accountId: string;
      readonly employeeNumber: string | null;
      readonly changed: boolean;
    }>
  > {
    const raw = body['employeeNumber'];
    const number = raw === null ? undefined : employeeNumberOf(raw);
    if (raw !== null && number === undefined) {
      return this.refused(admin, 'invalid-employee-number', 'employee-number', accountId);
    }
    const account = await this.ownAccount(admin, accountId);
    if (!account.ok) return account;
    if (admin.scope !== 'administer') {
      return this.refused(admin, 'forbidden', 'employee-number', accountId);
    }
    const set = await this.invitations.setEmployeeNumber(
      admin.tenantId,
      account.value.id,
      number,
      `organisation-api:${admin.product.key}:${admin.userId}`,
    );
    switch (set) {
      case 'not-found':
        return refuse('account-not-found');
      case 'taken':
        return this.refused(admin, 'employee-number-taken', 'employee-number', accountId);
      case 'required':
        return this.refused(admin, 'employee-number-required', 'employee-number', accountId);
      case 'set':
        await this.record(
          admin,
          number === undefined ? 'account.employee-number.removed' : 'account.employee-number.set',
          account.value.id,
        );
        break;
      case 'unchanged':
        break;
    }
    return ok({
      accountId: account.value.id,
      employeeNumber: number?.number ?? null,
      changed: set === 'set',
    });
  }

  /** Send the invitation again, for an account nobody has used yet. */
  public async resend(
    admin: Administrator,
    accountId: string,
  ): Promise<RolesOutcome<{ readonly accountId: string; readonly result: 'reinvited' }>> {
    const account = await this.ownAccount(admin, accountId);
    if (!account.ok) return account;
    if (!(await this.roles.withinScope(admin, account.value.id, { holdsEmployeeRole: true }))) {
      return this.refused(admin, 'forbidden', 'resend', accountId);
    }
    if (!unusedInvitation(account.value)) return this.refused(admin, 'account-in-use', 'resend');
    const email = await this.emailOf(admin.tenantId, account.value.id);
    if (email === undefined) return refuse('account-not-found');
    const gate = await this.reinvite(admin, email.email);
    if (!gate.ok) return this.refused(admin, gate.refusal, 'resend', accountId);
    if (gate.value === 'recent') return refuse('invited-recently');
    // One live link at a time: the earlier ones stop working now (Work security review 02, S2-8).
    await this.security.recovery.revokeOutstanding(admin.tenantId, account.value.id);
    const sent = await this.send(admin, email, account.value.locale);
    if (!sent) {
      await this.invitations.releaseSend(admin.tenantId, email.email);
      return this.refused(admin, 'invitation-not-sent', 'resend', accountId);
    }
    return ok({ accountId: account.value.id, result: 'reinvited' });
  }

  /**
   * Withdraw an invitation nobody has used: every outstanding link stops working and the product's
   * roles are taken away (by the role rules, so never the last administrator). The account stays,
   * with its unknown password, so a later add links it again rather than making another.
   */
  public async withdraw(
    admin: Administrator,
    accountId: string,
  ): Promise<
    RolesOutcome<{
      readonly accountId: string;
      readonly revoked: true;
      readonly rolesRemoved: readonly string[];
    }>
  > {
    const account = await this.ownAccount(admin, accountId);
    if (!account.ok) return account;
    if (!(await this.roles.withinScope(admin, account.value.id, { holdsEmployeeRole: true }))) {
      return this.refused(admin, 'forbidden', 'withdraw', accountId);
    }
    if (!unusedInvitation(account.value)) return this.refused(admin, 'account-in-use', 'withdraw');
    // Links first, then look again (Work security review 02, S2-7): once they are revoked nobody
    // can start using one, so an account still unused now stays unused while its roles go. If the
    // person used a link in between, nothing is taken away.
    await this.security.recovery.revokeOutstanding(admin.tenantId, account.value.id);
    const again = await this.ownAccount(admin, accountId);
    if (!again.ok) return again;
    if (!unusedInvitation(again.value)) return this.refused(admin, 'account-in-use', 'withdraw');
    const held = await this.roles.memberRoles(admin, account.value.id);
    if (!held.ok) return held;
    const removed: string[] = [];
    for (const { key } of held.value.roles) {
      const taken = await this.roles.remove(admin, account.value.id, key);
      if (!taken.ok) return taken;
      if (taken.value.changed) removed.push(key);
    }
    await this.record(admin, 'invitation.withdrawn', account.value.id);
    return ok({ accountId: account.value.id, revoked: true, rolesRemoved: removed });
  }

  /** Who these accounts are, in the caller's organisation only. Unknown ids are left out. */
  public async directory(
    tenantId: TenantId,
    ids: readonly string[],
  ): Promise<RolesOutcome<{ readonly accounts: readonly DirectoryEntry[] }>> {
    const wanted = [...new Set(ids)];
    if (
      wanted.length === 0 ||
      wanted.length > DIRECTORY_PAGE ||
      !wanted.every((id) => ACCOUNT_ID.test(id))
    ) {
      return refuse('invalid-request');
    }
    const rows = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityAccount.findMany({
        where: { tenantId, id: { in: wanted } },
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
    return ok({
      accounts: rows
        .map((row) => {
          const account: ExistingAccount = { ...row, id: row.id as UserId };
          return {
            accountId: row.id,
            email: isWithoutEmail(row.identifier) ? null : row.identifier,
            employeeNumber: row.employeeNumber,
            displayName: row.displayName,
            status: row.status,
            emailVerified: verified(account),
            invitationPending: unusedInvitation(account),
          };
        })
        .sort((a, b) => a.accountId.localeCompare(b.accountId)),
    });
  }

  /** The account this address has here, or a new one; refusals neutral across organisations. */
  private async accountFor(
    admin: Administrator,
    address: InvitedAddress,
    profile: {
      readonly displayName?: string | undefined;
      readonly locale?: 'en' | 'ar' | undefined;
    },
  ): Promise<RolesOutcome<{ readonly account: ExistingAccount; readonly created: boolean }>> {
    const tenantId = admin.tenantId;
    const existing = await this.invitations.find(tenantId, address.email);
    if (existing !== undefined) {
      // Never the administrator's own account, whatever role is asked for (S2-2).
      if (existing.id === admin.userId) return refuse('self-assignment');
      if (existing.status !== 'active') return refuse('account-unavailable');
      // An employee-login caller only links an account holding nothing but the employee role
      // here (F5): never an administrator's, an HR officer's or another product's sign-in.
      if (!(await this.withinAddScope(admin, existing))) return refuse('forbidden');
      // Whether the address is in use elsewhere is asked only when an email is about to go out
      // (`reinvite`), never just because the account exists here (Addendum 2, L-1).
      await this.invitations.completeProfile(tenantId, existing.id, profile);
      return ok({ account: existing, created: false });
    }
    // Every add of an address with no account here spends the day's allowance first, whatever
    // the answer, so once it is spent no address can tell "in use elsewhere" from "free"
    // (review 02 Addendum 1, A1-1). It also bounds how often the elsewhere check below runs.
    if (!(await this.withinDailyAllowance(admin))) return refuse('new-account-limit');
    // An address already in use elsewhere is invited like any other: its link joins that account
    // (ADR-0010), with the person's own yes, and changes nothing about it. Only a company sign-in
    // domain another organisation owns is refused.
    const connection = await this.invitations.connectionFor(address.email);
    if (connection !== undefined && connection.tenantId !== tenantId) {
      return refuse('account-unavailable');
    }
    const createdBy = `organisation-api:${admin.product.key}:${admin.userId}`;
    const draft = { tenantId, address, createdBy, ...profile };
    if (connection === undefined && !this.invitations.deliverable) {
      return refuse('invitation-not-sent');
    }
    const id =
      connection === undefined
        ? await this.invitations.createLocal(draft)
        : await this.invitations.createFederated(draft, connection.id);
    // Another request made it a moment ago: link that one.
    const account = await this.invitations.find(tenantId, address.email);
    if (account === undefined) return refuse('account-not-found');
    return ok({ account, created: id !== undefined && account.id === id });
  }

  /** Counts this add of a new address against the organisation's day; false once spent. */
  private async withinDailyAllowance(admin: Administrator): Promise<boolean> {
    const day = new Date().toISOString().slice(0, 10);
    const used = await this.security.cache.increment(
      cacheKey('organisation', 'new-accounts', `${admin.tenantId}:${day}`),
      1,
      { ttl: 26 * 60 * 60 * 1_000 },
    );
    if (used === NEW_ACCOUNTS_PER_DAY + 1) {
      process.stderr.write(
        `${JSON.stringify({
          level: 'warn',
          event: 'organisation.new_account_limit_reached',
          alert: true,
          tenantId: admin.tenantId,
          product: admin.product.key,
          correlationId: admin.correlationId,
        })}\n`,
      );
    }
    return used <= NEW_ACCOUNTS_PER_DAY;
  }

  /**
   * The gate before an email goes out again to an address that already has an unused invitation
   * here (S2-1, Addendum 2 L-1), for add and resend alike, in this order:
   *
   * 1. the ten-minute window per address (`recent` when it is still closed: nothing else is asked);
   * 2. at most `REINVITES_PER_ADDRESS_PER_DAY` a day per address (`INVITED_RECENTLY`);
   * 3. one of the organisation's day's allowance (`NEW_ACCOUNT_LIMIT`), as for a new address;
   *
   * (An address in use elsewhere is no longer refused here: its link joins, ADR-0010.)
   *
   * A refusal keeps the window closed, so asking again costs the same ten minutes, and is
   * remembered for that window: an add or resend inside it answers the same refusal (L-C).
   */
  private async reinvite(admin: Administrator, email: string): Promise<RolesOutcome<Reinvite>> {
    const refusedKey = cacheKey(
      'organisation',
      'reinvite-refused',
      sha256Hex(`${admin.tenantId}\n${email}`),
    );
    if (!(await this.invitations.claimSend(admin.tenantId, email))) {
      // Inside the window after a refusal, the same refusal again, never `already-invited` and a
      // role (Addendum 3, L-C). It tells this caller nothing they were not just told.
      const last = await this.security.cache.get<RolesRefusal>(refusedKey);
      return last === undefined || last === null ? ok('recent') : refuse(last);
    }
    await this.security.cache.delete(refusedKey);
    const refused = await this.gateRefusal(admin, email);
    if (refused === undefined) return ok('claimed');
    await this.security.cache.set(refusedKey, refused, { ttl: INVITE_INTERVAL_MS });
    return refuse(refused);
  }

  /** Steps 2 and 3 of `reinvite`, once the window is claimed: why no email may go out, if any. */
  private async gateRefusal(
    admin: Administrator,
    email: string,
  ): Promise<RolesRefusal | undefined> {
    const day = new Date().toISOString().slice(0, 10);
    const sent = await this.security.cache.increment(
      cacheKey('organisation', 'reinvites', `${sha256Hex(`${admin.tenantId}\n${email}`)}:${day}`),
      1,
      { ttl: 26 * 60 * 60 * 1_000 },
    );
    if (sent > REINVITES_PER_ADDRESS_PER_DAY) return 'invited-recently';
    if (!(await this.withinDailyAllowance(admin))) return 'new-account-limit';
    return undefined;
  }

  /**
   * Email the link when the account is an unused invitation, at most once per window. An account
   * that existed before this request comes with `reinvite`'s answer; a new one claims here.
   */
  private async deliverIfNeeded(
    admin: Administrator,
    account: ExistingAccount,
    address: InvitedAddress,
    locale: 'en' | 'ar' | undefined,
    created: boolean,
    again: Reinvite | undefined,
  ): Promise<RolesOutcome<AccountResult>> {
    if (account.identitySource === 'federated') return ok('company-sign-in');
    if (!unusedInvitation(account)) return ok('exists');
    const claimed = created
      ? await this.invitations.claimSend(admin.tenantId, address.email)
      : again === 'claimed';
    if (!claimed) return ok('already-invited');
    if (!created) await this.security.recovery.revokeOutstanding(admin.tenantId, account.id);
    const sent = await this.send(admin, address, account.locale ?? locale);
    if (!sent) {
      await this.invitations.releaseSend(admin.tenantId, address.email);
      return refuse('invitation-not-sent');
    }
    return ok(created ? 'invited' : 'reinvited');
  }

  private async send(
    admin: Administrator,
    address: InvitedAddress,
    locale: string | null | undefined,
  ): Promise<boolean> {
    const organisation = await this.prisma.identityTenant.findUnique({
      where: { id: admin.tenantId },
      select: { key: true },
    });
    if (organisation === null) return false;
    const outcome = await this.invitations.send({
      tenantId: admin.tenantId,
      organisation: organisation.key,
      identifier: address.identifier,
      invitedBy: `organisation-api:${admin.product.key}`,
      correlationId: toCorrelationId(admin.correlationId),
      product: admin.product.key as InvitingProduct,
      locale: localeOf(locale),
    });
    return outcome === 'sent';
  }

  /**
   * An employee-login caller links an existing account only when nobody uses it yet and it holds
   * nothing but the employee role (F5 security review L-2): never a working sign-in.
   */
  private async withinAddScope(admin: Administrator, account: ExistingAccount): Promise<boolean> {
    if (admin.scope === 'administer') return true;
    return unusedInvitation(account) && (await this.roles.withinScope(admin, account.id));
  }

  private async ownAccount(
    admin: Administrator,
    accountId: string,
  ): Promise<RolesOutcome<ExistingAccount>> {
    if (!ACCOUNT_ID.test(accountId)) return refuse('invalid-request');
    const account = await this.invitations.findById(admin.tenantId, accountId);
    return account === undefined ? refuse('account-not-found') : ok(account);
  }

  private async emailOf(tenantId: TenantId, id: UserId): Promise<InvitedAddress | undefined> {
    const row = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityAccount.findFirst({ where: { tenantId, id }, select: { identifier: true } }),
    );
    return row === null ? undefined : invitableAddress(row.identifier);
  }

  private async refused<T>(
    admin: Administrator,
    refusal: RolesRefusal,
    action: string,
    accountId?: string,
  ): Promise<RolesOutcome<T>> {
    await this.roles.recordRefusal(
      admin.tenantId,
      admin.userId,
      admin.correlationId,
      admin.product,
      refusal,
      { change: `account.${action}`, ...(accountId === undefined ? {} : { account: accountId }) },
    );
    return refuse(refusal);
  }

  /** The chained audit record of an account change, with the administrator who made it. */
  private async record(admin: Administrator, change: string, accountId: string): Promise<void> {
    // After the fact: the account exists whether or not this lands, and a retry links it without
    // making it again, so a failure here is reported loudly rather than turned into a 503.
    await this.security.audit
      .write(
        anonymousAuditEvent(admin.tenantId, toCorrelationId(admin.correlationId), {
          name: 'config.changed',
          outcome: 'success',
          actor: { kind: 'user', id: admin.userId },
          target: { type: 'account', id: accountId },
          payload: { change, product: admin.product.key, via: 'organisation-api' },
        }),
      )
      .catch((error: unknown) => {
        process.stderr.write(
          `${JSON.stringify({
            level: 'error',
            event: 'organisation.accounts_audit_failed',
            change,
            correlationId: admin.correlationId,
            errorName: error instanceof Error ? error.name : 'unknown',
          })}\n`,
        );
      });
  }
}

const roleOf = (change: RoleChange): { readonly key: string; readonly changed: boolean } => ({
  key: change.role,
  changed: change.changed,
});
