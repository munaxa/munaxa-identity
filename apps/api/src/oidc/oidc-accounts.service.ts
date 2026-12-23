import { Inject, Injectable } from '@nestjs/common';
import {
  inviteClientIds,
  servesManyOrganisations,
  type IdentityEnvironment,
} from '@identity/config';
import { anonymousAuditEvent } from '@munaxa/audit';
import { cacheKey, toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import type { Logger } from 'pino';

import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import {
  AccountInvitations,
  invitableAddress,
  productHomeOf,
  unusedInvitation,
} from '../account/account-invitations.js';
import type { InvitingProduct } from '../delivery/messages.js';
import {
  employeeNumberOf,
  isWithoutEmail,
  type EmployeeNumber,
} from '../account/employee-numbers.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import { OidcProviderService, type OidcRequestContext } from './oidc-provider.service.js';

/**
 * A Munaxa product invites a member of its own organisation to Munaxa sign-in.
 *
 *     POST /api/auth/oidc/accounts      client_id + client_secret, email
 *
 * School (and later Docs) sends its staff here when a school adds them, so a school can add the
 * people who must sign in through Munaxa without an operator. Off unless
 * `IDENTITY_OIDC_ACCOUNT_INVITES=enabled`, which also requires password recovery (the invitation is
 * a recovery link) and the provider itself.
 *
 * What it guarantees:
 *
 * - **Only into the client's own organisation.** The organisation is the one the client is bound to
 *   in `IDENTITY_OIDC_CLIENTS`. A multi-organisation client (organisation `*`) names it
 *   (`organisation`), and it must be one that client serves (`identity_oidc_client_organisation`).
 *   Other products may serve the same organisation (ADR-0010, ADR-0011): an invitation makes a
 *   member and a checked address, never a role, so each product still decides access by its own
 *   roles (Docs creates no account on membership alone).
 * - **No password is ever chosen for anybody.** A new local account gets a random password nobody
 *   knows, and the person chooses their own through the emailed link, which also marks the address
 *   checked. Until then the account cannot sign in.
 * - **An existing person is not taken over.** An account that already exists is reported as it is:
 *   a checked one is `exists` (nothing sent), an unchecked local one gets the invitation again (it
 *   was this route or an operator that made it, and nobody has used it yet), a disabled one is
 *   `disabled`. No existing password, status, role or binding is changed.
 * - **Company sign-in wins.** An address on a domain of an enabled company connection of this
 *   organisation gets a password-less account bound to that connection at first company sign-in,
 *   exactly as the operator's `sso-account-create` makes, and no email. A domain owned by another
 *   organisation's connection is refused.
 * - **Grants nothing.** No role is assigned here: what the person may do is decided by the product
 *   that invited them.
 * - **Staff with no email address (ADR-0015).** With `employeeNumber` and no `email`, a login with no
 *   address is made (`without-email`): nothing is emailed, and the person signs in with the
 *   organisation and that number once they set a password with a setup code
 *   (`OidcSetupCodeService`). A retry answers the same login, if this client made it. With an
 *   `email`, the number is given only to an account this request made or invited again.
 */

export type InviteResult =
  | 'invited'
  | 'reinvited'
  | 'exists'
  | 'company-sign-in'
  | 'disabled'
  | 'without-email';

/** At most this many logins with no email address per organisation per UTC day, per client. */
export const WITHOUT_EMAIL_PER_DAY = 200;

export type AccountInviteOutcome =
  | {
      readonly ok: true;
      readonly status: 200 | 201;
      /** `sub` only for an account this request created or invited. */
      readonly body: { readonly result: InviteResult; readonly sub?: string };
    }
  | {
      readonly ok: false;
      readonly status: 400 | 401 | 403 | 409 | 429 | 503;
      readonly error: string;
    };

/** The product a client belongs to, by its id's prefix, for the invitation's wording only. */
const productOfClient = (clientId: string): InvitingProduct | undefined =>
  clientId.startsWith('school') ? 'school' : clientId.startsWith('docs') ? 'docs' : undefined;

@Injectable()
export class OidcAccountsService {
  private readonly invitations: AccountInvitations;
  private readonly inviters: ReadonlySet<string>;

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly prisma: PrismaService,
    private readonly oidc: OidcProviderService,
  ) {
    this.invitations = new AccountInvitations(security, prisma);
    this.inviters = new Set(inviteClientIds(environment.IDENTITY_OIDC_INVITE_CLIENTS));
  }

  public get enabled(): boolean {
    return this.oidc.enabled && this.environment.IDENTITY_OIDC_ACCOUNT_INVITES === 'enabled';
  }

  public async invite(
    body: Readonly<Record<string, unknown>>,
    authorization: string | undefined,
    context: OidcRequestContext,
  ): Promise<AccountInviteOutcome> {
    const authenticated = this.oidc.authenticateClient(body, authorization, context);
    if (!authenticated.ok) return authenticated;
    const client = authenticated.client;
    if (!this.inviters.has(client.clientId)) {
      this.log('warn', 'oidc.accounts.client_not_allowed', context, { client: client.clientId });
      return { ok: false, status: 403, error: 'invitations_not_allowed' };
    }

    const rawNumber = body['employeeNumber'];
    const number = employeeNumberOf(rawNumber);
    if (rawNumber !== undefined && rawNumber !== null && number === undefined) {
      return { ok: false, status: 400, error: 'invalid_employee_number' };
    }
    const rawEmail = body['email'];
    const withoutEmail =
      (rawEmail === undefined || rawEmail === null || rawEmail === '') && number !== undefined;
    const address = withoutEmail ? undefined : invitableAddress(rawEmail);
    if (!withoutEmail && address === undefined) {
      return { ok: false, status: 400, error: 'invalid_email' };
    }

    const named = typeof body['organisation'] === 'string' ? body['organisation'] : undefined;
    if (servesManyOrganisations(client) && named === undefined) {
      return { ok: false, status: 400, error: 'organisation_required' };
    }
    const served = await this.oidc.organisationFor(client, named);
    if (served === undefined) {
      this.log('warn', 'oidc.accounts.organisation_unavailable', context, {
        client: client.clientId,
      });
      return named !== undefined
        ? { ok: false, status: 403, error: 'organisation_not_served' }
        : { ok: false, status: 503, error: 'organisation_unavailable' };
    }
    // An organisation may be shared by several products (ADR-0010, owner decision 30 Nov 2026): the
    // identity#39 refusal is gone. Each product still gives access by its own roles.
    const tenantId = served.tenantId;
    const organisation = served.key;
    const correlationId = toCorrelationId(context.correlationId);
    const invitedBy = `oidc-client:${client.clientId}`;
    if (address === undefined) {
      return this.inviteWithoutEmail(
        tenantId,
        number as EmployeeNumber,
        invitedBy,
        client,
        context,
      );
    }
    // The number must be free, or already this address's, before anything is made or sent.
    if (number !== undefined) {
      const holder = await this.invitations.findByEmployeeNumber(tenantId, number);
      if (holder !== undefined && holder.identifier?.trim().toLowerCase() !== address.email) {
        return { ok: false, status: 409, error: 'employee_number_taken' };
      }
    }
    const delivery = {
      tenantId,
      organisation,
      identifier: address.identifier,
      invitedBy: client.clientId,
      correlationId,
      product: productOfClient(client.clientId),
    };

    // At most one invitation per address per organisation per window: no mailbox flooding through
    // a product's resend button, and no guessing at scale. Counted before anything is looked up.
    if (!(await this.invitations.claimSend(tenantId, address.email))) {
      // Another product of the same customer may have just invited this person (Work and Docs set
      // up together): the answer stays the same, but they still hear this product was added, by
      // its own once-per-window notice (owner test of 23 Dec 2026).
      const member = await this.invitations.find(tenantId, address.email);
      if (member !== undefined && member.status === 'active' && member.identitySource === 'local') {
        await this.invitations.notifyAccess(
          tenantId,
          member,
          {
            product: delivery.product,
            link: productHomeOf(client, delivery.product, organisation),
          },
          correlationId,
        );
      }
      return { ok: false, status: 429, error: 'invited_recently' };
    }

    // An existing account is reported, never changed.
    const existing = await this.invitations.find(tenantId, address.email);
    if (existing !== undefined) {
      if (existing.status !== 'active')
        return this.done(200, 'disabled', undefined, client, context);
      if (existing.identitySource === 'federated') {
        return this.done(200, 'company-sign-in', undefined, client, context);
      }
      // Invited again only when an invitation made it and nobody has set a password since: an
      // account an operator made, or one in use, is never sent a link from here.
      if (!unusedInvitation(existing)) {
        // Already a member with a password: no link to send, but they are told the product was
        // added, so a customer's admin given a second product hears about it (owner test of
        // 23 Dec 2026). Inside the window `claimSend` took above.
        await this.invitations.notifyAccess(
          tenantId,
          existing,
          {
            product: delivery.product,
            link: productHomeOf(client, delivery.product, organisation),
          },
          correlationId,
        );
        return this.done(200, 'exists', undefined, client, context);
      }
      const sent = await this.invitations.send(delivery);
      if (sent !== 'sent') return this.undelivered(sent, client, context);
      await this.invitations.claimAccessNotice(tenantId, address.email, delivery.product);
      if (!(await this.numbered(tenantId, existing.id, number, invitedBy))) {
        return { ok: false, status: 409, error: 'employee_number_taken' };
      }
      return this.done(200, 'reinvited', existing.id, client, context);
    }

    // Company sign-in: a password-less account, bound at the person's first company sign-in.
    const connection = await this.invitations.connectionFor(address.email);
    if (connection !== undefined) {
      if (connection.tenantId !== tenantId) {
        this.log('warn', 'oidc.accounts.domain_elsewhere', context, { client: client.clientId });
        return { ok: false, status: 409, error: 'domain_belongs_to_another_organisation' };
      }
      const id = await this.invitations.createFederated(
        { tenantId, address, createdBy: invitedBy },
        connection.id,
      );
      if (id === undefined) return { ok: false, status: 409, error: 'try_again' };
      await this.audit(tenantId, context, id, 'auth.provider.linked', {
        kind: 'invitation',
        invitedBy: client.clientId,
        connectionId: connection.id,
      });
      return this.done(201, 'company-sign-in', id, client, context);
    }

    // A local account: refuse before creating anything if the link could not be sent.
    if (!this.invitations.deliverable) return this.undelivered('unavailable', client, context);
    const id = await this.invitations.createLocal({ tenantId, address, createdBy: invitedBy });
    if (id === undefined) return { ok: false, status: 409, error: 'try_again' };
    if (!(await this.numbered(tenantId, id, number, invitedBy))) {
      return { ok: false, status: 409, error: 'employee_number_taken' };
    }
    const sent = await this.invitations.send(delivery);
    if (sent !== 'sent') {
      // Keep the account (an unchecked local account can be invited again), report the failure.
      return this.undelivered(sent, client, context);
    }
    await this.invitations.claimAccessNotice(tenantId, address.email, delivery.product);
    return this.done(201, 'invited', id, client, context);
  }

  /**
   * A login with no email address (ADR-0015): the one this client already made for this number (a
   * retry), or a new one. A number another login holds, or one another product made, is refused.
   */
  private async inviteWithoutEmail(
    tenantId: TenantId,
    number: EmployeeNumber,
    invitedBy: string,
    client: { readonly clientId: string },
    context: OidcRequestContext,
  ): Promise<AccountInviteOutcome> {
    const existing = await this.invitations.findByEmployeeNumber(tenantId, number);
    if (existing !== undefined) {
      if (
        existing.identifier === undefined ||
        !isWithoutEmail(existing.identifier) ||
        existing.createdBy !== invitedBy
      ) {
        return { ok: false, status: 409, error: 'employee_number_taken' };
      }
      if (existing.status !== 'active') {
        return this.done(200, 'disabled', undefined, client, context);
      }
      return this.done(200, 'without-email', existing.id, client, context);
    }
    if (!(await this.withinDailyAllowance(tenantId, client.clientId))) {
      return { ok: false, status: 429, error: 'too_many_new_accounts' };
    }
    const id = await this.invitations.createWithoutEmail({
      tenantId,
      employeeNumber: number,
      createdBy: invitedBy,
    });
    if (id === undefined) return { ok: false, status: 409, error: 'employee_number_taken' };
    await this.audit(tenantId, context, id, 'config.changed', {
      change: 'account.created-without-email',
      invitedBy: client.clientId,
    });
    return this.done(201, 'without-email', id, client, context);
  }

  /** Gives an account this request made or invited the number; false when another login holds it. */
  private async numbered(
    tenantId: TenantId,
    id: UserId,
    number: EmployeeNumber | undefined,
    by: string,
  ): Promise<boolean> {
    if (number === undefined) return true;
    return (await this.invitations.setEmployeeNumber(tenantId, id, number, by)) !== 'taken';
  }

  private async withinDailyAllowance(tenantId: TenantId, clientId: string): Promise<boolean> {
    const day = new Date().toISOString().slice(0, 10);
    const used = await this.security.cache.increment(
      cacheKey('oidc', 'accounts-without-email', `${tenantId}:${clientId}:${day}`),
      1,
      { ttl: 26 * 60 * 60 * 1_000 },
    );
    return used <= WITHOUT_EMAIL_PER_DAY;
  }

  private done(
    status: 200 | 201,
    result: InviteResult,
    sub: string | undefined,
    client: { readonly clientId: string },
    context: OidcRequestContext,
  ): AccountInviteOutcome {
    this.log('info', 'oidc.accounts.invite', context, { client: client.clientId, result });
    return { ok: true, status, body: sub === undefined ? { result } : { result, sub } };
  }

  private undelivered(
    reason: string,
    client: { readonly clientId: string },
    context: OidcRequestContext,
  ): AccountInviteOutcome {
    this.log('warn', 'oidc.accounts.invite_not_sent', context, {
      client: client.clientId,
      reason,
    });
    return { ok: false, status: 503, error: 'invitation_not_sent' };
  }

  private async audit(
    tenantId: TenantId,
    context: OidcRequestContext,
    userId: UserId,
    name: 'auth.provider.linked' | 'config.changed',
    payload: Readonly<Record<string, unknown>>,
  ): Promise<void> {
    await this.security.audit
      .write(
        anonymousAuditEvent(tenantId, toCorrelationId(context.correlationId), {
          name,
          outcome: 'success',
          target: { type: 'user', id: userId },
          payload,
        }),
      )
      .catch((error: unknown) => {
        process.stderr.write(`[identity] oidc accounts audit write failed: ${String(error)}\n`);
      });
  }

  /** Structured, and never an address, a secret or a token. */
  private log(
    level: 'info' | 'warn',
    event: string,
    context: OidcRequestContext,
    fields: Readonly<Record<string, unknown>>,
  ): void {
    this.logger[level]({ event, correlationId: context.correlationId, ...fields }, event);
  }
}
