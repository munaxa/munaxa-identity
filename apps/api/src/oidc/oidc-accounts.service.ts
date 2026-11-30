import { Inject, Injectable } from '@nestjs/common';
import {
  inviteClientIds,
  servesManyOrganisations,
  type IdentityEnvironment,
} from '@identity/config';
import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import type { Logger } from 'pino';

import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import {
  AccountInvitations,
  invitableAddress,
  unusedInvitation,
} from '../account/account-invitations.js';
import type { InvitingProduct } from '../delivery/messages.js';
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
 *   (`organisation`), and it must be one that client serves (`identity_oidc_client_organisation`)
 *   and that no other configured client is bound to: an invitation makes a checked account the
 *   whole organisation trusts.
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
 */

export type InviteResult = 'invited' | 'reinvited' | 'exists' | 'company-sign-in' | 'disabled';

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
    // Startup refused a listed client that shares its organisation (`oidcProviderIssues`).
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

    const address = invitableAddress(body['email']);
    if (address === undefined) return { ok: false, status: 400, error: 'invalid_email' };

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
    // Startup refused a configured inviter sharing its organisation; a served organisation is data,
    // so the same rule is checked here, now (the review M-1 guard of identity#39).
    const shared = servesManyOrganisations(client)
      ? this.oidc.configuredClientsOf(served.key, client.clientId).length > 0
      : await this.oidc.servedByAnotherClient(served.tenantId, client.clientId);
    if (shared) {
      this.log('warn', 'oidc.accounts.organisation_shared', context, { client: client.clientId });
      return { ok: false, status: 403, error: 'organisation_shared' };
    }
    const tenantId = served.tenantId;
    const organisation = served.key;
    const correlationId = toCorrelationId(context.correlationId);
    const invitedBy = `oidc-client:${client.clientId}`;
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
      if (!unusedInvitation(existing)) return this.done(200, 'exists', undefined, client, context);
      const sent = await this.invitations.send(delivery);
      if (sent !== 'sent') return this.undelivered(sent, client, context);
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
    const sent = await this.invitations.send(delivery);
    if (sent !== 'sent') {
      // Keep the account (an unchecked local account can be invited again), report the failure.
      return this.undelivered(sent, client, context);
    }
    return this.done(201, 'invited', id, client, context);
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
    name: 'auth.provider.linked',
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
