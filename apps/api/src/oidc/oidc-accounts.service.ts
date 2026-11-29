import { Inject, Injectable } from '@nestjs/common';
import { randomBytes, randomUUID } from 'node:crypto';

import type { IdentityEnvironment } from '@identity/config';
import { anonymousAuditEvent } from '@munaxa/audit';
import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import type { Logger } from 'pino';

import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import { SsoDirectory } from '../sso/sso-directory.js';
import { domainOf } from '../sso/providers.js';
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
 *   in `IDENTITY_OIDC_CLIENTS`; nothing in the request names one.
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
      readonly body: { readonly result: InviteResult; readonly sub: string };
    }
  | { readonly ok: false; readonly status: 400 | 401 | 409 | 503; readonly error: string };

/** Same shape the rest of Identity accepts for an email identifier, bounded. */
const EMAIL = /^[^\s@<>"]{1,64}@[^\s@<>"]+\.[^\s@<>"]+$/;

@Injectable()
export class OidcAccountsService {
  private readonly sso: SsoDirectory;

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly prisma: PrismaService,
    private readonly oidc: OidcProviderService,
  ) {
    this.sso = new SsoDirectory(prisma);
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

    const raw = typeof body['email'] === 'string' ? body['email'] : '';
    const identifier = raw.trim();
    const email = identifier.toLowerCase();
    if (identifier.length > 254 || !EMAIL.test(identifier) || domainOf(email) === undefined) {
      return { ok: false, status: 400, error: 'invalid_email' };
    }

    const tenantId = await this.security.tenants.idForKey(client.organisation);
    if (tenantId === undefined) {
      this.log('warn', 'oidc.accounts.organisation_unavailable', context, {
        client: client.clientId,
      });
      return { ok: false, status: 503, error: 'organisation_unavailable' };
    }
    const correlationId = toCorrelationId(context.correlationId);

    // An existing account is reported, never changed.
    const existing = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityAccount.findFirst({
        where: { tenantId, identifierNormalized: email },
        select: {
          id: true,
          status: true,
          identitySource: true,
          passwordHash: true,
          emailVerifiedAt: true,
        },
      }),
    );
    if (existing !== null) {
      const sub = existing.id;
      if (existing.status !== 'active') return this.done(200, 'disabled', sub, client, context);
      if (existing.identitySource === 'federated') {
        return this.done(200, 'company-sign-in', sub, client, context);
      }
      if (existing.emailVerifiedAt !== null || existing.passwordHash === null) {
        return this.done(200, 'exists', sub, client, context);
      }
      const sent = await this.security.recovery.invite({
        tenantId,
        organisation: client.organisation,
        identifier,
        invitedBy: client.clientId,
        correlationId,
      });
      if (sent !== 'sent') return this.undelivered(sent, client, context);
      return this.done(200, 'reinvited', sub, client, context);
    }

    // Company sign-in: a password-less account, bound at the person's first company sign-in.
    const connection = await this.sso.forEmail(email);
    if (connection !== undefined) {
      if (connection.tenantId !== tenantId) {
        this.log('warn', 'oidc.accounts.domain_elsewhere', context, { client: client.clientId });
        return { ok: false, status: 409, error: 'domain_belongs_to_another_organisation' };
      }
      const id = randomUUID() as UserId;
      await this.prisma.withTenant(tenantId, (tx) =>
        tx.identityAccount.create({
          data: {
            id,
            tenantId,
            identifier,
            identifierNormalized: email,
            passwordHash: null,
            status: 'active',
            identitySource: 'federated',
            identityProviderId: connection.id,
            externalId: null,
            createdBy: `oidc-client:${client.clientId}`,
            updatedBy: `oidc-client:${client.clientId}`,
          },
        }),
      );
      await this.audit(tenantId, context, id, 'auth.provider.linked', {
        kind: 'invitation',
        invitedBy: client.clientId,
        connectionId: connection.id,
      });
      return this.done(201, 'company-sign-in', id, client, context);
    }

    // A local account: refuse before creating anything if the link could not be sent.
    if (this.security.recovery.availability !== 'available') {
      return this.undelivered('unavailable', client, context);
    }
    const id = randomUUID() as UserId;
    // A password nobody knows, never shown or stored anywhere but as this hash: the account cannot
    // sign in until its owner chooses a password through the invitation.
    const unusable = await defaultPasswordHasher.hash(randomBytes(48).toString('base64url'));
    try {
      await this.prisma.withTenant(tenantId, (tx) =>
        tx.identityAccount.create({
          data: {
            id,
            tenantId,
            identifier,
            identifierNormalized: email,
            passwordHash: unusable,
            passwordAlgorithm: unusable.split('$')[1] ?? 'unknown',
            status: 'active',
            identitySource: 'local',
            createdBy: `oidc-client:${client.clientId}`,
            updatedBy: `oidc-client:${client.clientId}`,
          },
        }),
      );
    } catch (error) {
      // Two invitations for one address at once: the other one made the account.
      if ((error as { code?: string }).code === 'P2002') {
        return { ok: false, status: 409, error: 'try_again' };
      }
      throw error;
    }
    const sent = await this.security.recovery.invite({
      tenantId,
      organisation: client.organisation,
      identifier,
      invitedBy: client.clientId,
      correlationId,
    });
    if (sent !== 'sent') {
      // Keep the account (an unchecked local account can be invited again), report the failure.
      return this.undelivered(sent, client, context);
    }
    return this.done(201, 'invited', id, client, context);
  }

  private done(
    status: 200 | 201,
    result: InviteResult,
    sub: string,
    client: { readonly clientId: string },
    context: OidcRequestContext,
  ): AccountInviteOutcome {
    this.log('info', 'oidc.accounts.invite', context, { client: client.clientId, result });
    return { ok: true, status, body: { result, sub } };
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
