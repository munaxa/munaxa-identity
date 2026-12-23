import { Inject, Injectable } from '@nestjs/common';

import {
  inviteClientIds,
  servesManyOrganisations,
  type IdentityEnvironment,
} from '@identity/config';
import { toCorrelationId } from '@munaxa/types';
import type { Logger } from 'pino';

import {
  displayNameOf,
  invitableAddress,
  localeOf,
  productHomeOf,
} from '../account/account-invitations.js';
import {
  setUpWorkOwner,
  WorkOwnerRefused,
  type WorkOwnerInvitation,
  type WorkOwnerRefusal,
} from '../account/work-owner.js';
import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import { OidcProviderService, type OidcRequestContext } from './oidc-provider.service.js';

/**
 * Munaxa Work's deployment gives a new cloud customer its first administrator (17 Dec 2026).
 *
 *     POST /api/auth/oidc/work-owner      client_id + client_secret, organisation, email[, name, locale]
 *
 * When Munaxa Control's "New customer" asks Work for a company in the cloud, Work first asks for
 * the customer's organisation (`/api/auth/oidc/organisations`), then calls this, then binds its own
 * tenant to the organisation with the owner as its first member. The same steps as the operator's
 * `work-customer-create` (`setUpWorkOwner`): the Work roles, the owner's account with a password
 * nobody knows, `work-org-admin`, and the invitation email in which the owner chooses a password.
 *
 * What it guarantees:
 *
 * - **Only Work's own multi-organisation client.** Named in `IDENTITY_OIDC_ORGANISATION_CLIENTS`
 *   (the clients that may open organisations), serving organisation `*`, and a `work-` client: a
 *   School or Docs client can never give a Work role. Off (404) when that list is empty.
 * - **Only an organisation the client serves.** One it opened through `/organisations`, or one
 *   Munaxa Control approved for Work (ADR-0011): `identity_oidc_client_organisation`.
 * - **Never a live customer's administration.** Refused (`409 administrator_exists`) when anybody
 *   other than this address already holds a role that administers Munaxa Work in the organisation:
 *   a product can no more than an operator hand a running company to an address it was given.
 * - **No existing account is changed** beyond being given `work-org-admin` in this organisation: no
 *   password, status or other role. A disabled one is refused.
 * - **Bounded.** On the client-authenticated budget at the edge, and the invitation itself at most
 *   once per address per window.
 *
 * It answers the organisation's id and the owner's account id (`sub`), which Work binds its tenant
 * to (Work ADR-0080), and how the invitation went. Never an address, a password or a link.
 */

export type WorkOwnerOutcome =
  | {
      readonly ok: true;
      readonly status: 200;
      readonly body: {
        readonly organisationId: string;
        readonly accountId: string;
        readonly invitation: WorkOwnerInvitation;
      };
    }
  | {
      readonly ok: false;
      readonly status: 400 | 401 | 403 | 409 | 503;
      readonly error: string;
    };

const isWorkClient = (clientId: string): boolean => clientId.split('-')[0] === 'work';

const REFUSED: Readonly<Record<WorkOwnerRefusal, { status: 409 | 503; error: string }>> = {
  roles_unusable: { status: 503, error: 'work_roles_unavailable' },
  owner_disabled: { status: 409, error: 'owner_disabled' },
  owner_not_created: { status: 503, error: 'owner_unavailable' },
  administrator_exists: { status: 409, error: 'administrator_exists' },
  session_too_large: { status: 409, error: 'session_too_large' },
  busy: { status: 503, error: 'try_again' },
};

@Injectable()
export class OidcWorkOwnerService {
  private readonly creators: ReadonlySet<string>;

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly prisma: PrismaService,
    private readonly oidc: OidcProviderService,
  ) {
    this.creators = new Set(inviteClientIds(environment.IDENTITY_OIDC_ORGANISATION_CLIENTS));
  }

  public get enabled(): boolean {
    return this.oidc.enabled && [...this.creators].some(isWorkClient);
  }

  public async give(
    body: Readonly<Record<string, unknown>>,
    authorization: string | undefined,
    context: OidcRequestContext,
  ): Promise<WorkOwnerOutcome> {
    const authenticated = this.oidc.authenticateClient(body, authorization, context);
    if (!authenticated.ok) return authenticated;
    const client = authenticated.client;
    if (
      !this.creators.has(client.clientId) ||
      !servesManyOrganisations(client) ||
      !isWorkClient(client.clientId)
    ) {
      this.log('warn', 'oidc.work_owner.client_not_allowed', context, {
        client: client.clientId,
      });
      return { ok: false, status: 403, error: 'work_owner_not_allowed' };
    }

    const owner = invitableAddress(body['email']);
    if (owner === undefined) return { ok: false, status: 400, error: 'invalid_email' };
    const rawName = body['name'];
    const ownerName =
      rawName === undefined || rawName === null ? undefined : displayNameOf(rawName);
    if (rawName !== undefined && rawName !== null && ownerName === undefined) {
      return { ok: false, status: 400, error: 'invalid_name' };
    }
    const rawLocale = body['locale'];
    const locale = rawLocale === undefined || rawLocale === null ? undefined : localeOf(rawLocale);
    if (rawLocale !== undefined && rawLocale !== null && locale === undefined) {
      return { ok: false, status: 400, error: 'invalid_locale' };
    }
    const named = typeof body['organisation'] === 'string' ? body['organisation'] : undefined;
    if (named === undefined) return { ok: false, status: 400, error: 'organisation_required' };
    const served = await this.oidc.organisationFor(client, named);
    if (served === undefined) {
      this.log('warn', 'oidc.work_owner.organisation_not_served', context, {
        client: client.clientId,
      });
      return { ok: false, status: 403, error: 'organisation_not_served' };
    }

    try {
      const result = await setUpWorkOwner(
        { security: this.security, prisma: this.prisma, environment: this.environment },
        {
          tenantId: served.tenantId,
          organisation: served.key,
          owner,
          ownerName,
          locale,
          actor: `oidc-client:${client.clientId}`,
          createdBy: `oidc-client:${client.clientId}`,
          correlationId: toCorrelationId(context.correlationId),
          via: 'oidc-work-owner',
          productHome: productHomeOf(client, 'work', served.key),
        },
      );
      this.log('info', 'oidc.work_owner.ready', context, {
        client: client.clientId,
        organisation: served.key,
        account: result.ownerAccountId,
        created: result.ownerCreated,
        roleGiven: result.roleGiven,
        invitation: result.invitation,
        accessNotice: result.accessNotice ?? false,
      });
      return {
        ok: true,
        status: 200,
        body: {
          organisationId: served.tenantId,
          accountId: result.ownerAccountId,
          invitation: result.invitation,
        },
      };
    } catch (error) {
      if (!(error instanceof WorkOwnerRefused)) throw error;
      this.log('warn', 'oidc.work_owner.refused', context, {
        client: client.clientId,
        organisation: served.key,
        reason: error.reason,
      });
      const refused = REFUSED[error.reason];
      return { ok: false, status: refused.status, error: refused.error };
    }
  }

  /** Structured, and never a secret, an address or a token. */
  private log(
    level: 'info' | 'warn',
    event: string,
    context: OidcRequestContext,
    fields: Readonly<Record<string, unknown>>,
  ): void {
    this.logger[level]({ event, correlationId: context.correlationId, ...fields }, event);
  }
}
