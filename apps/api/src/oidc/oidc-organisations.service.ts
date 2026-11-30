import { Inject, Injectable } from '@nestjs/common';

import {
  inviteClientIds,
  servesManyOrganisations,
  type IdentityEnvironment,
} from '@identity/config';
import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId, type TenantId } from '@munaxa/types';
import type { Logger } from 'pino';

import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import { ControlApprovals } from './control-approval.js';
import { OidcProviderService, type OidcRequestContext } from './oidc-provider.service.js';

/**
 * A product deployment creates the Identity organisation of a new customer (walkthrough H-1).
 *
 *     POST /api/auth/oidc/organisations      client_id + client_secret, key, name
 *
 * When Munaxa Control's "New school" reaches the School deployment, School asks for the school's
 * own organisation here, then invites the principal into it (`/api/auth/oidc/accounts`). No
 * operator, no configuration change, no restart.
 *
 * What it guarantees:
 *
 * - **Only clients allowed to.** A multi-organisation client (organisation `*`) named in
 *   `IDENTITY_OIDC_ORGANISATION_CLIENTS`. Off (404) when that list is empty.
 * - **Only new organisations, unless Control approved.** An existing key is never handed to the
 *   caller on its own say-so: it answers `exists` only when this same client already serves it (a
 *   retry), otherwise `organisation_taken`. With `approval`, a JWS Munaxa Control signed for this
 *   organisation and this client's product (ADR-0011, `control-approval.ts`), the client may serve
 *   an existing customer's organisation too, so one customer stays one organisation.
 * - **Never Munaxa's own.** Keys beginning `munaxa` (Munaxa Group's own `munaxa-group` among them)
 *   and a few words (`root`, `admin`, …) are reserved: a customer's school is never in Munaxa's
 *   organisation.
 * - **Bounded.** At most 20 new organisations per client per hour.
 * - **Least privilege in the database.** The runtime role cannot write `identity_tenant`; the one
 *   way in is `identity_create_organisation`, which only adds (see its migration).
 * - **Grants nothing.** The organisation has no members, roles or connections until the product
 *   invites someone; what people may do stays in the product.
 */

export type OrganisationOutcome =
  | {
      readonly ok: true;
      readonly status: 200 | 201;
      readonly body: { readonly result: 'created' | 'exists'; readonly organisation: string };
    }
  | {
      readonly ok: false;
      readonly status: 400 | 401 | 403 | 409 | 429;
      readonly error: string;
    };

const KEY = /^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/;

/**
 * The product a client acts for, from its id's first word (`school-nonprod` is School): what a
 * Control approval must name. A client named otherwise matches no approval.
 */
const productOf = (clientId: string): string => clientId.split('-')[0] ?? '';

@Injectable()
export class OidcOrganisationsService {
  private readonly creators: ReadonlySet<string>;
  private readonly approvals: ControlApprovals;

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly prisma: PrismaService,
    private readonly oidc: OidcProviderService,
  ) {
    // Startup refused a listed client that is not a multi-organisation client.
    this.creators = new Set(inviteClientIds(environment.IDENTITY_OIDC_ORGANISATION_CLIENTS));
    this.approvals = new ControlApprovals(environment.IDENTITY_CONTROL_APPROVAL_KEY);
  }

  public get enabled(): boolean {
    return this.oidc.enabled && this.creators.size > 0;
  }

  public async create(
    body: Readonly<Record<string, unknown>>,
    authorization: string | undefined,
    context: OidcRequestContext,
  ): Promise<OrganisationOutcome> {
    const authenticated = this.oidc.authenticateClient(body, authorization, context);
    if (!authenticated.ok) return authenticated;
    const client = authenticated.client;
    if (!this.creators.has(client.clientId) || !servesManyOrganisations(client)) {
      this.log('warn', 'oidc.organisations.client_not_allowed', context, {
        client: client.clientId,
      });
      return { ok: false, status: 403, error: 'organisations_not_allowed' };
    }

    const key = typeof body['key'] === 'string' ? body['key'].trim().toLowerCase() : '';
    const name = typeof body['name'] === 'string' ? body['name'].trim() : '';
    if (!KEY.test(key) || name.length === 0 || name.length > 200 || /[\u0000-\u001f]/.test(name)) {
      return { ok: false, status: 400, error: 'invalid_organisation' };
    }

    // An approval Munaxa Control signed for this organisation (ADR-0011): the customer exists and
    // an operator added this product to it. Without one, only a new organisation is made.
    let approval: string | undefined;
    if (body['approval'] !== undefined) {
      const check = this.approvals.check(body['approval'], {
        organisation: key,
        product: productOf(client.clientId),
      });
      if (!check.ok) {
        this.log('warn', 'oidc.organisations.approval_refused', context, {
          client: client.clientId,
          key,
          reason: check.reason,
        });
        return { ok: false, status: 403, error: 'approval_refused' };
      }
      approval = check.approval.id;
    }
    const approved = approval !== undefined;

    // A key a configured client is bound to (Docs' `docs-acme|acme|…`) belongs to that product's
    // customer, even before anybody created it: never hand it to another product unless Control
    // approved this product for that customer.
    if (!approved && this.oidc.configuredClientsOf(key, client.clientId).length > 0) {
      this.log('warn', 'oidc.organisations.taken', context, { client: client.clientId, key });
      return { ok: false, status: 409, error: 'organisation_taken' };
    }

    const createdBy = `oidc-client:${client.clientId}`;
    const rows = approved
      ? await this.prisma.$queryRaw<{ status: string; tenant_id: string | null }[]>`
          select status, tenant_id from identity_use_organisation(
            ${key}, ${name}, ${client.clientId}, ${createdBy}, ${approval})`
      : await this.prisma.$queryRaw<{ status: string; tenant_id: string | null }[]>`
          select status, tenant_id from identity_create_organisation(
            ${key}, ${name}, ${client.clientId}, ${createdBy})`;
    const outcome = rows[0];
    switch (outcome?.status) {
      case 'created':
        await this.audit(outcome.tenant_id as TenantId, context, client.clientId, key);
        this.log('info', 'oidc.organisations.created', context, { client: client.clientId, key });
        return { ok: true, status: 201, body: { result: 'created', organisation: key } };
      case 'granted':
        await this.audit(
          outcome.tenant_id as TenantId,
          context,
          client.clientId,
          key,
          'granted',
          approval,
        );
        this.log('info', 'oidc.organisations.granted', context, {
          client: client.clientId,
          key,
          approval,
        });
        return { ok: true, status: 200, body: { result: 'exists', organisation: key } };
      case 'exists':
        return { ok: true, status: 200, body: { result: 'exists', organisation: key } };
      case 'taken':
        this.log('warn', 'oidc.organisations.taken', context, { client: client.clientId, key });
        return { ok: false, status: 409, error: 'organisation_taken' };
      case 'replayed':
        // Each Control approval grants once (its id is recorded with the grant).
        this.log('warn', 'oidc.organisations.approval_refused', context, {
          client: client.clientId,
          key,
          reason: 'replayed',
        });
        return { ok: false, status: 403, error: 'approval_refused' };
      case 'reserved':
        this.log('warn', 'oidc.organisations.reserved', context, { client: client.clientId, key });
        return { ok: false, status: 403, error: 'organisation_reserved' };
      case 'limited':
        return { ok: false, status: 429, error: 'too_many_organisations' };
      default:
        return { ok: false, status: 400, error: 'invalid_organisation' };
    }
  }

  private async audit(
    tenantId: TenantId,
    context: OidcRequestContext,
    clientId: string,
    key: string,
    change: 'created' | 'granted' = 'created',
    approval?: string,
  ): Promise<void> {
    await this.security.audit
      .write(
        anonymousAuditEvent(tenantId, toCorrelationId(context.correlationId), {
          name: 'config.changed',
          outcome: 'success',
          actor: { kind: 'service' as const, id: `oidc-client:${clientId}` },
          payload: {
            change: `organisation.${change}`,
            organisation: key,
            client: clientId,
            // The Control approval (its `jti`, Control's onboarding request) behind a grant.
            ...(approval === undefined ? {} : { approval }),
          },
        }),
      )
      .catch((error: unknown) => {
        process.stderr.write(
          `[identity] oidc organisations audit write failed: ${String(error)}\n`,
        );
      });
  }

  /** Structured, and never a secret or a token. An organisation key is not personal data. */
  private log(
    level: 'info' | 'warn',
    event: string,
    context: OidcRequestContext,
    fields: Readonly<Record<string, unknown>>,
  ): void {
    this.logger[level]({ event, correlationId: context.correlationId, ...fields }, event);
  }
}
