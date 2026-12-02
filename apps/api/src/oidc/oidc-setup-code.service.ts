import { Inject, Injectable } from '@nestjs/common';
import { inviteClientIds, type IdentityEnvironment } from '@identity/config';
import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId, type UserId } from '@munaxa/types';
import type { Logger } from 'pino';

import { isWithoutEmail } from '../account/employee-numbers.js';
import {
  SETUP_CODES_PER_DAY,
  countSetupCode,
  madeByClient,
} from '../organisation/organisation-setup-code.service.js';
import { OrganisationTwoStepService } from '../organisation/organisation-two-step.service.js';
import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import { OidcAccountsService } from './oidc-accounts.service.js';
import { OidcProviderService, type OidcRequestContext } from './oidc-provider.service.js';

/**
 * A setup code for a member with no email address, asked by the product that made their login
 * with its own client (ADR-0015): Munaxa School, whose administrators sign in to School.
 *
 *     POST /api/auth/oidc/accounts/setup-code   client_id + client_secret,
 *       { sub, organisation?, requested_by? (the product's own user id, audit only) }
 *     → 200 { sub, code, expires_at, organisation, employee_number }
 *
 * The product decides which of its administrators may ask (School: user administration, with the
 * second factor School requires of staff administrators) and shows the code once. Identity checks
 * what only it can:
 *
 * - the client may invite (`IDENTITY_OIDC_INVITE_CLIENTS`) and serves the organisation;
 * - the account is a login of that organisation with **no email address**, active, and was made
 *   **by this client** (`oidc-client:<id>`): a product can never reset a sign-in another product,
 *   an operator or a person made;
 * - never an administrator, privileged holder or anyone who lost a role in the last 30 days;
 * - at most `SETUP_CODES_PER_DAY` codes per organisation per UTC day, counted with the organisation
 *   API's.
 *
 * The code: eight digits, 72 hours, five wrong answers, one live per person, kept only as an HMAC
 * (`PasswordRecovery.issueSetupCode`). Every issue is in the chained audit trail.
 */

export type SetupCodeOutcome =
  | { readonly ok: true; readonly body: Readonly<Record<string, string>> }
  | {
      readonly ok: false;
      readonly status: 400 | 401 | 403 | 404 | 409 | 429 | 503;
      readonly error: string;
    };

const SUBJECT = /^[A-Za-z0-9_-]{1,64}$/;

@Injectable()
export class OidcSetupCodeService {
  private readonly inviters: ReadonlySet<string>;

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly prisma: PrismaService,
    private readonly oidc: OidcProviderService,
    private readonly accounts: OidcAccountsService,
    private readonly twoStep: OrganisationTwoStepService,
  ) {
    this.inviters = new Set(inviteClientIds(environment.IDENTITY_OIDC_INVITE_CLIENTS));
  }

  public get enabled(): boolean {
    return this.accounts.enabled;
  }

  public async issue(
    body: Readonly<Record<string, unknown>>,
    authorization: string | undefined,
    context: OidcRequestContext,
  ): Promise<SetupCodeOutcome> {
    const authenticated = this.oidc.authenticateClient(body, authorization, context);
    if (!authenticated.ok) return authenticated;
    const client = authenticated.client;
    if (!this.inviters.has(client.clientId)) {
      return { ok: false, status: 403, error: 'invitations_not_allowed' };
    }
    const sub = body['sub'];
    if (typeof sub !== 'string' || !SUBJECT.test(sub)) {
      return { ok: false, status: 400, error: 'invalid_request' };
    }
    // The product's own user who asked (School's administrator), for the audit trail only (L-10).
    const asked = body['requested_by'];
    const requestedBy =
      typeof asked === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(asked) ? asked : undefined;
    const named = typeof body['organisation'] === 'string' ? body['organisation'] : undefined;
    const served = await this.oidc.organisationFor(client, named);
    if (served === undefined) return { ok: false, status: 403, error: 'organisation_not_served' };
    if (this.security.recovery.availability !== 'available') {
      return { ok: false, status: 503, error: 'setup_code_unavailable' };
    }
    const tenantId = served.tenantId;
    const userId = sub as UserId;
    const row = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityAccount.findFirst({
        where: { tenantId, id: userId },
        select: {
          identifier: true,
          employeeNumber: true,
          status: true,
          passwordHash: true,
          createdBy: true,
        },
      }),
    );
    // Not this client's login, or not one at all: one answer.
    if (row === null || !madeByClient(row.createdBy, client.clientId)) {
      return this.refused('account_not_found', 404, client.clientId, context);
    }
    if (!isWithoutEmail(row.identifier) || row.employeeNumber === null) {
      return this.refused('account_has_email', 409, client.clientId, context);
    }
    if (row.status !== 'active' || row.passwordHash === null) {
      return this.refused('account_disabled', 409, client.clientId, context);
    }
    if (await this.twoStep.privileged(tenantId, userId)) {
      return this.refused('privileged_account', 409, client.clientId, context);
    }
    if ((await countSetupCode(this.security, tenantId)) > SETUP_CODES_PER_DAY) {
      return this.refused('setup_code_daily_limit', 429, client.clientId, context);
    }
    const issued = await this.security.recovery.issueSetupCode({
      tenantId,
      userId,
      organisation: served.key,
      employeeNumber: row.employeeNumber,
    });
    if (issued === undefined) return { ok: false, status: 503, error: 'setup_code_unavailable' };
    const expiresAt = new Date(issued.expiresAt).toISOString();
    await this.security.audit.write(
      anonymousAuditEvent(tenantId, toCorrelationId(context.correlationId), {
        name: 'config.changed',
        outcome: 'success',
        target: { type: 'account', id: userId },
        payload: {
          change: 'account.setup-code.issued',
          via: `oidc-client:${client.clientId}`,
          ...(requestedBy === undefined ? {} : { requestedBy }),
          expiresAt,
        },
      }),
    );
    this.logger.info(
      {
        event: 'oidc.accounts.setup_code',
        correlationId: context.correlationId,
        client: client.clientId,
      },
      'oidc.accounts.setup_code',
    );
    return {
      ok: true,
      body: {
        sub,
        code: issued.code,
        expires_at: expiresAt,
        organisation: served.key,
        employee_number: row.employeeNumber,
      },
    };
  }

  private refused(
    error: string,
    status: 404 | 409 | 429,
    client: string,
    context: OidcRequestContext,
  ): SetupCodeOutcome {
    this.logger.warn(
      {
        event: 'oidc.accounts.setup_code_refused',
        correlationId: context.correlationId,
        client,
        error,
      },
      'oidc.accounts.setup_code_refused',
    );
    return { ok: false, status, error };
  }
}
