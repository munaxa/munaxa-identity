import { Inject, Injectable } from '@nestjs/common';
import { inviteClientIds, type IdentityEnvironment } from '@identity/config';
import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId, type TenantId } from '@munaxa/types';
import type { Logger } from 'pino';

import { PasskeyService } from '../passkeys/passkey.service.js';
import {
  isPasswordRule,
  SignInRules,
  type PasswordRule,
  type SignInRuleStats,
} from '../passkeys/sign-in-rules.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import { OidcAccountsService } from './oidc-accounts.service.js';
import { OidcProviderService, type OidcRequestContext } from './oidc-provider.service.js';

/**
 * The organisation's passkey rule (ADR-0018), for a product whose administrators sign in to the
 * product itself and whose roles live there: Munaxa School (ADR-0018 "School", owner 14 Dec 2026).
 * Work uses the organisation API with the administrator's own token instead.
 *
 *     POST /api/auth/oidc/sign-in-rule   client_id + client_secret,
 *       { organisation?, password_rule?, requested_by? (the product's own user id, audit only) }
 *     → 200 { passkeys_available, password_rule, stats: { people, people_with_passkey,
 *             admins_and_hr, admins_and_hr_with_passkey } }
 *
 * Without `password_rule` it only reads. The product decides which of its administrators may ask
 * (School: school administrators, with the second factor School requires of them); Identity checks
 * that the client may invite (`IDENTITY_OIDC_INVITE_CLIENTS`) and serves the organisation, the same
 * trust as inviting staff and issuing setup codes. The rule only ever refuses the password of
 * somebody who already has a passkey, so no setting locks anybody out. Every change is in the
 * chained audit trail with the client and the product's user who asked.
 */

export type SignInRuleOutcome =
  | { readonly ok: true; readonly body: Readonly<Record<string, unknown>> }
  | { readonly ok: false; readonly status: 400 | 401 | 403 | 404; readonly error: string };

const REQUESTER = /^[A-Za-z0-9_-]{1,64}$/;

@Injectable()
export class OidcSignInRuleService {
  private readonly inviters: ReadonlySet<string>;

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly oidc: OidcProviderService,
    private readonly accounts: OidcAccountsService,
    private readonly rules: SignInRules,
    private readonly passkeys: PasskeyService,
  ) {
    this.inviters = new Set(inviteClientIds(environment.IDENTITY_OIDC_INVITE_CLIENTS));
  }

  public get enabled(): boolean {
    return this.accounts.enabled;
  }

  public async answer(
    body: Readonly<Record<string, unknown>>,
    authorization: string | undefined,
    context: OidcRequestContext,
  ): Promise<SignInRuleOutcome> {
    const authenticated = this.oidc.authenticateClient(body, authorization, context);
    if (!authenticated.ok) return authenticated;
    const client = authenticated.client;
    if (!this.inviters.has(client.clientId)) {
      return { ok: false, status: 403, error: 'invitations_not_allowed' };
    }
    const wanted = body['password_rule'];
    if (wanted !== undefined && !isPasswordRule(wanted)) {
      return { ok: false, status: 400, error: 'invalid_request' };
    }
    if (wanted !== undefined && wanted !== 'everyone' && !this.passkeys.enabled) {
      return { ok: false, status: 400, error: 'passkeys_unavailable' };
    }
    const asked = body['requested_by'];
    const requestedBy = typeof asked === 'string' && REQUESTER.test(asked) ? asked : undefined;
    const named = typeof body['organisation'] === 'string' ? body['organisation'] : undefined;
    const served = await this.oidc.organisationFor(client, named);
    if (served === undefined) return { ok: false, status: 403, error: 'organisation_not_served' };
    const tenantId = served.tenantId;
    if (wanted !== undefined) {
      const before = await this.rules.rule(tenantId);
      if (before !== wanted)
        await this.change(tenantId, before, wanted, client.clientId, requestedBy, context);
    }
    const [rule, stats] = await Promise.all([
      this.rules.rule(tenantId),
      this.rules.stats(tenantId),
    ]);
    return { ok: true, body: answerOf(this.passkeys.enabled, rule, stats) };
  }

  private async change(
    tenantId: TenantId,
    before: PasswordRule,
    rule: PasswordRule,
    clientId: string,
    requestedBy: string | undefined,
    context: OidcRequestContext,
  ): Promise<void> {
    await this.rules.setRule(tenantId, rule, `oidc-client:${clientId}`);
    await this.security.audit.write(
      anonymousAuditEvent(tenantId, toCorrelationId(context.correlationId), {
        name: 'security.policy.changed',
        outcome: 'success',
        actor: { kind: 'service', id: `oidc-client:${clientId}` },
        target: { type: 'organisation', id: tenantId },
        payload: {
          change: 'sign-in.password-rule',
          from: before,
          to: rule,
          via: `oidc-client:${clientId}`,
          ...(requestedBy === undefined ? {} : { requestedBy }),
        },
      }),
    );
    this.logger.info(
      {
        event: 'oidc.sign_in_rule.changed',
        correlationId: context.correlationId,
        client: clientId,
        to: rule,
      },
      'oidc.sign_in_rule.changed',
    );
  }
}

const answerOf = (
  passkeysAvailable: boolean,
  rule: PasswordRule,
  stats: SignInRuleStats,
): Readonly<Record<string, unknown>> => ({
  passkeys_available: passkeysAvailable,
  password_rule: rule,
  stats: {
    people: stats.people,
    people_with_passkey: stats.peopleWithPasskey,
    admins_and_hr: stats.adminsAndHr,
    admins_and_hr_with_passkey: stats.adminsAndHrWithPasskey,
  },
});
