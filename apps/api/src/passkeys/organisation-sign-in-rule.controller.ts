import { Body, Controller, Get, Inject, Param, Put, Req, Res } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId } from '@munaxa/types';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import type { IdentityEnvironment } from '@identity/config';

import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import { answerOrganisation } from '../organisation/organisation-http.js';
import {
  OrganisationRolesService,
  type Administrator,
  type RolesOutcome,
} from '../organisation/organisation-roles.service.js';
import { PasskeyService } from './passkey.service.js';
import {
  isPasswordRule,
  SignInRules,
  type PasswordRule,
  type SignInRuleStats,
} from './sign-in-rules.js';

export interface SignInRuleAnswer {
  readonly passkeysAvailable: boolean;
  readonly passwordRule: PasswordRule;
  readonly stats: SignInRuleStats;
}

/**
 * The organisation's rule for passwords once people have a passkey (owner, 14 Dec 2026; ADR-0018),
 * from a product's admin Settings page:
 *
 *     GET /api/auth/organisation/products/:product/sign-in   → { passkeysAvailable, passwordRule, stats }
 *     PUT /api/auth/organisation/products/:product/sign-in   { passwordRule } → the same
 *
 * `passwordRule`: `everyone` (the default: everyone keeps their password), `admins-and-hr`
 * (administrators and HR who have a passkey must use it), `passkey-holders` (everyone who has a
 * passkey must use it). Nobody without a passkey is ever refused their password, so no rule can
 * lock anybody out. The rule is the organisation's, whichever product's page set it.
 *
 * **Who may:** the product's administrator only (not HR's employee-login grant). Changing it needs
 * a session that used its second factor (a passkey counts), or one confirmed within
 * `MFA_REAUTH_WINDOW`, as every other security setting. Audited as `security.policy.changed`.
 */
@Controller('auth/organisation/products/:product/sign-in')
export class OrganisationSignInRuleController {
  public constructor(
    private readonly rules: SignInRules,
    private readonly passkeys: PasskeyService,
    private readonly roles: OrganisationRolesService,
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(LOGGER) private readonly logger: Logger,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
  ) {}

  @Get()
  public async read(
    @Param('product') product: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.answer(request, response, product, async (admin) => ({
      ok: true,
      value: await this.state(admin),
    }));
  }

  @Put()
  public async change(
    @Param('product') product: string,
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.answer(request, response, product, async (admin) => {
      const rule = body?.passwordRule;
      if (!isPasswordRule(rule)) return { ok: false, refusal: 'invalid-request' };
      if (!this.passkeys.enabled && rule !== 'everyone') {
        return { ok: false, refusal: 'invalid-request' };
      }
      if (!(await this.confirmed(admin))) {
        await this.roles.recordRefusal(
          admin.tenantId,
          admin.userId,
          admin.correlationId,
          admin.product,
          'reauthentication-required',
          { change: 'sign-in.password-rule' },
        );
        return { ok: false, refusal: 'reauthentication-required' };
      }
      const before = await this.rules.rule(admin.tenantId);
      if (before !== rule) {
        await this.rules.setRule(
          admin.tenantId,
          rule,
          `organisation-api:${admin.product.key}:${admin.userId}`,
        );
        await this.security.audit.write(
          anonymousAuditEvent(admin.tenantId, toCorrelationId(admin.correlationId), {
            name: 'security.policy.changed',
            outcome: 'success',
            actor: { kind: 'user', id: admin.userId },
            target: { type: 'organisation', id: admin.tenantId },
            payload: {
              change: 'sign-in.password-rule',
              from: before,
              to: rule,
              product: admin.product.key,
              via: 'organisation-api',
            },
          }),
        );
      }
      return { ok: true, value: await this.state(admin) };
    });
  }

  private async state(admin: Administrator): Promise<SignInRuleAnswer> {
    const [passwordRule, stats] = await Promise.all([
      this.rules.rule(admin.tenantId),
      this.rules.stats(admin.tenantId),
    ]);
    return { passkeysAvailable: this.passkeys.enabled, passwordRule, stats };
  }

  private async confirmed(admin: Administrator): Promise<boolean> {
    if (admin.mfaSatisfied === true) return true;
    const at = await this.security.reauthentication.confirmedAt(
      admin.tenantId,
      admin.sessionId,
      admin.sessionCreatedAt,
    );
    return at !== undefined;
  }

  private answer<T>(
    request: Request,
    response: Response,
    product: string,
    work: (admin: Administrator) => Promise<RolesOutcome<T>>,
  ): Promise<void> {
    return answerOrganisation(
      {
        request,
        response,
        product,
        environment: this.environment,
        logger: this.logger,
        caller: (token, key, correlationId) => this.roles.administrator(token, key, correlationId),
      },
      work,
    );
  }
}
