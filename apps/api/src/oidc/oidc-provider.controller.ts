import {
  Body,
  Controller,
  Get,
  Headers,
  NotFoundException,
  Post,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';

import { SESSION_COOKIE, setCookies } from '../auth/cookies.js';
import { SSO_BINDING_COOKIE } from '../sso/sso.controller.js';
import { withPageCsp } from '../ui/layout.js';
import { oidcErrorPage } from '../ui/oidc-error.page.js';
import { NativeExchangeService, TOKEN_EXCHANGE_GRANT } from './native-exchange.service.js';
import { OidcAccountsService } from './oidc-accounts.service.js';
import { OidcOrganisationsService } from './oidc-organisations.service.js';
import { OidcWorkOwnerService } from './oidc-work-owner.service.js';
import { OidcSetupCodeService } from './oidc-setup-code.service.js';
import { OidcSignInRuleService } from './oidc-sign-in-rule.service.js';
import {
  OidcProviderService,
  type AuthorizeQuery,
  type OidcRequestContext,
} from './oidc-provider.service.js';

/**
 * Identity as the OpenID Connect provider for other Munaxa products (ADR-0008).
 *
 *     GET  /api/auth/oidc/.well-known/openid-configuration   discovery
 *     GET  /api/auth/oidc/jwks                               the public signing key
 *     GET  /api/auth/oidc/authorize                          browser: sign in, then back with a code
 *     POST /api/auth/oidc/token                              client: the code for an id token, or
 *                                                            a native app's sign-in for one (ADR-0013)
 *     POST /api/auth/oidc/accounts                           client: invite a member of its organisation
 *     POST /api/auth/oidc/accounts/setup-code                client: setup code for its no-email login
 *     POST /api/auth/oidc/sign-in-rule                       client: read or set the passkey rule (ADR-0018)
 *     POST /api/auth/oidc/organisations                      client: a new customer's own organisation
 *     POST /api/auth/oidc/organisations/close                client: remove it once its data is deleted
 *     POST /api/auth/oidc/work-owner                         Work's client: that customer's first administrator
 *
 * All five answer 404 unless `IDENTITY_OIDC_PROVIDER=enabled`; `accounts` also needs
 * `IDENTITY_OIDC_ACCOUNT_INVITES=enabled` (`OidcAccountsService`).
 */
@Controller('auth/oidc')
export class OidcProviderController {
  public constructor(
    private readonly oidc: OidcProviderService,
    private readonly accounts: OidcAccountsService,
    private readonly setupCodes: OidcSetupCodeService,
    private readonly signInRule: OidcSignInRuleService,
    private readonly organisations: OidcOrganisationsService,
    private readonly workOwner: OidcWorkOwnerService,
    private readonly exchange: NativeExchangeService,
  ) {}

  @Get('.well-known/openid-configuration')
  public discovery(@Res() response: Response): void {
    this.requireEnabled();
    response.setHeader('cache-control', 'public, max-age=300').json(this.oidc.discovery());
  }

  @Get('jwks')
  public jwks(@Res() response: Response): void {
    this.requireEnabled();
    response.setHeader('cache-control', 'public, max-age=300').json(this.oidc.jwks());
  }

  @Get('authorize')
  public async authorize(
    @Query() query: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    const params: Record<string, string | undefined> = {};
    for (const key of [
      'response_type',
      'client_id',
      'redirect_uri',
      'scope',
      'state',
      'nonce',
      'code_challenge',
      'code_challenge_method',
      'prompt',
      'acr_values',
      'mfa_step',
      'organization',
      'login_hint',
      'sign_in',
      'sso_returned',
      'lang',
    ] as const) {
      const value = query[key];
      params[key] = typeof value === 'string' ? value : undefined;
    }
    // Any `sso_returned`, repeated ones included, means "back from the company's page" (review L3).
    if (query.sso_returned !== undefined) params.sso_returned = '1';
    const jar = (request as Request & { cookies?: Record<string, string> }).cookies ?? {};
    const outcome = await this.oidc.authorize(
      params as AuthorizeQuery,
      jar[SESSION_COOKIE],
      request.originalUrl,
      { ...contextOf(request), origin: `${request.protocol}://${request.get('host') ?? ''}` },
    );
    response.setHeader('cache-control', 'no-store');
    response.setHeader('referrer-policy', 'no-referrer');
    switch (outcome.kind) {
      case 'company':
        // The same browser binding the company sign-in page sets (`SsoController.start`).
        setCookies(response, [
          {
            name: SSO_BINDING_COOKIE,
            value: outcome.binding,
            options: {
              path: '/',
              maxAgeSeconds: outcome.ttlSeconds,
              secure: true,
              httpOnly: true,
              sameSite: 'lax',
            },
          },
        ]);
        response.redirect(303, outcome.url);
        return;
      case 'invalid':
        withPageCsp(response).status(400).type('html').send(oidcErrorPage());
        return;
      case 'login':
        // No organisation: a multi-organisation client named none, and the person signs in with
        // their address alone (ADR-0010 §3); the request then uses their own organisation.
        response.redirect(
          303,
          `/api/auth/login?${
            outcome.organisation === undefined
              ? ''
              : `organisation=${encodeURIComponent(outcome.organisation)}&`
          }returnTo=${encodeURIComponent(outcome.returnTo)}`,
        );
        return;
      case 'step-up':
        // Not enrolled: the signed-in person sets up two-step verification, then comes back here,
        // which (now enrolled) asks for a fresh sign-in with the code.
        response.redirect(
          303,
          outcome.enrolled
            ? `/api/auth/login?organisation=${encodeURIComponent(outcome.organisation)}&reason=mfa&returnTo=${encodeURIComponent(outcome.returnTo)}`
            : `/api/auth/mfa/enroll?reason=required&returnTo=${encodeURIComponent(outcome.returnTo)}`,
        );
        return;
      case 'switch':
        // The person belongs to the client's organisation but is signed in to another. They
        // choose to move, with a click on Identity's own page (an origin-checked POST), and come
        // back here; a link alone never moves anybody's session (review R-5).
        response.redirect(
          303,
          `/api/auth/organisations?returnTo=${encodeURIComponent(outcome.returnTo)}`,
        );
        return;
      default:
        response.redirect(303, outcome.url);
    }
  }

  @Post('token')
  public async token(
    @Body() body: Record<string, unknown>,
    @Headers('authorization') authorization: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    const context = contextOf(request);
    const outcome =
      body?.grant_type === TOKEN_EXCHANGE_GRANT
        ? await this.exchange.exchange(body, authorization, context)
        : await this.oidc.token(body ?? {}, authorization, context);
    response.setHeader('cache-control', 'no-store').setHeader('pragma', 'no-cache');
    if (outcome.ok) {
      response.status(200).json(outcome.body);
      return;
    }
    if (outcome.status === 401) response.setHeader('www-authenticate', 'Basic realm="identity"');
    response.status(outcome.status).json({ error: outcome.error });
  }

  @Post('accounts')
  public async invite(
    @Body() body: Record<string, unknown>,
    @Headers('authorization') authorization: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    if (!this.accounts.enabled) throw new NotFoundException();
    const outcome = await this.accounts.invite(body ?? {}, authorization, contextOf(request));
    response.setHeader('cache-control', 'no-store');
    if (outcome.ok) {
      response.status(outcome.status).json(outcome.body);
      return;
    }
    if (outcome.status === 401) response.setHeader('www-authenticate', 'Basic realm="identity"');
    response.status(outcome.status).json({ error: outcome.error });
  }

  /** A setup code for a login with no email address this client made (ADR-0015). */
  @Post('accounts/setup-code')
  public async setupCode(
    @Body() body: Record<string, unknown>,
    @Headers('authorization') authorization: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    if (!this.setupCodes.enabled) throw new NotFoundException();
    const outcome = await this.setupCodes.issue(body ?? {}, authorization, contextOf(request));
    response.setHeader('cache-control', 'no-store');
    if (outcome.ok) {
      response.status(200).json(outcome.body);
      return;
    }
    if (outcome.status === 401) response.setHeader('www-authenticate', 'Basic realm="identity"');
    if (outcome.status === 429) response.setHeader('retry-after', '3600');
    response.status(outcome.status).json({ error: outcome.error });
  }

  /** The organisation's passkey rule, read or set by a product's own administrator (ADR-0018). */
  @Post('sign-in-rule')
  public async signInRuleOf(
    @Body() body: Record<string, unknown>,
    @Headers('authorization') authorization: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    if (!this.signInRule.enabled) throw new NotFoundException();
    const outcome = await this.signInRule.answer(body ?? {}, authorization, contextOf(request));
    response.setHeader('cache-control', 'no-store');
    if (outcome.ok) {
      response.status(200).json(outcome.body);
      return;
    }
    if (outcome.status === 401) response.setHeader('www-authenticate', 'Basic realm="identity"');
    response.status(outcome.status).json({ error: outcome.error });
  }

  @Post('organisations')
  public async createOrganisation(
    @Body() body: Record<string, unknown>,
    @Headers('authorization') authorization: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    if (!this.organisations.enabled) throw new NotFoundException();
    const outcome = await this.organisations.create(body ?? {}, authorization, contextOf(request));
    response.setHeader('cache-control', 'no-store');
    if (outcome.ok) {
      response.status(outcome.status).json(outcome.body);
      return;
    }
    if (outcome.status === 401) response.setHeader('www-authenticate', 'Basic realm="identity"');
    response.status(outcome.status).json({ error: outcome.error });
  }

  @Post('organisations/close')
  public async closeOrganisation(
    @Body() body: Record<string, unknown>,
    @Headers('authorization') authorization: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    if (!this.organisations.enabled) throw new NotFoundException();
    const outcome = await this.organisations.close(body ?? {}, authorization, contextOf(request));
    response.setHeader('cache-control', 'no-store');
    if (outcome.ok) {
      response.status(outcome.status).json(outcome.body);
      return;
    }
    if (outcome.status === 401) response.setHeader('www-authenticate', 'Basic realm="identity"');
    response.status(outcome.status).json({ error: outcome.error });
  }

  @Post('work-owner')
  public async giveWorkOwner(
    @Body() body: Record<string, unknown>,
    @Headers('authorization') authorization: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    if (!this.workOwner.enabled) throw new NotFoundException();
    const outcome = await this.workOwner.give(body ?? {}, authorization, contextOf(request));
    response.setHeader('cache-control', 'no-store');
    if (outcome.ok) {
      response.status(outcome.status).json(outcome.body);
      return;
    }
    if (outcome.status === 401) response.setHeader('www-authenticate', 'Basic realm="identity"');
    response.status(outcome.status).json({ error: outcome.error });
  }

  private requireEnabled(): void {
    if (!this.oidc.enabled) throw new NotFoundException();
  }
}

const contextOf = (request: Request): OidcRequestContext => {
  const userAgent = request.headers['user-agent'];
  return {
    ...(userAgent === undefined
      ? {}
      : { userAgent: Array.isArray(userAgent) ? userAgent[0] : userAgent }),
    ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
    correlationId: (request as Request & { correlationId?: string }).correlationId ?? randomUUID(),
  };
};
