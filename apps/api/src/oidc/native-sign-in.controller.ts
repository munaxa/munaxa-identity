import { Body, Controller, Get, NotFoundException, Post, Query, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';

import { SESSION_COOKIE, setCookies } from '../auth/cookies.js';
import { SSO_BINDING_COOKIE } from '../sso/sso.controller.js';
import { withPageCsp } from '../ui/layout.js';
import { oidcErrorPage } from '../ui/oidc-error.page.js';
import type { OidcRequestContext } from './oidc-provider.service.js';
import {
  NativeSignInService,
  type NativeAuthorizeQuery,
  type NativeFormOutcome,
} from './native-sign-in.service.js';

/**
 * Sign-in for Munaxa's own native apps (RFC 8252 with PKCE; `NativeSignInService`). Every route
 * answers 404 unless `IDENTITY_NATIVE_SIGN_IN=enabled`. Contract: `docs/runbooks/native-sign-in.md`.
 *
 *     GET  /api/auth/native/authorize   in the system browser; reads the Identity session cookie
 *     POST /api/auth/native/token       from the app; never reads a cookie
 *     POST /api/auth/native/revoke      from the app; never reads a cookie
 *     POST /api/auth/native/password    from the app's own sign-in form (ADR-0012); no cookie
 *     POST /api/auth/native/organization  the organisation picked after the password; no cookie
 *     POST /api/auth/native/two-step    the two-step code; no cookie
 *     POST /api/auth/native/passkey/options  a passkey challenge (ADR-0018); no cookie
 *     POST /api/auth/native/passkey     the phone's signed answer; then as after a password
 */
@Controller('auth/native')
export class NativeSignInController {
  public constructor(private readonly native: NativeSignInService) {}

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
      'state',
      'code_challenge',
      'code_challenge_method',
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
    const outcome = await this.native.authorize(
      params as NativeAuthorizeQuery,
      jar[SESSION_COOKIE],
      request.originalUrl,
      { ...contextOf(request), origin: `${request.protocol}://${request.get('host') ?? ''}` },
    );
    response.setHeader('cache-control', 'no-store');
    response.setHeader('referrer-policy', 'no-referrer');
    switch (outcome.kind) {
      case 'invalid':
        withPageCsp(response).status(400).type('html').send(oidcErrorPage());
        return;
      case 'login':
        response.redirect(303, outcome.location);
        return;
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
      default:
        response.redirect(303, outcome.url);
    }
  }

  @Post('token')
  public async token(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    const outcome = await this.native.token(body ?? {}, contextOf(request));
    response.setHeader('cache-control', 'no-store').setHeader('pragma', 'no-cache');
    if (outcome.ok) {
      response.status(200).json(outcome.body);
      return;
    }
    response.status(outcome.status).json({ error: outcome.error });
  }

  @Post('revoke')
  public async revoke(
    @Body() body: Record<string, unknown>,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    await this.native.revoke(body ?? {});
    // RFC 7009: the same answer whether or not the token was known.
    response.setHeader('cache-control', 'no-store').status(200).json({});
  }

  @Post('password')
  public async password(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    send(response, await this.native.password(body ?? {}, contextOf(request)));
  }

  @Post('organization')
  public async organization(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    send(response, await this.native.organization(body ?? {}, contextOf(request)));
  }

  @Post('two-step')
  public async twoStep(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    send(response, await this.native.twoStep(body ?? {}, contextOf(request)));
  }

  @Post('passkey/options')
  public async passkeyOptions(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    send(response, await this.native.passkeyOptions(body ?? {}, contextOf(request)));
  }

  @Post('passkey')
  public async passkey(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    send(response, await this.native.passkey(body ?? {}, contextOf(request)));
  }

  private requireEnabled(): void {
    if (!this.native.enabled) throw new NotFoundException();
  }
}

const send = (response: Response, outcome: NativeFormOutcome): void => {
  response.setHeader('cache-control', 'no-store').setHeader('pragma', 'no-cache');
  if (outcome.retryAfterSeconds !== undefined) {
    response.setHeader('retry-after', String(outcome.retryAfterSeconds));
  }
  response.status(outcome.status).json(outcome.body);
};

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
