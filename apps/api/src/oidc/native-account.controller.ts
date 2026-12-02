import { Body, Controller, Get, NotFoundException, Post, Query, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';

import type { Principal } from '../auth/principal.js';
import type { OidcRequestContext } from './oidc-provider.service.js';
import { NativeAccountService } from './native-account.service.js';
import type { NativeFormOutcome } from './native-sign-in.service.js';

/**
 * Two-step settings, my devices, changing my password and password reset on Munaxa's own app
 * screens (ADR-0014, `NativeAccountService`). Every route answers 404 unless `IDENTITY_NATIVE_SIGN_IN=enabled`. No
 * cookie is read or set; every POST takes `application/json` only (the edge refuses anything else
 * and any `Sec-Fetch-Site: cross-site`), and every answer is `no-store`.
 */
@Controller('auth/native')
export class NativeAccountController {
  public constructor(private readonly account: NativeAccountService) {}

  @Get('account/two-step')
  public async twoStep(
    @Query('client_id') clientId: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedIn(request, response, clientId, (principal) =>
      this.account.twoStepStatus(principal),
    );
  }

  @Post('account/confirm')
  public async confirm(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedIn(request, response, body?.client_id, (principal, context) =>
      this.account.confirm(principal, body ?? {}, context),
    );
  }

  @Post('account/two-step/setup')
  public async setup(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedIn(request, response, body?.client_id, (principal, context) =>
      this.account.setup(principal, context),
    );
  }

  @Post('account/two-step/confirm')
  public async confirmSetup(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedIn(request, response, body?.client_id, (principal, context) =>
      this.account.confirmSetup(principal, body ?? {}, context),
    );
  }

  @Post('account/two-step/off')
  public async off(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedIn(request, response, body?.client_id, (principal, context) =>
      this.account.turnOff(principal, context),
    );
  }

  @Post('account/two-step/recovery-codes')
  public async recoveryCodes(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedIn(request, response, body?.client_id, (principal, context) =>
      this.account.newRecoveryCodes(principal, context),
    );
  }

  @Get('account/sessions')
  public async devices(
    @Query('client_id') clientId: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedInWithToken(request, response, clientId, (token) =>
      this.account.devices(token),
    );
  }

  @Post('account/sessions/sign-out-others')
  public async signOutOthers(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedInWithToken(request, response, body?.client_id, (token, context) =>
      this.account.signOutOthers(token, context),
    );
  }

  @Post('account/password')
  public async changePassword(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedInWithToken(request, response, body?.client_id, (token, context) =>
      this.account.changePassword(token, body ?? {}, context),
    );
  }

  @Post('password-reset')
  public async resetRequest(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.anonymous(request, response, (context) =>
      this.account.resetRequest(body ?? {}, context),
    );
  }

  @Post('password-reset/code')
  public async resetCode(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.anonymous(request, response, (context) =>
      this.account.resetCode(body ?? {}, context),
    );
  }

  /** A setup code from the person's administrator (ADR-0015). */
  @Post('setup-code')
  public async setupCode(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.anonymous(request, response, (context) =>
      this.account.setupCode(body ?? {}, context),
    );
  }

  @Post('password-reset/new-password')
  public async resetPassword(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.anonymous(request, response, (context) =>
      this.account.resetPassword(body ?? {}, context),
    );
  }

  // -----------------------------------------------------------------------------------------------

  private async signedIn(
    request: Request,
    response: Response,
    clientId: unknown,
    work: (principal: Principal, context: OidcRequestContext) => Promise<NativeFormOutcome>,
  ): Promise<void> {
    await this.anonymous(request, response, async (context) => {
      const caller = await this.account.caller(
        headerOf(request, 'authorization'),
        clientId,
        context,
      );
      if (!caller.ok) return caller.outcome;
      return work(caller.principal, context);
    });
  }

  /**
   * As `signedIn`, for the routes that hand the token itself to a service that resolves it again
   * (`AccountSessionsService`, `PasswordChange`): the caller is still checked first, so a browser
   * session's token, or one this client did not sign in, is refused before either sees it.
   */
  private async signedInWithToken(
    request: Request,
    response: Response,
    clientId: unknown,
    work: (accessToken: string, context: OidcRequestContext) => Promise<NativeFormOutcome>,
  ): Promise<void> {
    await this.anonymous(request, response, async (context) => {
      const authorization = headerOf(request, 'authorization');
      const caller = await this.account.caller(authorization, clientId, context);
      if (!caller.ok) return caller.outcome;
      // `caller` accepted exactly this shape, so the token is the header's second part.
      const token = (authorization ?? '').slice('Bearer '.length);
      return work(token, context);
    });
  }

  private async anonymous(
    request: Request,
    response: Response,
    work: (context: OidcRequestContext) => Promise<NativeFormOutcome>,
  ): Promise<void> {
    if (!this.account.enabled) throw new NotFoundException();
    let outcome: NativeFormOutcome;
    try {
      outcome = await work(contextOf(request));
    } catch {
      outcome = { status: 503, body: { error: 'temporarily_unavailable' }, retryAfterSeconds: 15 };
    }
    response.setHeader('cache-control', 'no-store').setHeader('pragma', 'no-cache');
    if (outcome.status === 401) response.setHeader('www-authenticate', 'Bearer');
    if (outcome.retryAfterSeconds !== undefined) {
      response.setHeader('retry-after', String(outcome.retryAfterSeconds));
    }
    response.status(outcome.status).json(outcome.body);
  }
}

const headerOf = (request: Request, name: string): string | undefined => {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : value;
};

const contextOf = (request: Request): OidcRequestContext => {
  const userAgent = headerOf(request, 'user-agent');
  return {
    ...(userAgent === undefined ? {} : { userAgent }),
    ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
    correlationId: (request as Request & { correlationId?: string }).correlationId ?? randomUUID(),
  };
};
