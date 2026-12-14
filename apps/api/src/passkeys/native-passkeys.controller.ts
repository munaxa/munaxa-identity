import { Body, Controller, Get, NotFoundException, Post, Query, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';

import type { Principal } from '../auth/principal.js';
import { NativeAccountService } from '../oidc/native-account.service.js';
import type { NativeFormOutcome } from '../oidc/native-sign-in.service.js';
import { PasskeyService, type PasskeyContext, type PasskeyRefusal } from './passkey.service.js';

/**
 * The person's passkeys from Munaxa's own app (ADR-0018), on the app's own "Sign-in and security"
 * screen. The caller is the app's own session (`Authorization: Bearer`, held by this client,
 * `NativeAccountService.caller`), exactly as for two-step settings (ADR-0014): no cookie, JSON
 * only (the edge refuses anything else under `/api/auth/native/account/`).
 *
 *     GET  /api/auth/native/account/passkeys?client_id=           the list; may add or remove now?
 *     POST /api/auth/native/account/passkeys/options              options for Credential Manager
 *     POST /api/auth/native/account/passkeys                      the new passkey
 *     POST /api/auth/native/account/passkeys/remove               { id }: remove one
 *
 * Adding or removing needs the same recent confirmation the web needs (`mayChange`): a sign-in in
 * the last few minutes, or "Confirm it's you" (`/api/auth/native/account/confirm`).
 */
@Controller('auth/native/account/passkeys')
export class NativePasskeysController {
  public constructor(
    private readonly account: NativeAccountService,
    private readonly passkeys: PasskeyService,
  ) {}

  @Get()
  public async list(
    @Query('client_id') clientId: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedIn(request, response, clientId, async (principal) => {
      const [held, recent, passwordOff] = await Promise.all([
        this.passkeys.list(principal),
        this.passkeys.mayChange(principal, principal.session.createdAt),
        this.passkeys.coveredFor(principal),
      ]);
      return {
        status: 200,
        body: {
          passkeys: held.map((passkey) => ({
            id: passkey.id,
            name: passkey.name,
            created_at: passkey.createdAt.toISOString(),
            last_used_at: passkey.lastUsedAt?.toISOString() ?? null,
            synced: passkey.deviceType === 'multiDevice',
          })),
          confirmed: recent,
          password_off: passwordOff,
        },
      };
    });
  }

  @Post('options')
  public async options(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedIn(request, response, body?.client_id, async (principal) => {
      if (!(await this.passkeys.mayChange(principal, principal.session.createdAt))) {
        return { status: 403, body: { error: 'confirm_required' } };
      }
      const started = await this.passkeys.registrationOptions(principal, clientOf(body));
      if (!started.ok) return refused(started.refusal);
      return {
        status: 200,
        body: {
          handle: started.value.handle,
          options: started.value.options,
          expires_in: started.value.expiresInSeconds,
        },
      };
    });
  }

  @Post()
  public async add(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedIn(request, response, body?.client_id, async (principal, context) => {
      if (!(await this.passkeys.mayChange(principal, principal.session.createdAt))) {
        return { status: 403, body: { error: 'confirm_required' } };
      }
      const added = await this.passkeys.register({
        member: principal,
        client: clientOf(body),
        handle: typeof body?.handle === 'string' ? body.handle : '',
        response: body?.credential,
        via: 'app',
        name: typeof body?.name === 'string' ? body.name : undefined,
        context,
      });
      if (!added.ok) return refused(added.refusal);
      return { status: 200, body: { ok: true, id: added.value.id, name: added.value.name } };
    });
  }

  @Post('remove')
  public async remove(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.signedIn(request, response, body?.client_id, async (principal, context) => {
      if (!(await this.passkeys.mayChange(principal, principal.session.createdAt))) {
        return { status: 403, body: { error: 'confirm_required' } };
      }
      const id = typeof body?.id === 'string' ? body.id : '';
      if (!UUID.test(id)) return { status: 400, body: { error: 'invalid_request' } };
      const outcome = await this.passkeys.remove(principal, id, context);
      switch (outcome) {
        case 'removed':
          return { status: 200, body: { ok: true } };
        case 'last-required':
          return { status: 409, body: { error: 'last_passkey_required' } };
        default:
          return { status: 400, body: { error: 'not_found' } };
      }
    });
  }

  // -----------------------------------------------------------------------------------------------

  private async signedIn(
    request: Request,
    response: Response,
    clientId: unknown,
    work: (principal: Principal, context: PasskeyContext) => Promise<NativeFormOutcome>,
  ): Promise<void> {
    if (!this.account.enabled || !this.passkeys.enabled) throw new NotFoundException();
    const context = contextOf(request);
    let outcome: NativeFormOutcome;
    try {
      const caller = await this.account.caller(
        headerOf(request, 'authorization'),
        clientId,
        context,
      );
      outcome = caller.ok ? await work(caller.principal, context) : caller.outcome;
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

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** `caller` has already checked that this client is registered and holds the session. */
const clientOf = (body: Record<string, unknown> | undefined): string =>
  typeof body?.client_id === 'string' ? body.client_id : '';

const refused = (reason: PasskeyRefusal): NativeFormOutcome => {
  switch (reason) {
    case 'duplicate':
      return { status: 409, body: { error: 'duplicate' } };
    case 'full':
      return { status: 409, body: { error: 'limit_reached' } };
    case 'expired':
      return { status: 400, body: { error: 'expired' } };
    case 'unavailable':
      return { status: 503, body: { error: 'temporarily_unavailable' } };
    case 'disabled':
      return { status: 404, body: { error: 'not_found' } };
    default:
      return { status: 400, body: { error: 'invalid_passkey' } };
  }
};

const headerOf = (request: Request, name: string): string | undefined => {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : value;
};

const contextOf = (request: Request): PasskeyContext => {
  const userAgent = headerOf(request, 'user-agent');
  return {
    ...(userAgent === undefined ? {} : { userAgent }),
    ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
    correlationId: (request as Request & { correlationId?: string }).correlationId ?? randomUUID(),
  };
};
