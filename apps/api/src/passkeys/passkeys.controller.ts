import {
  Body,
  Controller,
  Get,
  HttpCode,
  Inject,
  NotFoundException,
  Post,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import { randomUUID } from 'node:crypto';

import { oidcClientSecrets, parseOidcClients, type IdentityEnvironment } from '@identity/config';

import { productHomeFor, productHomeOf } from '../account/account-invitations.js';
import { safeReturnTo } from '../auth/auth.controller.js';
import { SESSION_COOKIE, rememberPasskeyLater } from '../auth/cookies.js';
import { resolvePrincipal, type Principal } from '../auth/principal.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import {
  PASSKEY_OFFER_PATH,
  PASSKEYS_PATH,
  passkeyOfferPage,
  passkeysPage,
  withPasskeyPageCsp,
} from '../ui/passkeys.page.js';
import { productOf, type Product } from '../ui/product.js';
import { SIGNED_IN_PATH } from '../ui/signed-in.page.js';
import {
  PasskeyService,
  WEB_CLIENT,
  type PasskeyContext,
  type PasskeyRefusal,
} from './passkey.service.js';

/**
 * The person's own passkeys, on Identity's web pages (owner request, 14 Dec 2026; ADR-0018).
 *
 *     GET  /api/auth/passkeys                          the list, add, remove, password on or off [session]
 *     POST /api/auth/passkeys/registration/options     options for navigator.credentials.create  [session, JSON]
 *     POST /api/auth/passkeys/registration             the new passkey                            [session, JSON]
 *     POST /api/auth/passkeys/remove                   remove one (the page asks first)           [session, form]
 *     GET  /api/auth/passkeys/offer                    "Add a passkey?" after a password sign-in  [session]
 *     POST /api/auth/passkeys/offer/later              "Not now": this browser, 30 days           [form]
 *
 * Adding or removing needs a recent sign-in (`PasskeyService.mayChange`, `MFA_REAUTH_WINDOW`): a
 * stolen session cookie alone must not be able to add its thief's passkey. Only the session cookie
 * is read; the POSTs are behind `EdgeMiddleware`'s origin check and the per-session limit for
 * second-factor routes. Every route answers 404 unless `IDENTITY_PASSKEYS=enabled`.
 */
@Controller('auth/passkeys')
export class PasskeysController {
  public constructor(
    private readonly passkeys: PasskeyService,
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(LOGGER) private readonly logger: Logger,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
  ) {}

  private clients: ReturnType<typeof parseOidcClients>['clients'] | undefined;

  /**
   * Where "Back" goes when the product sent no page of its own to return to (School's account menu
   * opens this page with `product=school` alone): the product's own address, from the configured
   * OIDC clients, never from the request. Without it "Back" led to Identity's "You are signed in"
   * page, which has no way back to the app (owner test, 28 Dec 2026).
   */
  private backOf(view: View): string | undefined {
    if (view.returnTo !== SIGNED_IN_PATH || view.product === undefined) return undefined;
    if (this.environment.IDENTITY_OIDC_PROVIDER !== 'enabled') return undefined;
    try {
      this.clients ??= parseOidcClients(
        this.environment.IDENTITY_OIDC_CLIENTS,
        oidcClientSecrets(this.environment),
      ).clients;
    } catch {
      return undefined;
    }
    const product = view.product;
    const shared = productHomeFor(this.clients, product, undefined);
    if (shared !== undefined) return shared;
    const own = this.clients.find((client) => client.clientId.split('-')[0] === product);
    return own === undefined ? undefined : productHomeOf(own, product, '');
  }

  @Get()
  public async page(
    @Query('lang') language: string | undefined,
    @Query('returnTo') returnTo: string | undefined,
    @Query('product') product: string | undefined,
    @Query('notice') notice: string | undefined,
    @Query('error') error: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    const view = viewOf(language, returnTo, product);
    await this.html(request, response, async () => {
      if (!this.passkeys.onOwnHost(request.headers.host)) {
        // A product host serving Identity's pages: the Passkeys page lives on Identity's own.
        response.redirect(
          303,
          `${this.passkeys.webOrigin}${pageHref(PASSKEYS_PATH, ownView(view))}`,
        );
        return;
      }
      const principal = await this.principal(request);
      if (principal === undefined) {
        this.toSignIn(response, view, PASSKEYS_PATH);
        return;
      }
      const [held, recent, passwordOff] = await Promise.all([
        this.passkeys.list(principal),
        this.passkeys.mayChange(principal, principal.session.createdAt),
        this.passkeys.coveredFor(principal),
      ]);
      withPasskeyPageCsp(response)
        .status(200)
        .type('html')
        .send(
          passkeysPage({
            ...view,
            backTo: this.backOf(view),
            passkeys: held.map((passkey) => ({
              id: passkey.id,
              name: passkey.name,
              createdAt: passkey.createdAt,
              lastUsedAt: passkey.lastUsedAt,
              synced: passkey.deviceType === 'multiDevice',
            })),
            recent,
            passwordOff,
            notice: notice === 'removed' || notice === 'added' ? notice : undefined,
            error: error === 'last-required' || error === 'not-found' ? error : undefined,
          }),
        );
    });
  }

  @Post('registration/options')
  @HttpCode(200)
  public async registrationOptions(
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    await this.json(response, async () => {
      const principal = await this.principal(request);
      if (!this.passkeys.onOwnHost(request.headers.host)) {
        return [403, { code: 'PASSKEY_WRONG_HOST' }];
      }
      if (principal === undefined) return [401, { code: 'AUTH_UNAUTHENTICATED' }];
      if (!(await this.passkeys.mayChange(principal, principal.session.createdAt))) {
        return [403, { code: 'PASSKEY_CONFIRM_REQUIRED' }];
      }
      const started = await this.passkeys.registrationOptions(principal, WEB_CLIENT);
      if (!started.ok) return refusal(started.refusal);
      return [
        200,
        {
          handle: started.value.handle,
          options: started.value.options,
          expiresInSeconds: started.value.expiresInSeconds,
        },
      ];
    });
  }

  @Post('registration')
  @HttpCode(200)
  public async register(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    await this.json(response, async () => {
      const principal = await this.principal(request);
      if (!this.passkeys.onOwnHost(request.headers.host)) {
        return [403, { code: 'PASSKEY_WRONG_HOST' }];
      }
      if (principal === undefined) return [401, { code: 'AUTH_UNAUTHENTICATED' }];
      if (!(await this.passkeys.mayChange(principal, principal.session.createdAt))) {
        return [403, { code: 'PASSKEY_CONFIRM_REQUIRED' }];
      }
      const added = await this.passkeys.register({
        member: principal,
        client: WEB_CLIENT,
        handle: typeof body?.handle === 'string' ? body.handle : '',
        response: body?.credential,
        via: 'web',
        name: typeof body?.name === 'string' ? body.name : undefined,
        context: contextOf(request),
      });
      if (!added.ok) return refusal(added.refusal);
      return [200, { ok: true, id: added.value.id, name: added.value.name }];
    });
  }

  @Post('remove')
  @HttpCode(200)
  public async remove(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    const view = viewOfBody(body ?? {});
    await this.html(request, response, async () => {
      const principal = await this.principal(request);
      if (principal === undefined) {
        this.toSignIn(response, view, PASSKEYS_PATH);
        return;
      }
      if (!this.passkeys.onOwnHost(request.headers.host)) {
        response.redirect(
          303,
          `${this.passkeys.webOrigin}${pageHref(PASSKEYS_PATH, ownView(view))}`,
        );
        return;
      }
      const back = (extra: string): void => {
        response.redirect(303, `${pageHref(PASSKEYS_PATH, view)}${extra}`);
      };
      // Without a recent sign-in the page shows no Remove button; a stale form lands back there.
      if (!(await this.passkeys.mayChange(principal, principal.session.createdAt))) {
        back('');
        return;
      }
      const id = typeof body?.id === 'string' ? body.id : '';
      const outcome = UUID.test(id)
        ? await this.passkeys.remove(principal, id, contextOf(request))
        : 'not-found';
      back(outcome === 'removed' ? '&notice=removed' : `&error=${outcome}`);
    });
  }

  @Get('offer')
  public async offer(
    @Query('lang') language: string | undefined,
    @Query('returnTo') returnTo: string | undefined,
    @Query('product') product: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    this.requireEnabled();
    const view = viewOf(language, returnTo, product);
    await this.html(request, response, async () => {
      const principal = await this.principal(request);
      // Nobody to offer to, they have one already, or not on Identity's own host: straight on.
      if (
        !this.passkeys.onOwnHost(request.headers.host) ||
        principal === undefined ||
        !(await this.passkeys.shouldOffer(principal.tenantId, principal.userId))
      ) {
        response.redirect(303, view.returnTo);
        return;
      }
      withPasskeyPageCsp(response).status(200).type('html').send(passkeyOfferPage(view));
    });
  }

  /** "Not now": this browser is not asked again for 30 days (owner rule 4). */
  @Post('offer/later')
  @HttpCode(200)
  public later(@Body() body: Record<string, unknown>, @Res() response: Response): void {
    this.requireEnabled();
    const view = viewOfBody(body ?? {});
    rememberPasskeyLater(response);
    response.setHeader('cache-control', 'no-store');
    response.redirect(303, view.returnTo);
  }

  // -----------------------------------------------------------------------------------------------

  private requireEnabled(): void {
    if (!this.passkeys.enabled) throw new NotFoundException();
  }

  private async principal(request: Request): Promise<Principal | undefined> {
    const resolved = await resolvePrincipal(this.security, cookie(request, SESSION_COOKIE));
    return resolved.ok ? resolved.principal : undefined;
  }

  private toSignIn(response: Response, view: View, path: string): void {
    const here = pageHref(path, view);
    response.redirect(
      303,
      `/api/auth/login?lang=${view.language}${
        view.product === undefined ? '' : `&product=${view.product}`
      }&returnTo=${encodeURIComponent(here)}`,
    );
  }

  private async html(
    request: Request,
    response: Response,
    work: () => Promise<void>,
  ): Promise<void> {
    response.setHeader('cache-control', 'no-store');
    response.setHeader('referrer-policy', 'same-origin');
    try {
      await work();
    } catch (error) {
      this.fail(request, error);
      if (!response.headersSent) {
        response.setHeader('retry-after', '15');
        response.status(503).type('text/plain').send('Temporarily unavailable. Try again shortly.');
      }
    }
  }

  private async json(
    response: Response,
    work: () => Promise<readonly [number, Record<string, unknown>]>,
  ): Promise<void> {
    response.setHeader('cache-control', 'no-store');
    try {
      const [status, body] = await work();
      response.status(status).json(body);
    } catch (error) {
      this.fail(undefined, error);
      response.setHeader('retry-after', '15');
      response.status(503).json({ code: 'AUTH_UNAVAILABLE' });
    }
  }

  private fail(request: Request | undefined, error: unknown): void {
    this.logger.error(
      {
        event: 'auth.passkeys.unavailable',
        errorName: error instanceof Error ? error.name : 'unknown',
        ...(request === undefined ? {} : { correlationId: correlation(request) }),
      },
      'passkeys dependency unavailable',
    );
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const refusal = (reason: PasskeyRefusal): readonly [number, Record<string, unknown>] => {
  switch (reason) {
    case 'disabled':
      return [404, { code: 'NOT_FOUND' }];
    case 'duplicate':
      return [409, { code: 'PASSKEY_DUPLICATE' }];
    case 'full':
      return [409, { code: 'PASSKEY_LIMIT' }];
    case 'expired':
      return [400, { code: 'PASSKEY_EXPIRED' }];
    case 'unavailable':
      return [503, { code: 'AUTH_UNAVAILABLE' }];
    default:
      return [400, { code: 'PASSKEY_REFUSED' }];
  }
};

interface View {
  readonly language: 'en' | 'ar';
  readonly returnTo: string;
  readonly product: Product | undefined;
}

/** The destination defaults to the signed-in page and is never one of these pages themselves. */
const viewOf = (
  language: string | undefined,
  returnTo: string | undefined,
  product: string | undefined,
): View => {
  const destination = returnTo === undefined ? SIGNED_IN_PATH : safeReturnTo(returnTo);
  return {
    language: language === 'ar' ? 'ar' : 'en',
    returnTo:
      destination.startsWith(PASSKEYS_PATH) || destination.startsWith(PASSKEY_OFFER_PATH)
        ? SIGNED_IN_PATH
        : destination,
    product: productOf(product),
  };
};

const viewOfBody = (body: Record<string, unknown>): View =>
  viewOf(
    typeof body.lang === 'string' ? body.lang : undefined,
    typeof body.returnTo === 'string' ? body.returnTo : undefined,
    typeof body.product === 'string' ? body.product : undefined,
  );

/** The same page on Identity's own host: the destination is on the product host, so it is dropped. */
const ownView = (view: View): View => ({ ...view, returnTo: SIGNED_IN_PATH });

const pageHref = (path: string, view: View): string =>
  `${path}?lang=${view.language}${view.product === undefined ? '' : `&product=${view.product}`}&returnTo=${encodeURIComponent(view.returnTo)}`;

const cookie = (request: Request, name: string): string | undefined => {
  const jar = (request as Request & { cookies?: Record<string, string> }).cookies;
  const value = jar?.[name];
  return value === undefined || value.trim() === '' ? undefined : value;
};

const correlation = (request: Request): string =>
  (request as Request & { correlationId?: string }).correlationId ?? randomUUID();

const contextOf = (request: Request): PasskeyContext => {
  const agent = request.headers['user-agent'];
  return {
    correlationId: correlation(request),
    ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
    ...(agent === undefined ? {} : { userAgent: Array.isArray(agent) ? agent[0] : agent }),
  };
};
