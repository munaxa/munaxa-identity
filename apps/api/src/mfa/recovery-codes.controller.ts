import { Body, Controller, Get, HttpCode, Inject, Post, Query, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import { randomUUID } from 'node:crypto';

import { safeReturnTo } from '../auth/auth.controller.js';
import { SESSION_COOKIE } from '../auth/cookies.js';
import { LOGGER } from '../tokens.js';
import { withCodePageCsp } from '../ui/code-field.js';
import { mfaPage } from '../ui/mfa.page.js';
import { productOf, type Product } from '../ui/product.js';
import {
  RECOVERY_CODES_PATH,
  recoveryCodesHref,
  recoveryCodesPage,
  type RecoveryCodesPageOptions,
} from '../ui/recovery-codes.page.js';
import { SIGNED_IN_PATH } from '../ui/signed-in.page.js';
import { MfaFlowService, type MfaRefusal, type RequestContext } from './mfa-flow.service.js';

/**
 * The "Two-step sign-in" page of a signed-in person (owner requests, 1 Dec 2026; ADR-0014).
 *
 *     GET  /api/auth/mfa/recovery-codes           on or off; codes left; the forms below        [session]
 *     POST /api/auth/mfa/recovery-codes/new       password + code, then a new set, shown once   [session]
 *     POST /api/auth/mfa/recovery-codes/turn-on   password, then the setup page (QR code)       [session]
 *     POST /api/auth/mfa/recovery-codes/turn-off  password + code, then two-step is off         [session]
 *
 * The form confirms it is the person in the same request that makes the codes: the password and a
 * code from their authenticator app (or a recovery code), checked by `MfaFlowService.reauthenticate`
 * with its wrong-answer limits, then `regenerateRecoveryCodes`, which needs that confirmation and
 * spends it. An account with no password here (company sign-in only) has nothing to type: it may
 * make a new set only within the step-up window of signing in, which the page tells it to do.
 *
 * Only the session cookie is read. The POST is a state change behind `EdgeMiddleware`'s origin
 * check (CSRF) and the per-session limit for second-factor routes (`MFA_ROUTES`). Every response
 * is `no-store` with a `same-origin` referrer policy: the answer carries the codes, once.
 */
@Controller('auth')
export class RecoveryCodesController {
  public constructor(
    private readonly flow: MfaFlowService,
    @Inject(LOGGER) private readonly logger: Logger,
  ) {}

  @Get('mfa/recovery-codes')
  public async page(
    @Query('lang') language: string | undefined,
    @Query('returnTo') returnTo: string | undefined,
    @Query('product') product: string | undefined,
    @Query('error') error: string | undefined,
    @Query('notice') notice: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const view = viewOf(language, returnTo, product);
    await this.answer(request, response, view, async () => {
      const principal = await this.flow.principal(cookie(request, SESSION_COOKIE));
      if (principal === undefined) {
        this.toSignIn(response, view);
        return;
      }
      const status = await this.flow.status(principal);
      const hasPassword = await this.flow.hasPassword(principal);
      this.render(response, {
        ...view,
        error: pageError(error),
        state: !status.available
          ? { kind: 'unavailable' }
          : !status.enrolled
            ? {
                kind: 'not-enrolled',
                hasPassword,
                recent: status.reauthenticated,
                ...(notice === 'off' ? { turnedOff: true } : {}),
              }
            : {
                kind: 'enrolled',
                required: status.required,
                remaining: status.recoveryCodesRemaining,
                hasPassword,
                recent: status.reauthenticated,
              },
      });
    });
  }

  /**
   * Turn two-step on: the password (an account with no password here must have signed in within
   * the step-up window), then a new secret on the same setup page the sign-in uses. Its form posts
   * to `/api/auth/mfa/enrollment/confirm`, which shows the recovery codes once.
   */
  @Post('mfa/recovery-codes/turn-on')
  @HttpCode(200)
  public async turnOn(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const view = viewOfBody(body);
    await this.answer(request, response, view, async (context) => {
      const principal = await this.flow.principal(cookie(request, SESSION_COOKIE));
      if (principal === undefined) {
        this.toSignIn(response, view);
        return;
      }
      let confirmedHere = false;
      if (await this.flow.hasPassword(principal)) {
        const confirmed = await this.flow.reauthenticate(
          principal,
          { password: typeof body.password === 'string' ? body.password : '' },
          context,
        );
        if (!confirmed.ok) {
          this.back(response, view, confirmed.refusal);
          return;
        }
        confirmedHere = true;
      }
      const started = await this.flow.startEnrollment({ via: 'session', principal }, context);
      if (!started.ok) {
        if (confirmedHere) await this.flow.forgetReauthentication(principal).catch(() => {});
        this.back(response, view, started.refusal);
        return;
      }
      withCodePageCsp(response)
        .status(200)
        .type('html')
        .send(
          mfaPage({
            language: view.language,
            returnTo: view.returnTo,
            product: view.product,
            state: { kind: 'enroll-confirm', secret: started.value.secret, uri: started.value.uri },
          }),
        );
    });
  }

  /**
   * Turn two-step off: the password and a code (or a recovery code) in this same request. Refused
   * when the person's organisation requires two-step (`MfaFlowService.remove`).
   */
  @Post('mfa/recovery-codes/turn-off')
  @HttpCode(200)
  public async turnOff(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const view = viewOfBody(body);
    await this.answer(request, response, view, async (context) => {
      const principal = await this.flow.principal(cookie(request, SESSION_COOKIE));
      if (principal === undefined) {
        this.toSignIn(response, view);
        return;
      }
      let confirmedHere = false;
      if (await this.flow.hasPassword(principal)) {
        const confirmed = await this.flow.reauthenticate(
          principal,
          {
            password: typeof body.password === 'string' ? body.password : '',
            code: optional(body.code),
            recoveryCode: optional(body.recoveryCode),
          },
          context,
        );
        if (!confirmed.ok) {
          this.back(response, view, confirmed.refusal);
          return;
        }
        confirmedHere = true;
      }
      const removed = await this.flow.remove(principal, context);
      if (!removed.ok) {
        if (confirmedHere) await this.flow.forgetReauthentication(principal).catch(() => {});
        this.back(response, view, removed.refusal);
        return;
      }
      response.redirect(
        303,
        recoveryCodesHref(view.language, view.returnTo, view.product, '&notice=off'),
      );
    });
  }

  @Post('mfa/recovery-codes/new')
  @HttpCode(200)
  public async regenerate(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const view = viewOfBody(body);
    await this.answer(request, response, view, async (context) => {
      const principal = await this.flow.principal(cookie(request, SESSION_COOKIE));
      if (principal === undefined) {
        this.toSignIn(response, view);
        return;
      }
      // A confirmation given on this form serves this form only: if the new set is not made, it is
      // spent anyway, so it cannot be used for something else afterwards (security review L5).
      let confirmedHere = false;
      if (await this.flow.hasPassword(principal)) {
        const confirmed = await this.flow.reauthenticate(
          principal,
          {
            password: typeof body.password === 'string' ? body.password : '',
            code: optional(body.code),
            recoveryCode: optional(body.recoveryCode),
          },
          context,
        );
        if (!confirmed.ok) {
          this.back(response, view, confirmed.refusal);
          return;
        }
        confirmedHere = true;
      }
      const outcome = await this.flow
        .regenerateRecoveryCodes(principal, context)
        .catch(async (error: unknown) => {
          if (confirmedHere) await this.flow.forgetReauthentication(principal).catch(() => {});
          throw error;
        });
      if (!outcome.ok) {
        if (confirmedHere) await this.flow.forgetReauthentication(principal).catch(() => {});
        this.back(response, view, outcome.refusal);
        return;
      }
      response.setHeader('cache-control', 'no-store');
      response.setHeader('referrer-policy', 'same-origin');
      withCodePageCsp(response)
        .status(200)
        .type('html')
        .send(
          mfaPage({
            language: view.language,
            returnTo: view.returnTo,
            product: view.product,
            state: {
              kind: 'recovery-codes',
              codes: outcome.value.recoveryCodes,
              next: view.returnTo,
            },
          }),
        );
    });
  }

  // -----------------------------------------------------------------------------------------------

  private render(response: Response, options: RecoveryCodesPageOptions): void {
    withCodePageCsp(response).status(200).type('html').send(recoveryCodesPage(options));
  }

  /** Back to the page with a reason; a refusal that is not about the answer reads as "again". */
  private back(response: Response, view: View, refusal: MfaRefusal): void {
    const error =
      refusal === 'invalid' || refusal === 'locked' || refusal === 'unavailable'
        ? refusal
        : 'expired';
    response.redirect(
      303,
      recoveryCodesHref(view.language, view.returnTo, view.product, `&error=${error}`),
    );
  }

  private toSignIn(response: Response, view: View): void {
    const here = recoveryCodesHref(view.language, view.returnTo, view.product);
    response.redirect(
      303,
      `/api/auth/login?lang=${view.language}${view.product === undefined ? '' : `&product=${view.product}`}&returnTo=${encodeURIComponent(here)}`,
    );
  }

  private async answer(
    request: Request,
    response: Response,
    view: View,
    work: (context: RequestContext) => Promise<void>,
  ): Promise<void> {
    response.setHeader('cache-control', 'no-store');
    response.setHeader('referrer-policy', 'same-origin');
    const context: RequestContext = {
      correlationId:
        (request as Request & { correlationId?: string }).correlationId ?? randomUUID(),
      ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
      ...(userAgent(request) === undefined ? {} : { userAgent: userAgent(request) }),
    };
    try {
      await work(context);
    } catch (error) {
      this.logger.error(
        {
          event: 'auth.recovery_codes.unavailable',
          errorName: error instanceof Error ? error.name : 'unknown',
          correlationId: context.correlationId,
        },
        'recovery codes dependency unavailable',
      );
      if (!response.headersSent) {
        response.setHeader('retry-after', '15');
        withCodePageCsp(response)
          .status(503)
          .type('html')
          .send(recoveryCodesPage({ ...view, state: { kind: 'unavailable' } }));
      }
    }
  }
}

interface View {
  readonly language: 'en' | 'ar';
  readonly returnTo: string;
  readonly product: Product | undefined;
}

/**
 * Language, destination and product of the page. The destination defaults to the signed-in page,
 * never to this page itself; the product is one of the fixed list or nothing (cosmetic only).
 */
const viewOf = (
  language: string | undefined,
  returnTo: string | undefined,
  product: string | undefined,
): View => {
  const destination = returnTo === undefined ? SIGNED_IN_PATH : safeReturnTo(returnTo);
  return {
    language: language === 'ar' ? 'ar' : 'en',
    returnTo: destination.startsWith(RECOVERY_CODES_PATH) ? SIGNED_IN_PATH : destination,
    product: productOf(product),
  };
};

const viewOfBody = (body: Record<string, unknown>): View =>
  viewOf(
    typeof body.lang === 'string' ? body.lang : undefined,
    typeof body.returnTo === 'string' ? body.returnTo : undefined,
    typeof body.product === 'string' ? body.product : undefined,
  );

const pageError = (value: string | undefined): RecoveryCodesPageOptions['error'] =>
  value === 'invalid' || value === 'locked' || value === 'expired' || value === 'unavailable'
    ? value
    : undefined;

const optional = (value: unknown): string | undefined =>
  typeof value === 'string' && value.trim() !== '' ? value : undefined;

const cookie = (request: Request, name: string): string | undefined => {
  const jar = (request as Request & { cookies?: Record<string, string> }).cookies;
  const value = jar?.[name];
  return value === undefined || value.trim() === '' ? undefined : value;
};

const userAgent = (request: Request): string | undefined => {
  const value = request.headers['user-agent'];
  return Array.isArray(value) ? value[0] : value;
};
