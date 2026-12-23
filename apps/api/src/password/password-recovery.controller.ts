import { ORGANISATION_KEY_SHAPE } from '../auth/cookies.js';
import { signInProductOf } from '../ui/sign-in.page.js';
import { Body, Controller, Get, HttpCode, Inject, Post, Query, Req, Res } from '@nestjs/common';
import { toCorrelationId } from '@munaxa/types';
import { oidcClientSecrets, parseOidcClients, type IdentityEnvironment } from '@identity/config';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';

import { clearSessionCookies } from '../auth/cookies.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, SECURITY_STACK } from '../tokens.js';
import {
  donePage,
  forgotPage,
  invalidLinkPage,
  joinPage,
  joinRefusedPage,
  joinedPage,
  resetPage,
  setupCodePage,
  unavailablePage,
  type ForgotNotice,
  type Language,
} from '../ui/password-recovery.page.js';
import type { PasswordRecovery } from './password-recovery.js';
import { withPageCsp } from '../ui/layout.js';
import { productHomeFor } from '../account/account-invitations.js';

/** The products whose staff may have no email address (ADR-0015); anything else is Work. */
const setupProductOf = (value: string | undefined): 'work' | 'school' =>
  value === 'school' ? 'school' : 'work';

/**
 * The password-recovery API and pages.
 *
 *     GET  /api/auth/password/forgot   the request form
 *     POST /api/auth/password/forgot   ask for a link            202, whatever the address
 *     GET  /api/auth/password/reset    inspect a link            never consumes it
 *     POST /api/auth/password/reset    set the new password      consumes it, atomically
 *     POST /api/auth/password/join     join with an existing account (an invitation for an
 *                                      address that already signs in elsewhere, ADR-0010)
 *
 * Every route answers 404 when recovery is disabled, so a disabled deployment does not advertise
 * a feature it does not have, and 503 when it is enabled but cannot deliver, so nothing is
 * written that nobody will receive.
 *
 * Nothing here logs a token, a password, an address or a URL with a query string. The request log
 * records the path only, and the edge sets `Cache-Control: no-store` and `Referrer-Policy:
 * same-origin` on every response (nothing cross-origin; see EdgeMiddleware).
 */
@Controller('auth/password')
export class PasswordRecoveryController {
  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
  ) {}

  /** Where each product opens: from the configured OIDC clients, never from a request. */
  private homeOf(
    product: ReturnType<typeof signInProductOf>,
    organisation: string,
  ): string | undefined {
    if (product === undefined || this.environment.IDENTITY_OIDC_PROVIDER !== 'enabled') {
      return undefined;
    }
    this.clients ??= parseOidcClients(
      this.environment.IDENTITY_OIDC_CLIENTS,
      oidcClientSecrets(this.environment),
    ).clients;
    return productHomeFor(this.clients, product, organisation);
  }

  private clients: ReturnType<typeof parseOidcClients>['clients'] | undefined;

  private get recovery(): PasswordRecovery {
    return this.security.recovery;
  }

  private get defaultOrganisation(): string {
    return this.environment.IDENTITY_DEFAULT_ORGANISATION.trim();
  }

  @Get('forgot')
  public forgotForm(
    @Query('lang') lang: string | undefined,
    @Query('sent') sent: string | undefined,
    @Query('notice') notice: string | undefined,
    @Res() response: Response,
  ): void {
    const language = languageOf(lang);
    if (this.recovery.availability === 'disabled') {
      notFound(response);
      return;
    }
    if (this.recovery.availability === 'unavailable') {
      withPageCsp(response).status(503).type('html').send(unavailablePage(language));
      return;
    }
    withPageCsp(response)
      .status(200)
      .type('html')
      .send(
        forgotPage({
          language,
          organisationRequired: this.defaultOrganisation === '',
          notice: sent === '1' ? 'sent' : knownNotice(notice),
        }),
      );
  }

  @Post('forgot')
  @HttpCode(202)
  public async requestReset(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const form = isForm(request);
    const language = languageOf(text(body.lang));
    const outcome = await this.recovery.request({
      organisation: text(body.organisation).trim() || this.defaultOrganisation,
      identifier: text(body.identifier),
      correlationId: toCorrelationId(correlation(request)),
      language,
      ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
    });

    switch (outcome.kind) {
      case 'disabled':
        notFound(response);
        return;
      case 'unavailable':
        response.setHeader('retry-after', '60');
        if (form) {
          withPageCsp(response).status(503).type('html').send(unavailablePage(language));
          return;
        }
        response.status(503).json({ code: 'AUTH_RESET_UNAVAILABLE' });
        return;
      case 'rate-limited':
        response.setHeader('retry-after', String(outcome.retryAfterSeconds));
        if (form) {
          response.redirect(303, `/api/auth/password/forgot?lang=${language}&notice=limited`);
          return;
        }
        response
          .status(429)
          .json({ code: 'AUTH_RATE_LIMITED', retryAfterSeconds: outcome.retryAfterSeconds });
        return;
      default:
        // Identical for an address with an account, one without, a disabled account and an
        // organisation that does not exist: nothing about any of them has been looked at yet.
        if (form) {
          response.redirect(303, `/api/auth/password/forgot?lang=${language}&sent=1`);
          return;
        }
        response.status(202).json({ ok: true });
    }
  }

  /** A setup code from the person's administrator (ADR-0015): the form. */
  @Get('setup-code')
  public setupCodeForm(
    @Query('lang') lang: string | undefined,
    @Query('organisation') organisation: string | undefined,
    @Query('product') product: string | undefined,
    @Res() response: Response,
  ): void {
    const language = languageOf(lang);
    if (this.recovery.availability === 'disabled') {
      notFound(response);
      return;
    }
    if (this.recovery.availability === 'unavailable') {
      withPageCsp(response).status(503).type('html').send(unavailablePage(language));
      return;
    }
    withPageCsp(response)
      .status(200)
      .type('html')
      .send(
        setupCodePage({
          language,
          organisation:
            organisation !== undefined && ORGANISATION_KEY_SHAPE.test(organisation)
              ? organisation
              : undefined,
          product: setupProductOf(product),
        }),
      );
  }

  /**
   * The setup code typed with the organisation and employee number. Right: the new-password form,
   * with the reset token in a hidden field (never a URL). Anything else: the same form again with
   * one message, whatever was wrong.
   */
  @Post('setup-code')
  @HttpCode(200)
  public async redeemSetupCode(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const language = languageOf(text(body.lang));
    const product = setupProductOf(text(body.product));
    const typed = text(body.organisation).trim().toLowerCase();
    const organisation = ORGANISATION_KEY_SHAPE.test(typed) ? typed : undefined;
    const outcome = await this.recovery.redeemSetupCode({
      organisation: typed,
      employeeNumber: text(body.employee_number),
      code: text(body.code),
      via: 'web',
      correlationId: toCorrelationId(correlation(request)),
    });
    switch (outcome.kind) {
      case 'redeemed':
        withPageCsp(response)
          .status(200)
          .type('html')
          .send(
            resetPage({
              language,
              organisation: outcome.organisation,
              token: outcome.token,
              product,
            }),
          );
        return;
      case 'disabled':
        notFound(response);
        return;
      case 'unavailable':
        response.setHeader('retry-after', '60');
        withPageCsp(response)
          .status(503)
          .type('html')
          .send(setupCodePage({ language, organisation, product, error: 'unavailable' }));
        return;
      default:
        withPageCsp(response)
          .status(400)
          .type('html')
          .send(
            setupCodePage({
              language,
              organisation,
              product,
              error: outcome.kind === 'locked' ? 'locked' : 'invalid',
            }),
          );
    }
  }

  /** Inspect a link. Renders the form or says the link is dead; never consumes it. */
  @Get('reset')
  public async inspect(
    @Query('org') org: string | undefined,
    @Query('token') token: string | undefined,
    @Query('lang') lang: string | undefined,
    @Query('product') productQuery: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const language = languageOf(lang);
    const product = signInProductOf(productQuery);
    const organisation = (org ?? '').trim() || this.defaultOrganisation;
    const state = await this.recovery
      .inspect({ organisation, token: token ?? '' })
      .catch(() => 'unavailable' as const);

    const json = wantsJson(request);
    if (state === 'disabled') {
      notFound(response);
      return;
    }
    if (state === 'unavailable') {
      if (json) {
        response.status(503).json({ code: 'AUTH_RESET_UNAVAILABLE' });
        return;
      }
      withPageCsp(response).status(503).type('html').send(unavailablePage(language));
      return;
    }
    if (json) {
      response
        .status(200)
        .json(state === 'join' ? { valid: true, join: true } : { valid: state === 'valid' });
      return;
    }
    if (state === 'invalid') {
      withPageCsp(response).status(200).type('html').send(invalidLinkPage(language));
      return;
    }
    if (state === 'join') {
      withPageCsp(response)
        .status(200)
        .type('html')
        .send(
          joinPage({
            language,
            organisation,
            organisationName: await this.organisationName(organisation),
            token: token ?? '',
            product,
          }),
        );
      return;
    }
    withPageCsp(response)
      .status(200)
      .type('html')
      .send(resetPage({ language, organisation, token: token ?? '', product }));
  }

  @Post('reset')
  @HttpCode(200)
  public async complete(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const form = isForm(request);
    const language = languageOf(text(body.lang));
    const organisation = text(body.organisation).trim() || this.defaultOrganisation;
    const token = text(body.token);
    const password = text(body.password);
    const product = signInProductOf(body.product);

    if (form && text(body.confirm) !== password) {
      withPageCsp(response)
        .status(400)
        .type('html')
        .send(resetPage({ language, organisation, token, product, error: 'mismatch' }));
      return;
    }

    const outcome = await this.recovery.complete({
      organisation,
      token,
      password,
      correlationId: toCorrelationId(correlation(request)),
      ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
    });

    switch (outcome.kind) {
      case 'completed':
        // Every session of this account has just been revoked, possibly including this browser's.
        // Clearing the cookies is housekeeping, not security: the server already refuses them.
        clearSessionCookies(response);
        if (form) {
          withPageCsp(response)
            .status(200)
            .type('html')
            .send(
              donePage(language, {
                ...(ORGANISATION_KEY_SHAPE.test(organisation) ? { organisation } : {}),
                product,
                home: this.homeOf(product, organisation),
              }),
            );
          return;
        }
        response.status(200).json({ ok: true });
        return;
      case 'invalid-token':
        if (form) {
          withPageCsp(response).status(400).type('html').send(invalidLinkPage(language));
          return;
        }
        response.status(400).json({ code: 'AUTH_RESET_TOKEN_INVALID' });
        return;
      case 'join-required':
        // The address already has a Munaxa account: offer to join with it (Testing B-4), the link
        // is untouched.
        if (form) {
          withPageCsp(response)
            .status(409)
            .type('html')
            .send(
              joinPage({
                language,
                organisation,
                organisationName: await this.organisationName(organisation),
                token,
                product,
              }),
            );
          return;
        }
        response.status(409).json({ code: 'AUTH_JOIN_REQUIRED' });
        return;
      case 'password-rejected':
        if (form) {
          withPageCsp(response)
            .status(422)
            .type('html')
            .send(
              resetPage({
                language,
                organisation,
                token,
                error: outcome.code === 'AUTH_PASSWORD_BREACHED' ? 'breached' : 'policy',
              }),
            );
          return;
        }
        response.status(422).json({ code: outcome.code, violations: outcome.violations });
        return;
      case 'passkey-required':
        // Owner rule 3 (ADR-0018): an organisation that turned passwords off for this person does
        // not let an email bring one back. Their HR's setup code adds a passkey instead.
        if (form) {
          withPageCsp(response)
            .status(403)
            .type('html')
            .send(resetPage({ language, organisation, token, product, error: 'passkey' }));
          return;
        }
        response.status(403).json({ code: 'AUTH_PASSKEY_REQUIRED' });
        return;
      case 'disabled':
        notFound(response);
        return;
      default:
        response.setHeader('retry-after', '30');
        if (form) {
          withPageCsp(response)
            .status(503)
            .type('html')
            .send(resetPage({ language, organisation, token, product, error: 'unavailable' }));
          return;
        }
        response.status(503).json({ code: 'AUTH_RESET_UNAVAILABLE' });
    }
  }

  /**
   * Join an organisation with the account this address already has, using the invitation link
   * (ADR-0010). Spends the link; changes nothing about the existing account.
   */
  @Post('join')
  @HttpCode(200)
  public async join(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const form = isForm(request);
    const language = languageOf(text(body.lang));
    const organisation = text(body.organisation).trim() || this.defaultOrganisation;
    const product = signInProductOf(body.product);
    const outcome = await this.recovery.join({
      organisation,
      token: text(body.token),
      correlationId: toCorrelationId(correlation(request)),
      ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
    });
    if (outcome.kind === 'disabled') {
      notFound(response);
      return;
    }
    if (!form) {
      response
        .status(joinStatus(outcome.kind))
        .json(
          outcome.kind === 'joined'
            ? { ok: true }
            : { code: `AUTH_JOIN_${outcome.kind.replaceAll('-', '_').toUpperCase()}` },
        );
      return;
    }
    const page = withPageCsp(response).status(joinStatus(outcome.kind)).type('html');
    switch (outcome.kind) {
      case 'joined':
        page.send(
          joinedPage({
            language,
            organisation,
            organisationName: await this.organisationName(organisation),
            product,
            home: this.homeOf(product, organisation),
          }),
        );
        return;
      case 'invalid-token':
        page.send(invalidLinkPage(language));
        return;
      case 'no-account':
      case 'cannot-join':
        page.send(joinRefusedPage(language, outcome.kind));
        return;
      default:
        response.setHeader('retry-after', '30');
        page.send(unavailablePage(language));
    }
  }

  /** The organisation's recorded name for a page, or its key when it has none. */
  private async organisationName(organisation: string): Promise<string> {
    return (
      (await this.security.tenants.nameForKey(organisation).catch(() => undefined)) ?? organisation
    );
  }
}

const joinStatus = (kind: string): number =>
  kind === 'joined'
    ? 200
    : kind === 'invalid-token'
      ? 400
      : kind === 'disabled'
        ? 404
        : kind === 'unavailable'
          ? 503
          : 409;

const notFound = (response: Response): void => {
  response.status(404).json({ code: 'NOT_FOUND' });
};

const text = (value: unknown): string => (typeof value === 'string' ? value : '');

const languageOf = (value: string | undefined): Language => (value === 'ar' ? 'ar' : 'en');

const knownNotice = (value: string | undefined): ForgotNotice =>
  value === 'limited' || value === 'unavailable' ? value : undefined;

const isForm = (request: Request): boolean =>
  (request.headers['content-type'] ?? '').includes('application/x-www-form-urlencoded');

const wantsJson = (request: Request): boolean =>
  (request.headers.accept ?? '').includes('application/json');

const correlation = (request: Request): string =>
  (request as Request & { correlationId?: string }).correlationId ?? randomUUID();
