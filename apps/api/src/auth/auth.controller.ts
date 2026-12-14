import {
  Body,
  Controller,
  Get,
  HttpCode,
  Inject,
  NotFoundException,
  Optional,
  Post,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import type { Logger } from 'pino';
import { toCorrelationId } from '@munaxa/types';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';

import { LOGGER } from '../tokens.js';
import { signInPage, signInProductOf, type SignInPageOptions } from '../ui/sign-in.page.js';
import { AuthService, type LoginFailure } from './auth.service.js';
import {
  REFRESH_COOKIE,
  SESSION_COOKIE,
  clearSessionCookies,
  issueChallengeCookie,
  issueCookies,
  ORGANISATION_CHOICE_COOKIE,
  ORGANISATION_HINT_COOKIE,
  ORGANISATION_KEY_SHAPE,
  clearOrganisationChoiceCookie,
  clearPasskeyCookie,
  issueOrganisationChoiceCookie,
  issuePasskeyCookie,
  PASSKEY_COOKIE,
  PASSKEY_LATER_COOKIE,
  rememberOrganisation,
} from './cookies.js';
import { PasskeyService } from '../passkeys/passkey.service.js';
import { PASSKEY_OFFER_PATH, withPasskeyPageCsp } from '../ui/passkeys.page.js';
import { chooseOrganisationPage, switchOrganisationPage } from '../ui/organisation.page.js';
import type { LoginResult } from './auth.service.js';
import { withPageCsp } from '../ui/layout.js';
import { signedInPage } from '../ui/signed-in.page.js';

/**
 * The authentication API.
 *
 * Every route here is reachable without a credential, because they are how a caller *obtains* one;
 * requiring a token to sign in would be circular, and requiring a valid one to sign out would mean
 * logout stops working exactly when somebody most wants it to.
 *
 * Nothing on this controller returns a token in a body. The access token exists in one place a
 * browser can hold it — an `httpOnly` cookie — and returning it as JSON would put it somewhere
 * client JavaScript can read, which is the whole thing the cookie design avoids.
 */
@Controller('auth')
export class AuthController {
  public constructor(
    private readonly auth: AuthService,
    @Inject(LOGGER) private readonly logger: Logger,
    @Optional() private readonly passkeys?: PasskeyService,
  ) {}

  /**
   * Record an infrastructure refusal where an operator will see it.
   *
   * The caller is told only `AUTH_UNAVAILABLE`; which dependency failed goes here, in a structured
   * field, alongside the correlation id that ties it to the request. No identifier and no password
   * — the whole point of a 503 is that the credential was never examined.
   */
  private noteUnavailable(request: Request, failure: LoginFailure): void {
    if (failure.kind === 'session-too-large') {
      // The operator's half of H-2: which account, and by how much. The person sees a page that
      // says to ask their administrator; this line is what the administrator's ticket leads to.
      this.logger.error(
        {
          event: 'auth.session_too_large',
          accountId: failure.accountId,
          bytes: failure.bytes,
          correlationId: correlation(request),
        },
        'sign-in refused: the session cookie would exceed the browser limit',
      );
      return;
    }
    if (failure.kind !== 'dependency-unavailable') return;
    this.logger.error(
      {
        event: 'auth.dependency_unavailable',
        dependency: failure.dependency,
        correlationId: correlation(request),
      },
      'authentication dependency unavailable',
    );
  }

  /**
   * The sign-in page.
   *
   * Served by the service that owns the credential, so the password goes from the form straight to
   * the only process that can check it. Under the staging topology this and the portal share one
   * public origin, which is what lets the `__Host-` cookie the response sets be readable by the
   * portal at all — and what keeps Munaxa Work from ever handling a password.
   */
  @Get('login')
  public signIn(
    @Query('lang') language: string | undefined,
    @Query('returnTo') returnTo: string | undefined,
    @Query('error') error: string | undefined,
    @Query('organisation') organisation: string | undefined,
    @Query('reason') reason: string | undefined,
    @Query('product') product: string | undefined,
    @Query('with') signInWith: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): void {
    const byNumber = signInWith === 'number';
    // By number, the organisation is a box the person fills in; this browser's last one fills it.
    const remembered = byNumber ? cookie(request, ORGANISATION_HINT_COOKIE) : undefined;
    const known =
      organisation !== undefined && ORGANISATION_KEY_SHAPE.test(organisation)
        ? organisation
        : remembered !== undefined && ORGANISATION_KEY_SHAPE.test(remembered)
          ? remembered
          : undefined;
    const passkeys = this.passkeys?.enabled === true;
    (passkeys ? withPasskeyPageCsp(response) : withPageCsp(response))
      .status(200)
      .type('html')
      .send(
        signInPage({
          passkeys,
          language: language === 'ar' ? 'ar' : 'en',
          returnTo: safeReturnTo(returnTo),
          error: knownError(error),
          organisationRequired: !this.auth.hasDefaultOrganisation,
          organisation: known,
          product: signInProductOf(product),
          employeeNumber: byNumber,
          companySignIn: this.auth.companySignInEnabled,
          passwordRecovery: this.auth.passwordRecoveryAvailable,
          reason: reason === 'mfa' ? 'mfa' : undefined,
        }),
      );
  }

  @Post('login')
  @HttpCode(200)
  public async login(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const result = await this.auth.login({
      identifier: text(body.identifier),
      password: text(body.password),
      organisation: optional(body.organisation),
      withoutDefaultOrganisation: productRequestWithoutOrganisation(request, body),
      correlationId: toCorrelationId(correlation(request)),
      ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
      ...(userAgent(request) === undefined ? {} : { userAgent: userAgent(request) }),
    });

    await this.answerLogin(result, body, request, response, 'password');
  }

  /**
   * Sign in with a passkey (ADR-0018). The sign-in page's script posts the browser's signed answer
   * as a form field, with the same `returnTo`, language, product and fixed organisation as the
   * password form, so what follows (a product, the organisation list, the error page) is the same.
   * A JSON caller gets the JSON answers `POST /api/auth/login` gives.
   */
  @Post('passkey')
  @HttpCode(200)
  public async passkey(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const passkeys = this.passkeys;
    if (passkeys === undefined || !passkeys.enabled) throw new NotFoundException();
    const handle = cookie(request, PASSKEY_COOKIE) ?? '';
    clearPasskeyCookie(response);
    const organisation = fixedOrganisation({ ...body, organisation_fixed: '1' });
    const outcome = await passkeys.signIn({
      handle,
      client: WEB_CLIENT,
      response: body.credential,
      organisation,
      context: {
        correlationId: correlation(request),
        ipAddress: request.ip,
        userAgent: userAgent(request),
      },
    });
    if (!outcome.ok) {
      response.setHeader('cache-control', 'no-store');
      const form = wantsHtml(request, body);
      if (form !== undefined) {
        const language = typeof body.lang === 'string' && body.lang === 'ar' ? 'ar' : 'en';
        const product = signInProductOf(body.product);
        response.redirect(
          303,
          `/api/auth/login?lang=${language}&error=passkey-invalid${
            organisation === undefined ? '' : `&organisation=${encodeURIComponent(organisation)}`
          }&returnTo=${encodeURIComponent(form)}${product === undefined ? '' : `&product=${product}`}`,
        );
        return;
      }
      response
        .status(outcome.refusal === 'invalid-request' ? 400 : 401)
        .json({ code: 'AUTH_PASSKEY_REFUSED' });
      return;
    }
    await this.answerLogin(outcome.value, body, request, response, 'passkey');
  }

  /** "Sign in with a passkey" starts here: a challenge, its handle in a short cookie. */
  @Post('passkey/options')
  @HttpCode(200)
  public async passkeyOptions(@Res() response: Response): Promise<void> {
    const passkeys = this.passkeys;
    if (passkeys === undefined || !passkeys.enabled) throw new NotFoundException();
    const started = await passkeys.signInOptions(WEB_CLIENT);
    response.setHeader('cache-control', 'no-store');
    if (!started.ok) {
      response.status(503).json({ code: 'AUTH_UNAVAILABLE' });
      return;
    }
    issuePasskeyCookie(response, started.value.handle, started.value.expiresInSeconds);
    response.json({
      options: started.value.options,
      expiresInSeconds: started.value.expiresInSeconds,
    });
  }

  /** What a sign-in answered, as a browser form or a JSON caller reads it. */
  private async answerLogin(
    result: LoginResult,
    body: Record<string, unknown>,
    request: Request,
    response: Response,
    method: 'password' | 'passkey',
  ): Promise<void> {
    const form = wantsHtml(request, body);

    if (!result.ok && result.failure.kind === 'choose-organisation') {
      // The password was right and the person belongs to several organisations (ADR-0010). No
      // session yet: a short-lived choice cookie, then the list of their own organisations.
      issueOrganisationChoiceCookie(
        response,
        result.failure.token,
        Math.ceil(result.failure.ttlMs / 1_000),
      );
      response.setHeader('cache-control', 'no-store');
      if (form !== undefined) {
        const language = typeof body.lang === 'string' && body.lang === 'ar' ? 'ar' : 'en';
        const product = signInProductOf(body.product);
        response.redirect(
          303,
          `/api/auth/login/organisation?lang=${language}&returnTo=${encodeURIComponent(form)}${
            product === undefined ? '' : `&product=${product}`
          }`,
        );
        return;
      }
      response.status(409).json({
        code: 'AUTH_ORGANISATION_CHOICE',
        organisations: result.failure.organisations,
        expiresInSeconds: Math.ceil(result.failure.ttlMs / 1_000),
      });
      return;
    }

    if (!result.ok) {
      this.noteUnavailable(request, result.failure);
      const challenge =
        result.failure.kind === 'mfa-required' ? result.failure.challenge : undefined;
      if (challenge !== undefined) {
        // The password was right. No session exists yet: only a short-lived challenge cookie the
        // MFA routes can redeem.
        issueChallengeCookie(response, challenge.token, Math.ceil(challenge.ttlMs / 1_000));
        // Not remembered yet: a password alone does not mark this computer as this person's
        // organisation's (Work security review 02, S2-14). The second factor's success does.
        response.setHeader('cache-control', 'no-store');
        if (form !== undefined) {
          const language = typeof body.lang === 'string' && body.lang === 'ar' ? 'ar' : 'en';
          const page = challenge.kind === 'verify' ? '/api/auth/mfa' : '/api/auth/mfa/enroll';
          // Carry the product on, or the two-step page loses the app's colours for a product that
          // signs in without an OIDC request in returnTo (Work, owner 1 Dec).
          const product = signInProductOf(body.product);
          response.redirect(
            303,
            `${page}?lang=${language}&returnTo=${encodeURIComponent(form)}${
              product === undefined ? '' : `&product=${product}`
            }`,
          );
          return;
        }
        response.status(401).json({
          code: challenge.kind === 'verify' ? 'AUTH_MFA_REQUIRED' : 'AUTH_MFA_ENROLLMENT_REQUIRED',
          expiresInSeconds: Math.ceil(challenge.ttlMs / 1_000),
        });
        return;
      }
      if (form !== undefined) {
        // A form post gets a page, not JSON. The reason is carried as a coarse code — the four the
        // page can render — never as a message, and never distinguishing a wrong password from an
        // address that does not exist.
        const language = typeof body.lang === 'string' && body.lang === 'ar' ? 'ar' : 'en';
        const product = signInProductOf(body.product);
        // A product named the organisation (hidden on the page): keep it on the retry page, or the
        // person is asked for one and may type another they belong to (Testing B-3). Only the
        // validated key shape is carried, and Identity still checks it on the next attempt.
        // By employee number (ADR-0015) the organisation was typed: kept for the retry, as typed.
        const fixed = fixedOrganisation(body) ?? typedOrganisation(body);
        response.redirect(
          303,
          `/api/auth/login?lang=${language}&error=${reasonCode(result.failure)}${
            body.with === 'number' ? '&with=number' : ''
          }${fixed === undefined ? '' : `&organisation=${encodeURIComponent(fixed)}`}&returnTo=${encodeURIComponent(form)}${product === undefined ? '' : `&product=${product}`}`,
        );
        return;
      }
      refuse(response, result.failure);
      return;
    }
    issueCookies(response, result, this.auth.sessionCookieMaxAge);
    rememberOrganisation(response, optional(body.organisation));

    if (form !== undefined) {
      // Asked once on this browser after a password sign-in: add a passkey? (owner rule 4).
      if (
        method === 'password' &&
        this.passkeys !== undefined &&
        // Passkeys are added only on Identity's own host (security review L-4).
        this.passkeys.onOwnHost(request.headers.host) &&
        cookie(request, PASSKEY_LATER_COOKIE) === undefined &&
        (await this.passkeys.shouldOffer(result.claims.tid, result.claims.sub))
      ) {
        const language = typeof body.lang === 'string' && body.lang === 'ar' ? 'ar' : 'en';
        const product = signInProductOf(body.product);
        response.redirect(
          303,
          `${PASSKEY_OFFER_PATH}?lang=${language}&returnTo=${encodeURIComponent(form)}${
            product === undefined ? '' : `&product=${product}`
          }`,
        );
        return;
      }
      response.redirect(303, form);
      return;
    }
    response.json({ ok: true });
  }

  /** The person's organisations, after a sign-in that named none (ADR-0010). */
  @Get('login/organisation')
  public async organisationChoice(
    @Query('lang') language: string | undefined,
    @Query('returnTo') returnTo: string | undefined,
    @Query('product') product: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const lang = language === 'ar' ? 'ar' : 'en';
    const organisations = await this.auth
      .pendingChoice(cookie(request, ORGANISATION_CHOICE_COOKIE), userAgent(request))
      .catch(() => undefined);
    response.setHeader('cache-control', 'no-store');
    if (organisations === undefined || organisations.length === 0) {
      response.redirect(
        303,
        `/api/auth/login?lang=${lang}&error=choice&returnTo=${encodeURIComponent(safeReturnTo(returnTo))}`,
      );
      return;
    }
    withPageCsp(response)
      .status(200)
      .type('html')
      .send(
        chooseOrganisationPage({
          language: lang,
          returnTo: safeReturnTo(returnTo),
          product: signInProductOf(product),
          organisations,
        }),
      );
  }

  @Post('login/organisation')
  @HttpCode(200)
  public async chooseOrganisation(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const organisation = text(body.organisation);
    const result = await this.auth.chooseOrganisation({
      token: cookie(request, ORGANISATION_CHOICE_COOKIE),
      organisation,
      ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
      ...(userAgent(request) === undefined ? {} : { userAgent: userAgent(request) }),
    });
    clearOrganisationChoiceCookie(response);
    this.finishSignIn(request, response, body, result, organisation);
  }

  /** Where a sign-in no product asked for lands (Testing B-1), instead of "Cannot GET /". */
  @Get('signed-in')
  public async signedIn(
    @Query('lang') language: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    // Says "signed in" only to a live session (review L-4 of identity#53).
    const session = await this.auth.session(cookie(request, SESSION_COOKIE));
    response.setHeader('cache-control', 'no-store');
    withPageCsp(response)
      .status(200)
      .type('html')
      .send(signedInPage(language === 'ar' ? 'ar' : 'en', session.signedIn));
  }

  /** Which organisations the signed-in person belongs to: a page, or JSON for a product's menu. */
  @Get('organisations')
  public async organisations(
    @Query('lang') language: string | undefined,
    @Query('returnTo') returnTo: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const view = await this.auth
      .organisations(cookie(request, SESSION_COOKIE))
      .catch(() => undefined);
    response.setHeader('cache-control', 'no-store');
    if ((request.headers.accept ?? '').includes('application/json')) {
      if (view === undefined) {
        response.status(401).json({ code: 'AUTH_INVALID_CREDENTIALS' });
        return;
      }
      response.status(200).json(view);
      return;
    }
    withPageCsp(response)
      .status(200)
      .type('html')
      .send(
        switchOrganisationPage({
          language: language === 'ar' ? 'ar' : 'en',
          returnTo: safeReturnTo(returnTo),
          organisations: view?.organisations,
        }),
      );
  }

  /**
   * Move this browser's session to another of the person's organisations (ADR-0010). No password
   * again, unless that organisation asks for a second factor this session did not prove: then the
   * person signs in there.
   */
  @Post('organisations/switch')
  @HttpCode(200)
  public async switchOrganisation(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const organisation = text(body.organisation);
    const result = await this.auth.switchOrganisation({
      accessToken: cookie(request, SESSION_COOKIE),
      organisation,
      ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
      ...(userAgent(request) === undefined ? {} : { userAgent: userAgent(request) }),
    });
    this.finishSignIn(request, response, body, result, organisation);
  }

  /**
   * The end of every sign-in step after the password: cookies and the way on for a success, the
   * second-factor page for a challenge, the sign-in page (with a coarse reason) for anything else.
   */
  private finishSignIn(
    request: Request,
    response: Response,
    body: Record<string, unknown>,
    result: LoginResult,
    organisation: string,
  ): void {
    const form = wantsHtml(request, body);
    const language = typeof body.lang === 'string' && body.lang === 'ar' ? 'ar' : 'en';
    const product = signInProductOf(body.product);
    response.setHeader('cache-control', 'no-store');
    if (result.ok) {
      issueCookies(response, result, this.auth.sessionCookieMaxAge);
      rememberOrganisation(response, optional(organisation));
      if (form !== undefined) {
        response.redirect(303, form);
        return;
      }
      response.json({ ok: true });
      return;
    }
    this.noteUnavailable(request, result.failure);
    const challenge = result.failure.kind === 'mfa-required' ? result.failure.challenge : undefined;
    if (challenge !== undefined) {
      issueChallengeCookie(response, challenge.token, Math.ceil(challenge.ttlMs / 1_000));
      if (form !== undefined) {
        const page = challenge.kind === 'verify' ? '/api/auth/mfa' : '/api/auth/mfa/enroll';
        response.redirect(
          303,
          `${page}?lang=${language}&returnTo=${encodeURIComponent(form)}${
            product === undefined ? '' : `&product=${product}`
          }`,
        );
        return;
      }
      response.status(401).json({
        code: challenge.kind === 'verify' ? 'AUTH_MFA_REQUIRED' : 'AUTH_MFA_ENROLLMENT_REQUIRED',
        expiresInSeconds: Math.ceil(challenge.ttlMs / 1_000),
      });
      return;
    }
    if (result.failure.kind === 'sign-in-required') {
      const key = result.failure.organisation;
      if (form !== undefined) {
        response.redirect(
          303,
          `/api/auth/login?lang=${language}&reason=mfa&organisation=${encodeURIComponent(key)}&returnTo=${encodeURIComponent(form)}${
            product === undefined ? '' : `&product=${product}`
          }`,
        );
        return;
      }
      response.status(403).json({ code: 'AUTH_SIGN_IN_REQUIRED', organisation: key });
      return;
    }
    if (form !== undefined) {
      response.redirect(
        303,
        `/api/auth/login?lang=${language}&error=${
          result.failure.kind === 'choice-expired' ? 'choice' : reasonCode(result.failure)
        }&returnTo=${encodeURIComponent(form)}${product === undefined ? '' : `&product=${product}`}`,
      );
      return;
    }
    refuse(response, result.failure);
  }

  @Post('refresh')
  @HttpCode(200)
  public async refresh(
    @Body() body: Record<string, unknown>,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const token = cookie(request, REFRESH_COOKIE);
    if (token === undefined) {
      refuse(response, { kind: 'invalid-credentials' });
      return;
    }
    const result = await this.auth.refresh({
      refreshToken: token,
      // A refresh may name a different organisation: the session spans organisations, the access
      // token does not, and switching is what makes a person who belongs to two usable.
      organisation: optional(body.organisation),
      ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
      ...(userAgent(request) === undefined ? {} : { userAgent: userAgent(request) }),
    });

    if (!result.ok) {
      this.noteUnavailable(request, result.failure);
      // A failed refresh clears the cookies. Leaving them would send the browser back with the
      // same dead credential on every navigation.
      clearSessionCookies(response);
      refuse(response, result.failure);
      return;
    }
    issueCookies(response, result, this.auth.sessionCookieMaxAge);
    response.json({ ok: true });
  }

  @Post('logout')
  @HttpCode(200)
  public async logout(@Req() request: Request, @Res() response: Response): Promise<void> {
    await this.auth.logout({
      refreshToken: cookie(request, REFRESH_COOKIE),
      accessToken: cookie(request, SESSION_COOKIE),
    });
    clearSessionCookies(response);
    // Always 200, including for a caller who was never signed in: "you are signed out" is true
    // either way, and an error would leave a browser holding cookies it cannot clear.
    response.json({ ok: true });
  }

  /**
   * What the sign-in UI needs to render a header, and nothing else.
   *
   * No token, no permission set, no account record: a page that knows the subject and when the
   * session ends can show "signed in as" and schedule a refresh, and anything more would be a
   * second place a token or a grant list exists.
   */
  @Get('session')
  public async session(@Req() request: Request): Promise<Record<string, unknown>> {
    return this.auth.session(cookie(request, SESSION_COOKIE));
  }
}

/** The status and body for each refusal. Everything credential-shaped answers identically. */
const refuse = (response: Response, failure: LoginFailure): void => {
  switch (failure.kind) {
    case 'rate-limited':
      response
        .status(429)
        .setHeader('retry-after', String(failure.retryAfterSeconds))
        .json({ code: 'AUTH_RATE_LIMITED', retryAfterSeconds: failure.retryAfterSeconds });
      return;
    case 'mfa-required':
      response.status(401).json({ code: 'AUTH_MFA_REQUIRED' });
      return;
    case 'password-change-required':
      response.status(401).json({ code: 'AUTH_PASSWORD_POLICY' });
      return;
    case 'passkey-required':
      // Only after the password was proven: this organisation asks for the person's passkey.
      response.status(401).json({ code: 'AUTH_PASSKEY_REQUIRED' });
      return;
    case 'session-too-large':
      // Not a credential failure: the details were right. Saying so discloses nothing a correct
      // password has not already earned, and it is the only way the person can be told why.
      response.status(403).json({ code: 'AUTH_SESSION_TOO_LARGE' });
      return;
    case 'dependency-unavailable':
      // 503 and a Retry-After, because this is not the caller's fault and a client that retries in
      // a moment is doing the right thing. The body names no dependency: which piece of our
      // machinery is unwell is an operational detail, and the log line carries it instead.
      response.status(503).setHeader('retry-after', '15').json({ code: 'AUTH_UNAVAILABLE' });
      return;
    default:
      // `unknown-organisation` lands here too. Telling a stranger which organisations exist is a
      // disclosure, and telling them one exists but the password was wrong is two.
      response.status(401).json({ code: 'AUTH_INVALID_CREDENTIALS' });
  }
};

/** The client name a browser's passkey challenges are bound to (an app's is its own id). */
const WEB_CLIENT = 'web';

const text = (value: unknown): string => (typeof value === 'string' ? value : '');
const optional = (value: unknown): string | undefined =>
  typeof value === 'string' && value.trim() !== '' ? value : undefined;

const cookie = (request: Request, name: string): string | undefined => {
  const jar = (request as Request & { cookies?: Record<string, string> }).cookies;
  const value = jar?.[name];
  return value === undefined || value.trim() === '' ? undefined : value;
};

const correlation = (request: Request): string =>
  (request as Request & { correlationId?: string }).correlationId ?? randomUUID();

const userAgent = (request: Request): string | undefined => {
  const value = request.headers['user-agent'];
  return Array.isArray(value) ? value[0] : value;
};

/**
 * A form sign-in that names no organisation on its way back to a product's OIDC request: the
 * product serves many organisations and left the choice to the person's own account.
 */
const productRequestWithoutOrganisation = (
  request: Request,
  body: Record<string, unknown>,
): boolean =>
  optional(body.organisation) === undefined &&
  (wantsHtml(request, body) ?? '').startsWith('/api/auth/oidc/authorize?');

/** The organisation typed on the employee-number page, when it is shaped like one. */
const typedOrganisation = (body: Record<string, unknown>): string | undefined => {
  if (body.with !== 'number') return undefined;
  const organisation = typeof body.organisation === 'string' ? body.organisation.trim() : '';
  return ORGANISATION_KEY_SHAPE.test(organisation) ? organisation.toLowerCase() : undefined;
};

/** The reasons the sign-in page can render. Everything credential-shaped is `invalid`. */
const fixedOrganisation = (body: Record<string, unknown>): string | undefined => {
  if (body.organisation_fixed !== '1') return undefined;
  const organisation = body.organisation;
  return typeof organisation === 'string' && ORGANISATION_KEY_SHAPE.test(organisation)
    ? organisation
    : undefined;
};

const reasonCode = (failure: LoginFailure): string => {
  switch (failure.kind) {
    case 'rate-limited':
      return 'locked';
    case 'mfa-required':
      return 'mfa';
    case 'password-change-required':
      return 'password-policy';
    case 'dependency-unavailable':
      return 'unavailable';
    case 'session-too-large':
      return 'too-large';
    case 'passkey-required':
      return 'passkey';
    default:
      return 'invalid';
  }
};

const knownError = (value: string | undefined): SignInPageOptions['error'] =>
  value === 'invalid' ||
  value === 'locked' ||
  value === 'mfa' ||
  value === 'password-policy' ||
  value === 'unavailable' ||
  value === 'sso' ||
  value === 'too-large' ||
  value === 'choice' ||
  value === 'passkey' ||
  value === 'passkey-invalid'
    ? value
    : undefined;

/**
 * Where to send a browser after signing in.
 *
 * Only a path within the shared public origin is honoured. An absolute URL, or anything beginning
 * `//`, would make the sign-in page an open redirect — a phishing landing spot on a URL that
 * genuinely starts with our own domain, reached through the one page users are trained to trust.
 *
 * A backslash anywhere is refused too. Browsers (WHATWG URL parsing) treat `\` as `/` in an http(s)
 * URL, so `/\evil.example` is the scheme-relative `//evil.example` in disguise, and Express sends
 * it in `Location` unencoded. Control characters are refused because browsers strip tab and newline
 * before parsing, which turns `/<TAB>/evil.example` into `//evil.example` the same way.
 */
export const safeReturnTo = (requested: string | undefined): string =>
  requested !== undefined &&
  requested.startsWith('/') &&
  !requested.startsWith('//') &&
  !requested.includes('\\') &&
  !/[\u0000-\u001f\u007f]/.test(requested)
    ? requested
    : '/';

/**
 * The destination for a form post, or `undefined` for an API caller.
 *
 * Decided from the request rather than from a query parameter: a browser posting a form sends
 * `application/x-www-form-urlencoded`, and an API client sends JSON. Nothing else distinguishes
 * them, and nothing else needs to.
 */
const wantsHtml = (request: Request, body: Record<string, unknown>): string | undefined => {
  const type = request.headers['content-type'] ?? '';
  return type.includes('application/x-www-form-urlencoded')
    ? safeReturnTo(typeof body.returnTo === 'string' ? body.returnTo : undefined)
    : undefined;
};
