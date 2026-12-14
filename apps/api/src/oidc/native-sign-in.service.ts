import { Inject, Injectable, Optional } from '@nestjs/common';
import { createHash } from 'node:crypto';

import { parseNativeClients, type IdentityEnvironment, type NativeClient } from '@identity/config';
import { anonymousAuditEvent } from '@munaxa/audit';
import { secureToken, sha256Hex } from '@munaxa/crypto';
import {
  cacheKey,
  toCorrelationId,
  type AuthMethod,
  type SessionId,
  type TenantId,
  type UserId,
} from '@munaxa/types';
import type { Logger } from 'pino';

import { AuthService, type LoginResult } from '../auth/auth.service.js';
import { MfaFlowService } from '../mfa/mfa-flow.service.js';
import { PasskeyService } from '../passkeys/passkey.service.js';
import { resolvePrincipal } from '../auth/principal.js';
import { safeReturnTo } from '../auth/auth.controller.js';
import { PrismaService } from '../persistence/prisma.service.js';
import type { Prisma } from '../../../../node_modules/.prisma/identity-client';
import type { SecurityStack } from '../platform/security.js';
import { SsoService, type SsoRequestContext } from '../sso/sso.service.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import { productOfClient } from '../ui/product.js';
import type { OidcRequestContext } from './oidc-provider.service.js';

/**
 * Sign-in for Munaxa's own native apps (RFC 8252, PKCE S256 required, no client secret).
 * Configuration: `packages/config/src/native-clients.ts`; contract: `docs/runbooks/native-sign-in.md`.
 *
 *     GET  /api/auth/native/authorize   system browser: sign in at Identity, back to the app with a code
 *     POST /api/auth/native/token       app: code + verifier for tokens; refresh token for new tokens
 *     POST /api/auth/native/revoke      app: sign this device out
 *
 * And the in-app sign-in form (ADR-0012), for an app that asks for the address and password on its
 * own screen instead of opening the browser:
 *
 *     POST /api/auth/native/password      app: address and password; tokens, or the next step
 *     POST /api/auth/native/organization  app: the organisation picked after the password
 *     POST /api/auth/native/two-step      app: the two-step code (or a recovery code)
 *
 * These call the very sign-in the web form uses (`AuthService.login`, `MfaFlowService`): the same
 * password check, lockout, per-identifier and per-address limits, the same two-step challenge and
 * attempt budget. What they add is only that each intermediate step (a two-step challenge, an
 * organisation choice) is bound to the client that started it, and that the device's session is
 * bound to that client too, as after the browser flow.
 *
 * What it guarantees:
 *
 * - **Exact redirect URIs**, and an unknown client or URI is an error page, never a redirect.
 * - **A code is single use, lives one minute, and is bound** to the client, the redirect URI and a
 *   PKCE S256 challenge. Without the verifier only the app holds, a code someone intercepted (a
 *   private-use scheme another app registered) is worthless.
 * - **A fresh sign-in.** The browser session must have signed in within the step-up window, or the
 *   person signs in again first: a phone is never given a session on the strength of a browser
 *   that has been signed in for a week.
 * - **The device gets its own session**, with the factors the browser sign-in used, listed in the
 *   person's sessions and ended by "sign out everywhere", a password change or a disablement. Its
 *   access token is Identity's ordinary short-lived one; its refresh token rotates on every use,
 *   and presenting a used one ends the lineage (`AuthService.refresh`).
 * - **The organisation is checked, never trusted.** `organization` names the organisation to sign
 *   in to; a browser session in another organisation is sent to sign in again, not admitted.
 */

const OPAQUE = /^[\x21-\x7e]{8,512}$/;
const PKCE_CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const PKCE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const CODE = /^[A-Za-z0-9_-]{20,128}$/;
const ORGANISATION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const REFRESH = /^[\x21-\x7e]{16,1024}$/;
/** What the in-app form may send: bounded before anything reaches the password hasher. */
const IDENTIFIER_MAX = 320;
const PASSWORD_MAX = 1024;
const STEP_TOKEN = /^[A-Za-z0-9_-]{20,128}$/;
const TOTP = /^\d{6}$/;
const RECOVERY = /^[A-Za-z0-9 -]{8,40}$/;

export interface NativeAuthorizeQuery {
  readonly response_type?: string | undefined;
  readonly client_id?: string | undefined;
  readonly redirect_uri?: string | undefined;
  readonly state?: string | undefined;
  readonly code_challenge?: string | undefined;
  readonly code_challenge_method?: string | undefined;
  readonly organization?: string | undefined;
  /**
   * The address the person typed in the app (OIDC `login_hint`, ADR-0014). With
   * `sign_in=company` it goes straight to their company's Microsoft or Google page; otherwise it
   * fills in Identity's sign-in page.
   */
  readonly login_hint?: string | undefined;
  readonly sign_in?: string | undefined;
  /** Set by Identity on the way back from the company's page; ends a loop rather than repeat it. */
  readonly sso_returned?: string | undefined;
  readonly lang?: string | undefined;
}

export type NativeAuthorizeOutcome =
  | { readonly kind: 'invalid'; readonly reason: string }
  | { readonly kind: 'login'; readonly location: string }
  | { readonly kind: 'redirect'; readonly url: string }
  /** Straight to the company's sign-in page; the controller sets the browser binding cookie. */
  | {
      readonly kind: 'company';
      readonly url: string;
      readonly binding: string;
      readonly ttlSeconds: number;
    };

/** An address as an app may hint it: one line, bounded, looks like an address. */
const LOGIN_HINT = /^[^\s@<>"]{1,200}@[^\s@<>"]{1,200}$/;

/** The in-app form's answer: an HTTP status and a JSON body. */
export interface NativeFormOutcome {
  readonly status: 200 | 400 | 401 | 403 | 404 | 409 | 429 | 503;
  readonly body: Readonly<Record<string, unknown>>;
  readonly retryAfterSeconds?: number;
}

export type NativeTokenOutcome =
  | { readonly ok: true; readonly body: Readonly<Record<string, unknown>> }
  | { readonly ok: false; readonly status: 400 | 401 | 503; readonly error: string };

interface NativeCode {
  readonly v: 1;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly tenantId: TenantId;
  readonly userId: UserId;
  readonly sessionId: SessionId;
  readonly authMethods: readonly AuthMethod[];
  readonly mfa: boolean;
  readonly organisation: string;
  readonly expiresAt: number;
}

/**
 * Where the cache records which native client a device session belongs to (S2-10). Shared with
 * the sign-in exchange (ADR-0013), which consumes the record so a sign-in is exchanged once.
 */
export const nativeSessionKey = (sessionId: string | undefined): string =>
  cacheKey('oidc', 'native-session', sha256Hex(sessionId ?? ''));

const s256 = (verifier: string): string =>
  createHash('sha256').update(verifier, 'ascii').digest().toString('base64url');

/**
 * How long a session held by a phone app lasts (owner, 13 Dec 2026: "I don't want to enter username
 * and password again unless the app was removed then installed or I tapped Sign out"). Browser
 * sessions keep the 15 minute idle window and 12 hour limit. A phone's session has no practical
 * time limit: ten years, both without use and from sign-in, so nothing on a calendar ever asks for
 * the password. It still ends at once on Sign out, on "sign out everywhere" or the person's device
 * list, on a password change or reset, an MFA reset, or the account being disabled (the refresh
 * re-checks all of these), and when a used refresh token is presented again (reuse detection).
 *
 * This is above the platform's ceiling for policy-made sessions (`SESSION_POLICY_CEILING`: idle 8
 * hours, absolute 30 days) on purpose and only for a session a registered native client holds: its
 * refresh token lives in the phone's keystore, never in a browser, behind the phone's own screen
 * lock and the app's optional fingerprint or face lock.
 */
/** The session-row attribute that names the native client holding the session (S2-10). */
export const NATIVE_CLIENT_ATTRIBUTE = 'nativeClient';

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const PHONE_SESSION_YEARS = 10;
export const PHONE_SESSION_IDLE_MS = PHONE_SESSION_YEARS * 365 * 24 * 60 * 60 * 1_000;
export const PHONE_SESSION_ABSOLUTE_MS = PHONE_SESSION_IDLE_MS;

@Injectable()
export class NativeSignInService {
  private readonly clients: readonly NativeClient[];

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly prisma: PrismaService,
    private readonly auth: AuthService,
    private readonly mfa: MfaFlowService,
    private readonly sso: SsoService,
    @Optional() private readonly passkeys?: PasskeyService,
  ) {
    // Startup has already refused a configuration with problems (`nativeClientIssues`).
    this.clients = parseNativeClients(
      environment.IDENTITY_NATIVE_CLIENTS,
      environment.MUNAXA_ENV === 'production',
    ).clients;
  }

  public get enabled(): boolean {
    return this.environment.IDENTITY_NATIVE_SIGN_IN === 'enabled';
  }

  /** A registered native client, by id. */
  public client(clientId: string): NativeClient | undefined {
    return this.clients.find((candidate) => candidate.clientId === clientId);
  }

  /** Whether `sessionId` is a session this client holds (made by its sign-in, S2-10). */
  public sessionHeldBy(
    sessionId: string,
    client: NativeClient,
    tenantId?: string,
  ): Promise<boolean> {
    return this.boundTo(sessionId, client, tenantId);
  }

  public async authorize(
    query: NativeAuthorizeQuery,
    sessionToken: string | undefined,
    requestPath: string,
    context: OidcRequestContext & { readonly origin?: string },
  ): Promise<NativeAuthorizeOutcome> {
    const client = this.clients.find((candidate) => candidate.clientId === query.client_id);
    if (client === undefined) return { kind: 'invalid', reason: 'UNKNOWN_CLIENT' };
    const redirectUri = query.redirect_uri;
    if (redirectUri === undefined || !client.redirectUris.includes(redirectUri)) {
      return { kind: 'invalid', reason: 'REDIRECT_URI_NOT_REGISTERED' };
    }
    const state = query.state;
    const back = (params: Record<string, string>): NativeAuthorizeOutcome => {
      const url = new URL(redirectUri);
      for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);
      if (state !== undefined && OPAQUE.test(state)) url.searchParams.set('state', state);
      url.searchParams.set('iss', this.environment.MUNAXA_TOKEN_ISSUER);
      return { kind: 'redirect', url: url.toString() };
    };
    if (state === undefined || !OPAQUE.test(state)) {
      return back({ error: 'invalid_request', error_description: 'state is required' });
    }
    if (query.response_type !== 'code') return back({ error: 'unsupported_response_type' });
    if (
      query.code_challenge_method !== 'S256' ||
      !PKCE_CHALLENGE.test(query.code_challenge ?? '')
    ) {
      return back({ error: 'invalid_request', error_description: 'PKCE S256 is required' });
    }
    const named = query.organization?.trim().toLowerCase();
    if (named !== undefined && !ORGANISATION.test(named)) {
      return back({ error: 'invalid_request', error_description: 'unknown organization' });
    }

    const hint = query.login_hint?.trim();
    const typedHint = hint !== undefined && LOGIN_HINT.test(hint) ? hint : undefined;
    const company = query.sign_in === 'company';
    if (company && typedHint === undefined) {
      return back({ error: 'invalid_request', error_description: 'login_hint is required' });
    }

    const signInPage = (): NativeAuthorizeOutcome => ({
      kind: 'login',
      location:
        `/api/auth/login?product=${productOfClient(client.clientId) ?? 'work'}${named === undefined ? '' : `&organisation=${encodeURIComponent(named)}`}` +
        `&returnTo=${encodeURIComponent(requestPath)}`,
    });
    // The app asked for company sign-in with the address the person typed in it: the browser goes
    // straight to their company's Microsoft or Google page with that address (`login_hint`), and
    // comes back here signed in. A company that does not use Microsoft or Google sign-in with Munaxa
    // goes back to the app, which says so on its own screen.
    const signIn = async (): Promise<NativeAuthorizeOutcome> => {
      if (!company || typedHint === undefined) return signInPage();
      // Back from the company's page and still not signed in here (another organisation than the
      // app named, or the sign-in did not finish): to the app, never round the loop again.
      if (query.sso_returned !== undefined) {
        return back({ error: 'access_denied', error_description: 'company_sign_in_failed' });
      }
      const started = await this.sso.start({
        email: typedHint,
        returnTo: safeReturnTo(`${withoutParameter(requestPath, 'sso_returned')}&sso_returned=1`),
        language: query.lang === 'ar' ? 'ar' : 'en',
        context: {
          origin: context.origin ?? '',
          correlationId: context.correlationId,
          ...(context.userAgent === undefined ? {} : { userAgent: context.userAgent }),
          ...(context.ipAddress === undefined ? {} : { ipAddress: context.ipAddress }),
        } satisfies SsoRequestContext,
      });
      switch (started.kind) {
        case 'redirect':
          this.log('info', 'native.authorize.company', context, { client: client.clientId });
          return {
            kind: 'company',
            url: started.url,
            binding: started.binding,
            ttlSeconds: started.ttlSeconds,
          };
        case 'unavailable':
          return back({ error: 'temporarily_unavailable' });
        default:
          return back({ error: 'access_denied', error_description: 'company_sign_in_not_offered' });
      }
    };
    const resolved = await resolvePrincipal(this.security, sessionToken);
    if (!resolved.ok) return signIn();
    const principal = resolved.principal;
    const organisation = await this.prisma.identityTenant.findUnique({
      where: { id: principal.tenantId },
      select: { key: true },
    });
    if (organisation === null) return signIn();
    if (named !== undefined && named !== organisation.key.toLowerCase()) return signIn();
    const recent = await this.security.reauthentication.isRecent(
      principal.tenantId,
      principal.sessionId,
      principal.session.createdAt,
    );
    if (!recent) return signIn();

    const code = secureToken(32);
    const record: NativeCode = {
      v: 1,
      clientId: client.clientId,
      redirectUri,
      codeChallenge: query.code_challenge ?? '',
      tenantId: principal.tenantId,
      userId: principal.userId,
      sessionId: principal.sessionId,
      authMethods: [...((principal.claims.amr ?? ['password']) as AuthMethod[])],
      mfa: principal.claims.mfa === true,
      organisation: organisation.key,
      expiresAt: Date.now() + this.environment.IDENTITY_OIDC_CODE_TTL,
    };
    await this.security.cache.set(this.key(code), record, {
      ttl: this.environment.IDENTITY_OIDC_CODE_TTL,
    });
    this.log('info', 'native.authorize.code_issued', context, { client: client.clientId });
    return back({ code });
  }

  public async token(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeTokenOutcome> {
    const field = (name: string): string | undefined =>
      typeof body[name] === 'string' ? (body[name] as string) : undefined;
    const client = this.clients.find((candidate) => candidate.clientId === field('client_id'));
    if (client === undefined || field('client_secret') !== undefined) {
      this.log('warn', 'native.token.client_refused', context, {});
      return { ok: false, status: 401, error: 'invalid_client' };
    }
    switch (field('grant_type')) {
      case 'authorization_code':
        return this.redeem(client, field, context);
      case 'refresh_token':
        return this.rotate(client, field('refresh_token'), field('organization'), context);
      default:
        return { ok: false, status: 400, error: 'unsupported_grant_type' };
    }
  }

  // -----------------------------------------------------------------------------------------------
  // The in-app sign-in form (ADR-0012)
  // -----------------------------------------------------------------------------------------------

  /** Address and password, typed in the app. Tokens, or the step that comes next. */
  public async password(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const client = this.formClient(body, context);
    if (client === undefined) return { status: 401, body: { error: 'invalid_client' } };
    const identifier = body.identifier;
    const password = body.password;
    const organisation = body.organization;
    if (
      typeof identifier !== 'string' ||
      typeof password !== 'string' ||
      identifier.trim() === '' ||
      password === '' ||
      identifier.length > IDENTIFIER_MAX ||
      password.length > PASSWORD_MAX ||
      (organisation !== undefined &&
        (typeof organisation !== 'string' || !ORGANISATION.test(organisation.trim().toLowerCase())))
    ) {
      return { status: 400, body: { error: 'invalid_request' } };
    }
    const result = await this.auth.login({
      identifier,
      password,
      ...(typeof organisation === 'string' ? { organisation: organisation.trim() } : {}),
      correlationId: toCorrelationId(context.correlationId),
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });
    return this.next(result, client, context);
  }

  /** The organisation the person picked from their own list, after the password was proven. */
  public async organization(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const client = this.formClient(body, context);
    if (client === undefined) return { status: 401, body: { error: 'invalid_client' } };
    const choice = body.choice;
    const organisation = body.organization;
    if (
      typeof choice !== 'string' ||
      !STEP_TOKEN.test(choice) ||
      typeof organisation !== 'string' ||
      !ORGANISATION.test(organisation.trim().toLowerCase())
    ) {
      return { status: 400, body: { error: 'invalid_request' } };
    }
    if (!(await this.stepBoundTo('choice', choice, client))) {
      this.log('warn', 'native.form.refused', context, {
        client: client.clientId,
        reason: 'CHOICE_UNBOUND',
      });
      return { status: 400, body: { error: 'expired' } };
    }
    const result = await this.auth.chooseOrganisation({
      token: choice,
      organisation,
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });
    // The choice is spent by `chooseOrganisation` whatever it answered.
    await this.forgetStep('choice', choice);
    return this.next(result, client, context);
  }

  /** The two-step code from the person's authenticator app, or one of their recovery codes. */
  public async twoStep(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const client = this.formClient(body, context);
    if (client === undefined) return { status: 401, body: { error: 'invalid_client' } };
    const challenge = body.challenge;
    const code = body.code;
    const recovery = body.recovery_code;
    const answer =
      typeof code === 'string' && TOTP.test(code.trim())
        ? { code: code.trim() }
        : typeof recovery === 'string' && RECOVERY.test(recovery.trim())
          ? { recoveryCode: recovery.trim() }
          : undefined;
    if (typeof challenge !== 'string' || !STEP_TOKEN.test(challenge) || answer === undefined) {
      return { status: 400, body: { error: 'invalid_request' } };
    }
    if (!(await this.stepBoundTo('challenge', challenge, client))) {
      this.log('warn', 'native.form.refused', context, {
        client: client.clientId,
        reason: 'CHALLENGE_UNBOUND',
      });
      return { status: 400, body: { error: 'expired' } };
    }
    const outcome = await this.mfa.verifyChallenge(challenge, answer, context);
    if (!outcome.ok) {
      switch (outcome.refusal) {
        case 'invalid':
          return { status: 400, body: { error: 'invalid_code' } };
        case 'locked':
          return { status: 429, body: { error: 'locked' } };
        case 'unavailable':
          return { status: 503, body: { error: 'temporarily_unavailable' } };
        default:
          return { status: 400, body: { error: 'expired' } };
      }
    }
    await this.forgetStep('challenge', challenge);
    return this.signedIn(outcome.value, client, context);
  }

  // -----------------------------------------------------------------------------------------------
  // Passkeys in the app (ADR-0018): Android's Credential Manager, or the iPhone's own sheet
  // -----------------------------------------------------------------------------------------------

  /** A challenge for the app's passkey request, and the handle to finish it with. */
  public async passkeyOptions(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const passkeys = this.passkeys;
    if (passkeys === undefined || !passkeys.enabled) {
      return { status: 404, body: { error: 'not_found' } };
    }
    const client = this.formClient(body, context);
    if (client === undefined) return { status: 401, body: { error: 'invalid_client' } };
    const started = await passkeys.signInOptions(client.clientId);
    if (!started.ok) return { status: 503, body: { error: 'temporarily_unavailable' } };
    return {
      status: 200,
      body: {
        handle: started.value.handle,
        options: started.value.options,
        expires_in: started.value.expiresInSeconds,
      },
    };
  }

  /**
   * The signed answer from the phone. What follows is what follows a password: tokens, or the
   * person's organisations to pick from. A passkey is two-step on its own, so never a code.
   */
  public async passkey(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const passkeys = this.passkeys;
    if (passkeys === undefined || !passkeys.enabled) {
      return { status: 404, body: { error: 'not_found' } };
    }
    const client = this.formClient(body, context);
    if (client === undefined) return { status: 401, body: { error: 'invalid_client' } };
    const organisation = body.organization;
    if (
      typeof body.handle !== 'string' ||
      (organisation !== undefined &&
        (typeof organisation !== 'string' || !ORGANISATION.test(organisation.trim().toLowerCase())))
    ) {
      return { status: 400, body: { error: 'invalid_request' } };
    }
    const outcome = await passkeys.signIn({
      handle: body.handle,
      client: client.clientId,
      response: body.credential,
      organisation: typeof organisation === 'string' ? organisation.trim() : undefined,
      context,
    });
    if (!outcome.ok) {
      switch (outcome.refusal) {
        case 'invalid-request':
          return { status: 400, body: { error: 'invalid_request' } };
        case 'expired':
          return { status: 400, body: { error: 'expired' } };
        case 'unavailable':
          return { status: 503, body: { error: 'temporarily_unavailable' } };
        default:
          return { status: 400, body: { error: 'invalid_passkey' } };
      }
    }
    return this.next(outcome.value, client, context);
  }

  /** What the sign-in answered, as the app reads it. Nothing tells a wrong address from a wrong password. */
  private async next(
    result: LoginResult,
    client: NativeClient,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    if (result.ok) return this.signedIn(result, client, context);
    const failure = result.failure;
    switch (failure.kind) {
      case 'choose-organisation': {
        await this.bindStep('choice', failure.token, client, failure.ttlMs);
        return {
          status: 200,
          body: {
            next: 'choose_organization',
            choice: failure.token,
            organizations: failure.organisations.map((o) => ({ key: o.key, name: o.name })),
            expires_in: Math.ceil(failure.ttlMs / 1_000),
          },
        };
      }
      case 'mfa-required': {
        const challenge = failure.challenge;
        if (challenge?.kind !== 'verify') {
          // Setting two-step up needs a QR code and an authenticator: the app sends the person to
          // the browser sign-in for that, once. The enrolment challenge is never handed out here.
          return { status: 400, body: { error: 'two_step_setup_required' } };
        }
        await this.bindStep('challenge', challenge.token, client, challenge.ttlMs);
        return {
          status: 200,
          body: {
            next: 'two_step',
            challenge: challenge.token,
            expires_in: Math.ceil(challenge.ttlMs / 1_000),
          },
        };
      }
      case 'password-change-required':
        return { status: 400, body: { error: 'password_change_required' } };
      case 'passkey-required':
        // The password was right, but this organisation asks this person for their passkey.
        return { status: 400, body: { error: 'passkey_required' } };
      case 'rate-limited':
        return {
          status: 429,
          body: { error: 'slow_down' },
          retryAfterSeconds: failure.retryAfterSeconds,
        };
      case 'dependency-unavailable':
        return { status: 503, body: { error: 'temporarily_unavailable' } };
      case 'choice-expired':
        return { status: 400, body: { error: 'expired' } };
      case 'session-too-large':
        return { status: 503, body: { error: 'temporarily_unavailable' } };
      default:
        this.log('warn', 'native.form.refused', context, {
          client: client.clientId,
          reason: failure.kind,
        });
        return { status: 400, body: { error: 'invalid_credentials' } };
    }
  }

  private async signedIn(
    result: Extract<LoginResult, { ok: true }>,
    client: NativeClient,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const organisation = await this.auth.organisationKeyOf(result.claims.tid);
    if (organisation === undefined) {
      await this.auth.logout({ refreshToken: result.refresh }).catch(() => undefined);
      return { status: 503, body: { error: 'temporarily_unavailable' } };
    }
    // The session this device now holds belongs to this client; only it may rotate the refresh
    // token (S2-10), exactly as after the browser flow.
    await this.bind(result.claims.sid, client);
    await this.keepForPhone(result.claims.tid, result.claims.sid, client);
    await this.audit(
      result.claims.tid as TenantId,
      result.claims.sub as UserId,
      context,
      client,
      'form',
      true,
    );
    const answered = this.answer(result, organisation, context, client);
    return answered.ok
      ? { status: 200, body: answered.body }
      : { status: 503, body: { error: 'temporarily_unavailable' } };
  }

  /** The in-app form's client: registered, public (no secret), and allowed to use the form. */
  private formClient(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): NativeClient | undefined {
    const client = this.clients.find((candidate) => candidate.clientId === body.client_id);
    if (client === undefined || body.client_secret !== undefined) {
      this.log('warn', 'native.form.client_refused', context, {});
      return undefined;
    }
    return client;
  }

  private stepKey(kind: 'challenge' | 'choice', token: string): string {
    return cacheKey('oidc', `native-${kind}`, sha256Hex(token));
  }

  /** A challenge or choice this client started may only be finished by this client, here. */
  private async bindStep(
    kind: 'challenge' | 'choice',
    token: string,
    client: NativeClient,
    ttlMs: number,
  ): Promise<void> {
    await this.security.cache.set(this.stepKey(kind, token), client.clientId, { ttl: ttlMs });
  }

  private async stepBoundTo(
    kind: 'challenge' | 'choice',
    token: string,
    client: NativeClient,
  ): Promise<boolean> {
    return (await this.security.cache.get<string>(this.stepKey(kind, token))) === client.clientId;
  }

  private async forgetStep(kind: 'challenge' | 'choice', token: string): Promise<void> {
    await this.security.cache.delete(this.stepKey(kind, token)).catch(() => false);
  }

  /** Sign this device out: its session and every refresh token of it. Always a success. */
  public async revoke(body: Readonly<Record<string, unknown>>): Promise<void> {
    const text = (name: string): string | undefined =>
      typeof body[name] === 'string' ? (body[name] as string) : undefined;
    await this.auth
      .logout({
        refreshToken: text('refresh_token'),
        accessToken: text('access_token'),
        organisation: text('organization'),
      })
      .catch(() => undefined);
  }

  private async redeem(
    client: NativeClient,
    field: (name: string) => string | undefined,
    context: OidcRequestContext,
  ): Promise<NativeTokenOutcome> {
    const code = field('code');
    if (code === undefined || !CODE.test(code)) return this.refuse(context, client, 'CODE_SHAPE');
    // Consumed before anything is compared: a code presented wrongly is spent, not retried.
    const key = this.key(code);
    const record = await this.security.cache.get<NativeCode>(key);
    if (record?.v !== 1 || !(await this.security.cache.delete(key))) {
      return this.refuse(context, client, 'CODE_UNKNOWN');
    }
    if (Date.now() >= record.expiresAt) return this.refuse(context, client, 'CODE_EXPIRED');
    if (record.clientId !== client.clientId) {
      return this.refuse(context, client, 'CODE_OTHER_CLIENT');
    }
    if (field('redirect_uri') !== record.redirectUri) {
      return this.refuse(context, client, 'REDIRECT_URI_MISMATCH');
    }
    const verifier = field('code_verifier');
    if (
      verifier === undefined ||
      !PKCE_VERIFIER.test(verifier) ||
      s256(verifier) !== record.codeChallenge
    ) {
      return this.refuse(context, client, 'PKCE_MISMATCH');
    }
    // The person again, now: a sign-out or a disablement since the code was issued wins.
    const account = await this.security.directory.findById(record.tenantId, record.userId);
    if (account === undefined || account.status !== 'active') {
      return this.refuse(context, client, 'ACCOUNT_NOT_ACTIVE');
    }
    const session = await this.security.sessions.validate(record.tenantId, record.sessionId, {
      tokenVersion: account.tokenVersion,
    });
    if (!session.valid || session.session.userId !== record.userId) {
      return this.refuse(context, client, 'SESSION_ENDED');
    }
    const signed = await this.auth.completeSignIn({
      tenantId: record.tenantId,
      userId: record.userId,
      tokenVersion: account.tokenVersion,
      authMethods: record.authMethods,
      mfaSatisfied: record.mfa,
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });
    await this.audit(record.tenantId, record.userId, context, client, 'sign-in', signed.ok);
    // The session this device now holds belongs to this client; only it may rotate the refresh
    // token (Work security review 02, S2-10).
    if (signed.ok) {
      await this.bind(signed.claims.sid, client);
      await this.keepForPhone(signed.claims.tid, signed.claims.sid, client);
    }
    return this.answer(signed, record.organisation, context, client);
  }

  private async rotate(
    client: NativeClient,
    refreshToken: string | undefined,
    organisation: string | undefined,
    context: OidcRequestContext,
  ): Promise<NativeTokenOutcome> {
    const key = organisation?.trim().toLowerCase();
    if (
      refreshToken === undefined ||
      !REFRESH.test(refreshToken) ||
      key === undefined ||
      !ORGANISATION.test(key)
    ) {
      return this.refuse(context, client, 'REFRESH_SHAPE');
    }
    const rotated = await this.auth.refresh({
      refreshToken,
      organisation: key,
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });
    // A refresh token of a browser session, or of another native client, is not this client's to
    // exchange: what it just produced is signed out again and the answer is a refusal (S2-10).
    if (rotated.ok && !(await this.boundTo(rotated.claims.sid, client, rotated.claims.tid))) {
      await this.auth.logout({ refreshToken: rotated.refresh }).catch(() => undefined);
      return this.refuse(context, client, 'REFRESH_OTHER_CLIENT');
    }
    // The refresh slid the idle window by the browser's 15 minutes; a phone's is much longer.
    if (rotated.ok) await this.keepForPhone(rotated.claims.tid, rotated.claims.sid, client);
    return this.answer(rotated, key, context, client);
  }

  /**
   * Gives a session this phone now holds the phone's lifetime (`PHONE_SESSION_IDLE_MS`), counted
   * from now for use and from its sign-in at most. Only a live (unrevoked) session is changed;
   * validation reads these two deadlines from the row, so nothing else needs to know.
   *
   * The session's current refresh token (the one not yet used and not revoked) gets the same
   * deadline: it would otherwise expire `MUNAXA_REFRESH_TOKEN_TTL` (30 days) after it was issued,
   * and a phone left unopened that long would be asked for the password. Only that one token is
   * changed; a used one stays used, so reuse detection is untouched.
   *
   * It also writes which native client holds the session into the session row (`attributes`), so
   * the binding outlives the cache: the cache entry lasts only the browser's 12 hours, and Testing's
   * cache (a Valkey sidecar with no persistence) is emptied at every Identity restart, which signed
   * every phone out (owner test, 7 Dec 2026: an app update asked for the password again).
   */
  private async keepForPhone(
    tenantId: string | undefined,
    sessionId: string | undefined,
    client: NativeClient,
  ): Promise<void> {
    if (tenantId === undefined || sessionId === undefined) return;
    const tenant = tenantId as TenantId;
    await this.prisma.withTenant(tenant, async (tx) => {
      const row = await tx.identitySession.findFirst({
        where: { tenantId: tenant, id: sessionId, revokedAt: null },
        select: { createdAt: true, attributes: true },
      });
      if (row === null) return;
      const now = Date.now();
      const absolute = row.createdAt.getTime() + PHONE_SESSION_ABSOLUTE_MS;
      const idle = new Date(Math.min(now + PHONE_SESSION_IDLE_MS, absolute));
      const attributes = (isRecord(row.attributes) ? row.attributes : {}) as Prisma.InputJsonObject;
      const kept = await tx.identitySession.updateMany({
        where: { tenantId: tenant, id: sessionId, revokedAt: null },
        data: {
          idleExpiresAt: idle,
          absoluteExpiresAt: new Date(absolute),
          attributes: { ...attributes, [NATIVE_CLIENT_ATTRIBUTE]: client.clientId },
        },
      });
      if (kept.count === 0) return;
      await tx.identityRefreshToken.updateMany({
        where: {
          tenantId: tenant,
          sessionId,
          rotatedAt: null,
          revokedAt: null,
          expiresAt: { gt: new Date(now) },
        },
        data: { expiresAt: idle },
      });
    });
  }

  /** The native client a live session row names (`keepForPhone`), if any. */
  private async storedClientOf(tenantId: string, sessionId: string): Promise<string | undefined> {
    const tenant = tenantId as TenantId;
    const row = await this.prisma.withTenant(tenant, (tx) =>
      tx.identitySession.findFirst({
        where: { tenantId: tenant, id: sessionId, revokedAt: null },
        select: { attributes: true },
      }),
    );
    const stored = isRecord(row?.attributes) ? row.attributes[NATIVE_CLIENT_ATTRIBUTE] : undefined;
    return typeof stored === 'string' ? stored : undefined;
  }

  private bindingKey(sessionId: string | undefined): string {
    return nativeSessionKey(sessionId);
  }

  private async bind(sessionId: string | undefined, client: NativeClient): Promise<void> {
    if (sessionId === undefined) return;
    await this.security.cache.set(this.bindingKey(sessionId), client.clientId, {
      ttl: this.environment.MUNAXA_SESSION_ABSOLUTE_TIMEOUT,
    });
  }

  /**
   * Whether this client holds the session: the cache first, then the session row (which survives
   * a cache restart and the cache entry's 12 hour lifetime). A row is read only with its tenant.
   */
  private async boundTo(
    sessionId: string | undefined,
    client: NativeClient,
    tenantId?: string,
  ): Promise<boolean> {
    if (sessionId === undefined) return false;
    const cached = await this.security.cache.get<string>(this.bindingKey(sessionId));
    if (cached !== undefined && cached !== null) return cached === client.clientId;
    if (tenantId === undefined) return false;
    const stored = await this.storedClientOf(tenantId, sessionId);
    if (stored !== client.clientId) return false;
    // Put the binding back in the cache, so the next check needs no database read.
    await this.bind(sessionId, client);
    return true;
  }

  private answer(
    result: LoginResult,
    organisation: string,
    context: OidcRequestContext,
    client: NativeClient,
  ): NativeTokenOutcome {
    if (!result.ok) {
      if (result.failure.kind === 'dependency-unavailable') {
        return { ok: false, status: 503, error: 'temporarily_unavailable' };
      }
      this.log('warn', 'native.token.refused', context, {
        client: client.clientId,
        reason: result.failure.kind,
      });
      return { ok: false, status: 400, error: 'invalid_grant' };
    }
    return {
      ok: true,
      body: {
        access_token: result.access,
        token_type: 'Bearer',
        expires_in: Math.max(0, result.claims.exp - Math.floor(Date.now() / 1_000)),
        refresh_token: result.refresh,
        organization: organisation,
      },
    };
  }

  private key(code: string): string {
    return cacheKey('oidc', 'native-code', sha256Hex(code));
  }

  private refuse(
    context: OidcRequestContext,
    client: NativeClient,
    reason: string,
  ): NativeTokenOutcome {
    this.log('warn', 'native.token.refused', context, { client: client.clientId, reason });
    return { ok: false, status: 400, error: 'invalid_grant' };
  }

  private async audit(
    tenantId: TenantId,
    userId: UserId,
    context: OidcRequestContext,
    client: NativeClient,
    kind: string,
    ok: boolean,
  ): Promise<void> {
    await this.security.audit
      .write(
        anonymousAuditEvent(tenantId, toCorrelationId(context.correlationId), {
          name: ok ? 'auth.token.issued' : 'auth.login.failed',
          outcome: ok ? 'success' : 'failure',
          actor: { kind: 'user', id: userId },
          payload: { kind: `native-${kind}`, client: client.clientId },
        }),
      )
      .catch((error: unknown) => {
        process.stderr.write(`[identity] native sign-in audit write failed: ${String(error)}\n`);
      });
  }

  /** Structured, and never a code, a verifier, a token or an address. */
  private log(
    level: 'info' | 'warn',
    event: string,
    context: OidcRequestContext,
    fields: Readonly<Record<string, unknown>>,
  ): void {
    this.logger[level]({ event, correlationId: context.correlationId, ...fields }, event);
  }
}

/**
 * [path] without any [name] parameter, so a value a crafted link carried cannot sit before the one
 * this provider appends and defeat the loop guard (review L3).
 */
const withoutParameter = (path: string, name: string): string => {
  const [pathname = '', search = ''] = path.split('?', 2);
  const params = new URLSearchParams(search);
  params.delete(name);
  const rest = params.toString();
  return rest === '' ? `${pathname}?` : `${pathname}?${rest}`;
};
