import { Inject, Injectable } from '@nestjs/common';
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
import { resolvePrincipal } from '../auth/principal.js';
import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import type { OidcRequestContext } from './oidc-provider.service.js';

/**
 * Sign-in for Munaxa's own native apps (RFC 8252, PKCE S256 required, no client secret).
 * Configuration: `packages/config/src/native-clients.ts`; contract: `docs/runbooks/native-sign-in.md`.
 *
 *     GET  /api/auth/native/authorize   system browser: sign in at Identity, back to the app with a code
 *     POST /api/auth/native/token       app: code + verifier for tokens; refresh token for new tokens
 *     POST /api/auth/native/revoke      app: sign this device out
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

export interface NativeAuthorizeQuery {
  readonly response_type?: string | undefined;
  readonly client_id?: string | undefined;
  readonly redirect_uri?: string | undefined;
  readonly state?: string | undefined;
  readonly code_challenge?: string | undefined;
  readonly code_challenge_method?: string | undefined;
  readonly organization?: string | undefined;
}

export type NativeAuthorizeOutcome =
  | { readonly kind: 'invalid'; readonly reason: string }
  | { readonly kind: 'login'; readonly location: string }
  | { readonly kind: 'redirect'; readonly url: string };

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

const s256 = (verifier: string): string =>
  createHash('sha256').update(verifier, 'ascii').digest().toString('base64url');

@Injectable()
export class NativeSignInService {
  private readonly clients: readonly NativeClient[];

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly prisma: PrismaService,
    private readonly auth: AuthService,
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

  public async authorize(
    query: NativeAuthorizeQuery,
    sessionToken: string | undefined,
    requestPath: string,
    context: OidcRequestContext,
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

    const signIn = (): NativeAuthorizeOutcome => ({
      kind: 'login',
      location:
        `/api/auth/login?product=work${named === undefined ? '' : `&organisation=${encodeURIComponent(named)}`}` +
        `&returnTo=${encodeURIComponent(requestPath)}`,
    });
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

  /** Sign this device out: its session and every refresh token of it. Always a success. */
  public async revoke(body: Readonly<Record<string, unknown>>): Promise<void> {
    const text = (name: string): string | undefined =>
      typeof body[name] === 'string' ? (body[name] as string) : undefined;
    await this.auth
      .logout({ refreshToken: text('refresh_token'), accessToken: text('access_token') })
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
    if (signed.ok) await this.bind(signed.claims.sid, client);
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
    if (rotated.ok && !(await this.boundTo(rotated.claims.sid, client))) {
      await this.auth.logout({ refreshToken: rotated.refresh }).catch(() => undefined);
      return this.refuse(context, client, 'REFRESH_OTHER_CLIENT');
    }
    return this.answer(rotated, key, context, client);
  }

  private bindingKey(sessionId: string | undefined): string {
    return cacheKey('oidc', 'native-session', sha256Hex(sessionId ?? ''));
  }

  private async bind(sessionId: string | undefined, client: NativeClient): Promise<void> {
    if (sessionId === undefined) return;
    await this.security.cache.set(this.bindingKey(sessionId), client.clientId, {
      ttl: this.environment.MUNAXA_SESSION_ABSOLUTE_TIMEOUT,
    });
  }

  private async boundTo(sessionId: string | undefined, client: NativeClient): Promise<boolean> {
    if (sessionId === undefined) return false;
    return (await this.security.cache.get<string>(this.bindingKey(sessionId))) === client.clientId;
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
