import { Inject, Injectable } from '@nestjs/common';

import { parseNativeClients, type IdentityEnvironment, type NativeClient } from '@identity/config';
import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId, type SessionId, type TenantId, type UserId } from '@munaxa/types';
import type { Logger } from 'pino';

import { resolvePrincipal } from '../auth/principal.js';
import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import { nativeSessionKey } from './native-sign-in.service.js';
import {
  OidcProviderService,
  type OidcRequestContext,
  type TokenOutcome,
} from './oidc-provider.service.js';

/** RFC 8693 names. */
export const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const ID_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id_token';

const OPAQUE = /^[\x21-\x7e]{8,512}$/;
/** An access token is a compact JWS; anything longer than this is not one Identity signed. */
const SUBJECT_TOKEN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const SUBJECT_TOKEN_MAX = 8_192;

/**
 * A native app's sign-in, exchanged once for an id token by the product it belongs to (ADR-0013,
 * RFC 8693 token exchange at `POST /api/auth/oidc/token`).
 *
 * **Why.** Some products keep their own session after Identity signs a person in: School issues its
 * own tokens at its OIDC callback, and its API accepts nothing else. When the School app signs in
 * on its own screen (ADR-0012) it holds Identity's native tokens, which School's API cannot use.
 * School's server presents the app's access token here, with its own client credentials, and gets
 * the same id token its browser callback gets; then School opens its session exactly as it does
 * after the browser flow.
 *
 * **What it requires, all of it:**
 *
 * - The caller is a configured confidential client, authenticated with its secret (the same check
 *   as the code flow). A product's server, never an app.
 * - The access token resolves to a live session of an active account (`resolvePrincipal`, the one
 *   gate every authenticated route uses).
 * - That session is a **native** session, bound to a native client (S2-10) that lists this caller
 *   among its exchange clients (`IDENTITY_NATIVE_CLIENTS`, third part). A browser session's token,
 *   or the Work app's, is refused: a product cannot turn a token it was merely shown into a sign-in
 *   of its own.
 * - The session's organisation is one this client serves (`organisationFor`, as the code flow).
 * - The session itself was created within the step-up window (`MFA_REAUTH_WINDOW`): what is
 *   exchanged is a sign-in that just happened. A later reauthentication of an older session does
 *   not count (its `auth_time` would be the old sign-in).
 * - **Once.** The session's native binding is deleted before anything is issued (one `DEL`, as a
 *   code is consumed), and the session itself is then ended. A second exchange of the same token,
 *   or of a token from the same session, is refused; so is a refresh of it. The app keeps the
 *   product's session only.
 *
 * Every refusal is `invalid_grant`, whatever failed. Once the token is known to be this client's
 * app's sign-in, a refusal (wrong organisation, inactive account, too old) also ends that session
 * here, so it does not outlive the attempt if the app never gets to revoke it, and is audited. The answer is an id token (RFC 8693
 * `issued_token_type` id_token, `token_type` N_A) carrying the caller's `nonce`, signed like the
 * code flow's and verified the same way by the caller.
 */
@Injectable()
export class NativeExchangeService {
  private readonly clients: readonly NativeClient[];

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly prisma: PrismaService,
    private readonly oidc: OidcProviderService,
  ) {
    // Startup has already refused a configuration with problems (`nativeClientIssues`).
    this.clients = parseNativeClients(
      environment.IDENTITY_NATIVE_CLIENTS,
      environment.MUNAXA_ENV === 'production',
    ).clients;
  }

  /** On only with native sign-in, and only when some native client names an exchange client. */
  public get enabled(): boolean {
    return (
      this.environment.IDENTITY_NATIVE_SIGN_IN === 'enabled' &&
      this.clients.some((client) => client.exchangeClients.length > 0)
    );
  }

  public async exchange(
    body: Readonly<Record<string, unknown>>,
    authorization: string | undefined,
    context: OidcRequestContext,
  ): Promise<TokenOutcome> {
    const field = (name: string): string | undefined =>
      typeof body[name] === 'string' ? (body[name] as string) : undefined;

    // Client authentication first, as for every grant.
    const authenticated = this.oidc.authenticateClient(body, authorization, context);
    if (!authenticated.ok) return authenticated;
    const client = authenticated.client;
    if (!this.enabled) return { ok: false, status: 400, error: 'unsupported_grant_type' };

    const subjectToken = field('subject_token');
    const nonce = field('nonce');
    const requested = field('requested_token_type');
    if (
      field('subject_token_type') !== ACCESS_TOKEN_TYPE ||
      (requested !== undefined && requested !== ID_TOKEN_TYPE) ||
      subjectToken === undefined ||
      subjectToken.length > SUBJECT_TOKEN_MAX ||
      !SUBJECT_TOKEN.test(subjectToken) ||
      nonce === undefined ||
      !OPAQUE.test(nonce) ||
      // Nothing this grant does not define: an actor or a resource would be a promise not kept.
      ['actor_token', 'actor_token_type', 'resource', 'audience', 'scope'].some(
        (name) => body[name] !== undefined,
      )
    ) {
      return { ok: false, status: 400, error: 'invalid_request' };
    }

    let resolved;
    try {
      resolved = await resolvePrincipal(this.security, subjectToken);
    } catch {
      return { ok: false, status: 503, error: 'temporarily_unavailable' };
    }
    if (!resolved.ok) return this.refuse(context, client.clientId, 'TOKEN_INACTIVE');
    const principal = resolved.principal;

    const bindingKey = nativeSessionKey(principal.sessionId);
    const boundTo = await this.security.cache.get<string>(bindingKey);
    const native = this.clients.find((candidate) => candidate.clientId === boundTo);
    if (native === undefined) return this.refuse(context, client.clientId, 'NOT_NATIVE');
    if (!native.exchangeClients.includes(client.clientId)) {
      return this.refuse(context, client.clientId, 'NOT_THIS_CLIENTS_APP');
    }

    // From here the token is this client's app's sign-in: a refusal ends it and is audited.
    const refuseSignIn = async (reason: string): Promise<TokenOutcome> => {
      if (await this.security.cache.delete(bindingKey)) {
        await this.endSession(principal.tenantId, principal.userId, principal.sessionId).catch(() =>
          this.log('warn', 'native.exchange.session_not_ended', context, { reason }),
        );
      }
      await this.audit(
        principal.tenantId,
        principal.userId,
        context,
        client.clientId,
        native,
        reason,
      );
      return this.refuse(context, client.clientId, reason);
    };

    const tenant = await this.prisma.identityTenant.findUnique({
      where: { id: principal.tenantId },
      select: { key: true },
    });
    const served =
      tenant === null ? undefined : await this.oidc.organisationFor(client, tenant.key);
    if (served === undefined || served.tenantId !== principal.tenantId) {
      return refuseSignIn('ORGANISATION_NOT_SERVED');
    }
    const account = await this.security.directory.findById(principal.tenantId, principal.userId);
    if (account === undefined || account.status !== 'active') {
      return refuseSignIn('ACCOUNT_NOT_ACTIVE');
    }

    // A sign-in, not a standing session: the app exchanges right after signing in, so a session
    // created before the step-up window (a refresh token kept for weeks) is not a sign-in to hand
    // on, even if it reauthenticated since.
    if (Date.now() - principal.session.createdAt >= this.security.reauthentication.windowMs) {
      return refuseSignIn('NOT_RECENT');
    }

    // Once: whoever deletes the binding exchanges; a concurrent second request finds nothing.
    if (!(await this.security.cache.delete(bindingKey))) {
      return this.refuse(context, client.clientId, 'ALREADY_EXCHANGED');
    }
    // The app keeps the product's session only. Ending this one also ends its refresh tokens, so
    // the Identity tokens the app held are worthless from here on.
    const ended = await this.endSession(
      principal.tenantId,
      principal.userId,
      principal.sessionId,
    ).then(
      () => true,
      () => false,
    );
    if (!ended) {
      this.log('warn', 'native.exchange.session_not_ended', context, { client: client.clientId });
      return { ok: false, status: 503, error: 'temporarily_unavailable' };
    }

    const idToken = this.oidc.idToken(client, {
      userId: principal.userId,
      tenantId: principal.tenantId,
      organisation: served.key,
      nonce,
      authTime: Math.floor(principal.session.createdAt / 1_000),
      amr: [...(principal.claims.amr ?? ['password'])],
      mfa: principal.claims.mfa === true,
      email: account.identifier.trim().toLowerCase(),
      emailVerified: await this.oidc.emailVerified(principal.tenantId, principal.userId),
    });
    await this.audit(principal.tenantId, principal.userId, context, client.clientId, native, null);
    return {
      ok: true,
      body: {
        // RFC 8693 §2.2.1: the issued token is `access_token`, its type says what it is.
        access_token: idToken,
        issued_token_type: ID_TOKEN_TYPE,
        token_type: 'N_A',
        expires_in: Math.floor(this.environment.IDENTITY_OIDC_ID_TOKEN_TTL / 1_000),
        id_token: idToken,
      },
    };
  }

  private refuse(context: OidcRequestContext, clientId: string, reason: string): TokenOutcome {
    this.log('warn', 'native.exchange.refused', context, { client: clientId, reason });
    return { ok: false, status: 400, error: 'invalid_grant' };
  }

  private endSession(tenantId: TenantId, userId: string, sessionId: string): Promise<void> {
    return this.security.revocation
      .revokeSession(tenantId, userId as UserId, sessionId as SessionId, 'logout')
      .then(() => undefined);
  }

  /** `refused` is the reason a known sign-in was refused, or null when it was exchanged. */
  private async audit(
    tenantId: TenantId,
    userId: UserId,
    context: OidcRequestContext,
    clientId: string,
    native: NativeClient,
    refused: string | null,
  ): Promise<void> {
    await this.security.audit
      .write(
        anonymousAuditEvent(tenantId, toCorrelationId(context.correlationId), {
          name: refused === null ? 'auth.token.issued' : 'auth.login.failed',
          outcome: refused === null ? 'success' : 'failure',
          actor: { kind: 'user', id: userId },
          payload: {
            kind: 'native-exchange',
            client: clientId,
            app: native.clientId,
            ...(refused === null ? {} : { reason: refused }),
          },
        }),
      )
      .catch((error: unknown) => {
        process.stderr.write(`[identity] native exchange audit write failed: ${String(error)}\n`);
      });
  }

  /** Structured, and never a token, a nonce or an address. */
  private log(
    level: 'info' | 'warn',
    event: string,
    context: OidcRequestContext,
    fields: Readonly<Record<string, unknown>>,
  ): void {
    this.logger[level]({ event, correlationId: context.correlationId, ...fields }, event);
  }
}
