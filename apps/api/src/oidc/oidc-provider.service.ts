import { Inject, Injectable } from '@nestjs/common';
import { createHash, createPublicKey, timingSafeEqual } from 'node:crypto';

import {
  oidcClientSecrets,
  parseOidcClients,
  servesManyOrganisations,
  type IdentityEnvironment,
  type OidcClient,
} from '@identity/config';
import { anonymousAuditEvent } from '@munaxa/audit';
import { secureToken, sha256Hex } from '@munaxa/crypto';
import {
  cacheKey,
  toCorrelationId,
  type SecurityEventName,
  type SessionId,
  type TenantId,
  type UserId,
} from '@munaxa/types';

import type { Logger } from 'pino';

import { resolvePrincipal, type Principal } from '../auth/principal.js';
import { PrismaService } from '../persistence/prisma.service.js';
import { safeReturnTo } from '../auth/auth.controller.js';
import { SsoService } from '../sso/sso.service.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';

/**
 * Identity as the OpenID Connect provider for other Munaxa products (ADR-0008).
 *
 * Authorization code flow only, for confidential clients configured on the deployment
 * (`IDENTITY_OIDC_CLIENTS`). What it guarantees, each tested in `oidc-provider.integration.test.ts`:
 *
 * - **Redirect URIs match exactly**, and an unknown client or an unregistered redirect URI is an
 *   error page here, never a redirect: that is the open-redirect every hand-rolled provider has.
 * - **Codes are single use, short-lived and bound** to the client, the redirect URI, the nonce and
 *   (when sent) a PKCE S256 challenge. Stored under `sha256(code)`, consumed with one `DEL`.
 * - **A client is bound to one organisation.** A session in another organisation gets
 *   `access_denied`, so a Docs tenant only ever receives its own organisation's people.
 * - **The person is re-checked when the code is redeemed**: the session must still be live and the
 *   account active, so a sign-out or a disablement between the two steps wins.
 * - **The id token cannot be used as an access token.** Its audience is the client id, which
 *   startup refuses to let equal any access-token audience, and it carries `typ: JWT` with an
 *   `auth_time`, `nonce` and no permissions.
 *
 * What it does not do: no implicit or hybrid flow, no refresh tokens, no userinfo endpoint, no
 * dynamic registration, no consent screen (every client is Munaxa's own product).
 */

export interface AuthorizeQuery {
  readonly response_type?: string | undefined;
  readonly client_id?: string | undefined;
  readonly redirect_uri?: string | undefined;
  readonly scope?: string | undefined;
  readonly state?: string | undefined;
  readonly nonce?: string | undefined;
  readonly code_challenge?: string | undefined;
  readonly code_challenge_method?: string | undefined;
  readonly prompt?: string | undefined;
  /** `mfa`: the client needs the person signed in with a second factor (ADR-0008, H-2). */
  readonly acr_values?: string | undefined;
  /** Set by this provider on the return path of a step-up, so a step-up is tried once, not looped. */
  readonly mfa_step?: string | undefined;
  /**
   * The organisation, for a multi-organisation client (organisation `*`). Optional there: without
   * it the person's own organisation is used, one this client serves (School without a school
   * code, owner 1 Dec 2026); see `organisationOfSession`.
   */
  readonly organization?: string | undefined;
  /**
   * With `sign_in=company`: the address the person typed in the app (Identity ADR-0014). With no
   * session the browser goes straight to that company's Microsoft or Google page.
   */
  readonly login_hint?: string | undefined;
  readonly sign_in?: string | undefined;
  /** Set by this provider on the way back from the company's page; ends a loop rather than repeat it. */
  readonly sso_returned?: string | undefined;
  readonly lang?: string | undefined;
}

/** The organisation a request acts in: its key (lower case, as stored) and identifier. */
export interface ServedOrganisation {
  readonly key: string;
  readonly tenantId: TenantId;
}

export type AuthorizeOutcome =
  /** Not a request this provider may answer with a redirect: show an error page. */
  | { readonly kind: 'invalid'; readonly reason: string }
  /**
   * No live session: sign in at Identity, then come back to this exact request. No organisation
   * when a multi-organisation client named none: the person signs in with their address alone.
   */
  | {
      readonly kind: 'login';
      readonly returnTo: string;
      readonly organisation: string | undefined;
    }
  /**
   * The client asked for a second factor and this session has none: set one up (not enrolled), or
   * sign in again, which asks for the code (enrolled). Either way back to `returnTo` afterwards.
   */
  | {
      readonly kind: 'step-up';
      readonly enrolled: boolean;
      readonly returnTo: string;
      readonly organisation: string;
    }
  /**
   * The session is the same person's, in another of their organisations (ADR-0010): they are
   * shown their organisations, choose this one with a click (never by a link alone, review R-5),
   * and come back to this exact request.
   */
  | {
      readonly kind: 'switch';
      readonly principal: Principal;
      readonly organisation: string;
      readonly returnTo: string;
    }
  /** Straight to the company's sign-in page; the controller sets the browser binding cookie. */
  | {
      readonly kind: 'company';
      readonly url: string;
      readonly binding: string;
      readonly ttlSeconds: number;
    }
  /** Back to the client, with a code or an OAuth error. */
  | { readonly kind: 'redirect'; readonly url: string };

const LOGIN_HINT = /^[^\s@<>"]{1,200}@[^\s@<>"]{1,200}$/;

export type TokenOutcome =
  | { readonly ok: true; readonly body: Readonly<Record<string, unknown>> }
  | { readonly ok: false; readonly status: 400 | 401 | 503; readonly error: string };

interface CodeRecord {
  readonly v: 1;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly tenantId: TenantId;
  readonly userId: UserId;
  readonly sessionId: SessionId;
  readonly nonce: string;
  readonly codeChallenge?: string;
  readonly email: string;
  /** Absent on a code minted before this field existed: read as unchecked. */
  readonly emailVerified?: boolean;
  readonly amr: readonly string[];
  readonly mfa: boolean;
  readonly authTime: number;
  readonly organisation: string;
  readonly expiresAt: number;
}

/** What an id token says about the person, whichever flow produced it. */
export interface IdTokenClaims {
  readonly userId: UserId;
  readonly tenantId: TenantId;
  /** The organisation key, lower case. */
  readonly organisation: string;
  readonly nonce: string;
  /** Seconds since the epoch. */
  readonly authTime: number;
  readonly amr: readonly string[];
  readonly mfa: boolean;
  readonly email: string;
  readonly emailVerified: boolean;
}

export interface OidcRequestContext {
  /** The origin the browser reached Identity on (company sign-in's callback is under it). */
  readonly origin?: string | undefined;
  readonly ipAddress?: string | undefined;
  readonly userAgent?: string | undefined;
  readonly correlationId: string;
}

/** Sensible bounds on what a client sends; anything else is malformed, not merely unusual. */
const OPAQUE = /^[\x21-\x7e]{8,512}$/;
const PKCE_CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const PKCE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const CODE = /^[A-Za-z0-9_-]{20,128}$/;

const digest = (value: string): Buffer => createHash('sha256').update(value, 'utf8').digest();
const sameSecret = (a: string, b: string): boolean => timingSafeEqual(digest(a), digest(b));
const base64url = (value: string | Buffer): string => Buffer.from(value).toString('base64url');

@Injectable()
export class OidcProviderService {
  private readonly clients: readonly OidcClient[];

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly prisma: PrismaService,
    private readonly sso: SsoService,
  ) {
    // Startup has already refused a configuration with problems (`oidcProviderIssues`).
    this.clients = parseOidcClients(
      environment.IDENTITY_OIDC_CLIENTS,
      oidcClientSecrets(environment),
    ).clients;
  }

  public get enabled(): boolean {
    return this.environment.IDENTITY_OIDC_PROVIDER === 'enabled';
  }

  public get issuer(): string {
    return this.environment.MUNAXA_TOKEN_ISSUER;
  }

  private endpoint(path: string): string {
    return `${this.issuer.replace(/\/+$/, '')}/api/auth/oidc/${path}`;
  }

  public discovery(): Readonly<Record<string, unknown>> {
    return {
      issuer: this.issuer,
      authorization_endpoint: this.endpoint('authorize'),
      token_endpoint: this.endpoint('token'),
      jwks_uri: this.endpoint('jwks'),
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: ['authorization_code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['ES256'],
      scopes_supported: ['openid', 'email', 'profile'],
      acr_values_supported: ['mfa'],
      token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
      code_challenge_methods_supported: ['S256'],
      claims_supported: [
        'iss',
        'sub',
        'aud',
        'exp',
        'iat',
        'auth_time',
        'nonce',
        'amr',
        'email',
        'email_verified',
        'tid',
        'org',
      ],
      authorization_response_iss_parameter_supported: true,
    };
  }

  public jwks(): { readonly keys: readonly Readonly<Record<string, unknown>>[] } {
    const jwk = createPublicKey(this.security.signing.publicKeyPem).export({ format: 'jwk' });
    return {
      keys: [{ ...jwk, kid: this.security.signing.kid, alg: 'ES256', use: 'sig' }],
    };
  }

  // -----------------------------------------------------------------------------------------------
  // Authorize
  // -----------------------------------------------------------------------------------------------

  /**
   * The app asked for company sign-in with the address the person typed in it (ADR-0014): the
   * browser goes straight to their company's Microsoft or Google page with that address, and comes
   * back to this request signed in. A company that does not use Microsoft or Google sign-in with
   * Munaxa goes back to the client, which says so; so does a second return still signed out.
   */
  private async companySignIn(
    email: string,
    query: AuthorizeQuery,
    requestPath: string,
    context: OidcRequestContext,
    clientId: string,
    back: (params: Record<string, string>) => AuthorizeOutcome,
  ): Promise<AuthorizeOutcome> {
    if (query.sso_returned !== undefined) {
      return back({ error: 'access_denied', error_description: 'company_sign_in_failed' });
    }
    const started = await this.sso.start({
      email,
      returnTo: safeReturnTo(`${withoutParameter(requestPath, 'sso_returned')}&sso_returned=1`),
      language: query.lang === 'ar' ? 'ar' : 'en',
      context: {
        origin: context.origin ?? '',
        correlationId: context.correlationId,
        ...(context.userAgent === undefined ? {} : { userAgent: context.userAgent }),
        ...(context.ipAddress === undefined ? {} : { ipAddress: context.ipAddress }),
      },
    });
    switch (started.kind) {
      case 'redirect':
        this.log('info', 'oidc.authorize.company', context, { client: clientId });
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
  }

  public async authorize(
    query: AuthorizeQuery,
    sessionToken: string | undefined,
    requestPath: string,
    context: OidcRequestContext,
  ): Promise<AuthorizeOutcome> {
    const client = this.clients.find((candidate) => candidate.clientId === query.client_id);
    if (client === undefined) return { kind: 'invalid', reason: 'UNKNOWN_CLIENT' };
    const redirectUri = query.redirect_uri;
    if (redirectUri === undefined || !client.redirectUris.includes(redirectUri)) {
      return { kind: 'invalid', reason: 'REDIRECT_URI_NOT_REGISTERED' };
    }
    const state = query.state;
    const back = (params: Record<string, string>): AuthorizeOutcome => {
      const url = new URL(redirectUri);
      for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);
      if (state !== undefined && OPAQUE.test(state)) url.searchParams.set('state', state);
      url.searchParams.set('iss', this.issuer);
      return { kind: 'redirect', url: url.toString() };
    };

    if (state === undefined || !OPAQUE.test(state)) {
      return back({ error: 'invalid_request', error_description: 'state is required' });
    }
    if (query.response_type !== 'code') return back({ error: 'unsupported_response_type' });
    if (!(query.scope ?? '').split(' ').includes('openid')) return back({ error: 'invalid_scope' });
    if (query.nonce === undefined || !OPAQUE.test(query.nonce)) {
      return back({ error: 'invalid_request', error_description: 'nonce is required' });
    }
    if (query.code_challenge !== undefined || query.code_challenge_method !== undefined) {
      if (
        query.code_challenge_method !== 'S256' ||
        !PKCE_CHALLENGE.test(query.code_challenge ?? '')
      ) {
        return back({ error: 'invalid_request', error_description: 'PKCE must be S256' });
      }
    }

    // Which organisation this request is for: the client's own, or (organisation `*`) the one it
    // names, which must be one this client serves (walkthrough H-1). A multi-organisation client
    // that names none gets the person's own organisation once they are signed in, below.
    const choosing = servesManyOrganisations(client) && query.organization === undefined;
    let served: ServedOrganisation | undefined;
    if (!choosing) {
      served = await this.organisationFor(client, query.organization);
      if (served === undefined) {
        this.log('warn', 'oidc.authorize.organisation_not_served', context, {
          client: client.clientId,
        });
        return back({ error: 'invalid_request', error_description: 'unknown organization' });
      }
    }

    const hint = query.login_hint?.trim();
    const typedHint = hint !== undefined && LOGIN_HINT.test(hint) ? hint : undefined;
    const company = query.sign_in === 'company';
    if (company && typedHint === undefined) {
      return back({ error: 'invalid_request', error_description: 'login_hint is required' });
    }

    const resolved = await resolvePrincipal(this.security, sessionToken);
    if (!resolved.ok) {
      if (query.prompt === 'none') return back({ error: 'login_required' });
      if (company && typedHint !== undefined) {
        return this.companySignIn(typedHint, query, requestPath, context, client.clientId, back);
      }
      return { kind: 'login', returnTo: requestPath, organisation: served?.key };
    }
    const principal = resolved.principal;

    if (served === undefined) {
      const found = await this.organisationOfSession(client, principal);
      if (found.kind === 'none') {
        // Signed in, but to no organisation this client serves, and a member of none: the same
        // answer a client bound to one organisation gets for a person from another.
        this.log('warn', 'oidc.authorize.organisation_mismatch', context, {
          client: client.clientId,
        });
        await this.audit(
          principal.tenantId,
          context,
          'auth.login.failed',
          'failure',
          principal.userId,
          { method: 'oidc-provider', client: client.clientId, reason: 'ORGANISATION_MISMATCH' },
        );
        return back({ error: 'access_denied' });
      }
      if (found.kind === 'elsewhere') {
        // A member of one or more organisations this client serves, signed in to another: the
        // switcher, and a click (review R-5), exactly as when the client names the organisation.
        if (query.prompt === 'none') return back({ error: 'login_required' });
        this.log('info', 'oidc.authorize.organisation_switch', context, {
          client: client.clientId,
        });
        return {
          kind: 'switch',
          principal,
          organisation: found.organisation,
          returnTo: requestPath,
        };
      }
      served = found.served;
    }

    const tenantId = served.tenantId;
    if (tenantId !== principal.tenantId) {
      // The same person, signed in to another of their organisations: offer the switch, then
      // answer this request as that organisation (ADR-0010). Never under prompt=none.
      const member = (
        await this.security.homes.memberships(principal.tenantId, principal.userId)
      ).some((membership) => membership.tenantId === tenantId && membership.status === 'active');
      if (member) {
        if (query.prompt === 'none') return back({ error: 'login_required' });
        this.log('info', 'oidc.authorize.organisation_switch', context, {
          client: client.clientId,
        });
        return { kind: 'switch', principal, organisation: served.key, returnTo: requestPath };
      }
      this.log('warn', 'oidc.authorize.organisation_mismatch', context, {
        client: client.clientId,
      });
      await this.audit(
        principal.tenantId,
        context,
        'auth.login.failed',
        'failure',
        principal.userId,
        {
          method: 'oidc-provider',
          client: client.clientId,
          reason: 'ORGANISATION_MISMATCH',
        },
      );
      return back({ error: 'access_denied' });
    }
    const account = await this.security.directory.findById(principal.tenantId, principal.userId);
    if (account === undefined || account.status !== 'active')
      return back({ error: 'access_denied' });

    // A client that needs a second factor (School's privileged roles) says so with acr_values=mfa.
    // Without this, a person who signed in with a password only, then turned two-step verification
    // on, kept getting the same password-only session and the same refusal (walkthrough H-2).
    const wantsMfa = (query.acr_values ?? '').split(' ').includes('mfa');
    if (wantsMfa && principal.claims.mfa !== true) {
      if (query.prompt === 'none') return back({ error: 'interaction_required' });
      const enrolled = await this.mfaEnrolled(principal.tenantId, principal.userId);
      if (enrolled && query.mfa_step !== undefined) {
        // Signed in again and still no second factor (a company sign-in whose own MFA is trusted
        // but was not used, say): tell the client rather than send the person round again.
        this.log('warn', 'oidc.authorize.mfa_unavailable', context, { client: client.clientId });
        return back({ error: 'access_denied', error_description: 'mfa_required' });
      }
      this.log('info', 'oidc.authorize.step_up', context, {
        client: client.clientId,
        enrolled,
      });
      if (!enrolled) {
        // Setting a factor up from a session needs a recent sign-in (`MfaFlowService`): an older
        // session signs in again first, and comes back here fresh.
        const recent = await this.security.reauthentication.isRecent(
          principal.tenantId,
          principal.sessionId,
          principal.session.createdAt,
        );
        if (!recent) {
          return { kind: 'login', returnTo: requestPath, organisation: served.key };
        }
        return {
          kind: 'step-up',
          enrolled,
          returnTo: requestPath,
          organisation: served.key,
        };
      }
      const returnTo = `${requestPath}${requestPath.includes('?') ? '&' : '?'}mfa_step=1`;
      return { kind: 'step-up', enrolled, returnTo, organisation: served.key };
    }

    const code = secureToken(32);
    const now = Date.now();
    const record: CodeRecord = {
      v: 1,
      clientId: client.clientId,
      redirectUri,
      tenantId: principal.tenantId,
      userId: principal.userId,
      sessionId: principal.sessionId,
      nonce: query.nonce,
      ...(query.code_challenge === undefined ? {} : { codeChallenge: query.code_challenge }),
      email: account.identifier.trim().toLowerCase(),
      emailVerified: await this.emailVerified(principal.tenantId, principal.userId),
      amr: [...(principal.claims.amr ?? ['password'])],
      mfa: principal.claims.mfa === true,
      authTime: Math.floor(principal.session.createdAt / 1_000),
      organisation: served.key,
      expiresAt: now + this.environment.IDENTITY_OIDC_CODE_TTL,
    };
    await this.security.cache.set(this.key(code), record, {
      ttl: this.environment.IDENTITY_OIDC_CODE_TTL,
    });
    return back({ code });
  }

  /**
   * The organisation a request from this client acts in, or `undefined` when it may not act in the
   * one named. A client bound to one organisation acts only in that one (a different name is
   * refused, the same one in any letter case is fine). A multi-organisation client acts only in an
   * organisation it serves (`identity_oidc_client_organisation`), read now, so a school added a
   * moment ago works without a restart. Either way the organisation must be active.
   */
  public async organisationFor(
    client: OidcClient,
    requested: string | undefined,
  ): Promise<ServedOrganisation | undefined> {
    const named = requested?.trim().toLowerCase();
    if (named !== undefined && (named === '' || named.length > 128)) return undefined;
    if (!servesManyOrganisations(client)) {
      const own = client.organisation.trim().toLowerCase();
      if (named !== undefined && named !== own) return undefined;
      const tenantId = await this.security.tenants.idForKey(own);
      return tenantId === undefined ? undefined : { key: own, tenantId };
    }
    if (named === undefined) return undefined;
    const tenantId = await this.security.tenants.idForKey(named);
    if (tenantId === undefined) return undefined;
    const grant = await this.prisma.identityOidcClientOrganisation.findUnique({
      where: { clientId_tenantId: { clientId: client.clientId, tenantId } },
      select: { tenantId: true },
    });
    return grant === null ? undefined : { key: named, tenantId };
  }

  /**
   * For a multi-organisation client that named no organisation: the session's own organisation
   * when this client serves it (`current`); otherwise whether the person belongs to one it does
   * (`elsewhere`, the first by name) or to none (`none`). Only the signed-in person's own
   * memberships are read (`identity_person_memberships`, ADR-0010), each active one checked
   * against this client's grants now, so nothing here says who else belongs anywhere.
   */
  private async organisationOfSession(
    client: OidcClient,
    principal: Principal,
  ): Promise<
    | { readonly kind: 'current'; readonly served: ServedOrganisation }
    | { readonly kind: 'elsewhere'; readonly organisation: string }
    | { readonly kind: 'none' }
  > {
    const memberships = (
      await this.security.homes.memberships(principal.tenantId, principal.userId)
    ).filter((membership) => membership.status === 'active');
    if (memberships.length === 0) return { kind: 'none' };
    const grants = await this.prisma.identityOidcClientOrganisation.findMany({
      where: {
        clientId: client.clientId,
        tenantId: { in: memberships.map((membership) => membership.tenantId) },
      },
      select: { tenantId: true },
    });
    const granted = new Set<string>(grants.map((grant) => grant.tenantId));
    const servedHere = memberships.filter((membership) => granted.has(membership.tenantId));
    const current = servedHere.find((membership) => membership.tenantId === principal.tenantId);
    if (current !== undefined) {
      return {
        kind: 'current',
        served: { key: current.organisationKey.toLowerCase(), tenantId: current.tenantId },
      };
    }
    const first = servedHere[0];
    return first === undefined
      ? { kind: 'none' }
      : { kind: 'elsewhere', organisation: first.organisationKey.toLowerCase() };
  }

  /** The other configured clients bound to this organisation key (any letter case). */
  public configuredClientsOf(key: string, except: string): readonly OidcClient[] {
    return this.clients.filter(
      (other) =>
        other.clientId !== except &&
        !servesManyOrganisations(other) &&
        other.organisation.trim().toLowerCase() === key.trim().toLowerCase(),
    );
  }

  /**
   * Authenticate a configured client by its id and secret (`client_secret_basic` or
   * `client_secret_post`). Shared by the token endpoint and the account invitation endpoint, so
   * both refuse exactly the same requests.
   */
  public authenticateClient(
    body: Readonly<Record<string, unknown>>,
    authorization: string | undefined,
    context: OidcRequestContext,
  ):
    | { readonly ok: true; readonly client: OidcClient }
    | { readonly ok: false; readonly status: 400 | 401; readonly error: string } {
    const field = (name: string): string | undefined =>
      typeof body[name] === 'string' ? (body[name] as string) : undefined;

    // client_secret_basic or client_secret_post, never both, never neither.
    let clientId = field('client_id');
    let secret = field('client_secret');
    if (authorization !== undefined && authorization.startsWith('Basic ')) {
      if (secret !== undefined) return { ok: false, status: 400, error: 'invalid_request' };
      const decoded = Buffer.from(authorization.slice(6), 'base64').toString('utf8');
      const at = decoded.indexOf(':');
      if (at < 0) return { ok: false, status: 401, error: 'invalid_client' };
      // RFC 6749 §2.3.1: both halves are form-urlencoded, so `+` is a space. A malformed escape is
      // an unauthenticated client, not a server error.
      const formDecode = (value: string): string | undefined => {
        try {
          return decodeURIComponent(value.replace(/\+/g, ' '));
        } catch {
          return undefined;
        }
      };
      const basicId = formDecode(decoded.slice(0, at));
      const basicSecret = formDecode(decoded.slice(at + 1));
      if (basicId === undefined || basicSecret === undefined) {
        return { ok: false, status: 401, error: 'invalid_client' };
      }
      if (clientId !== undefined && clientId !== basicId) {
        return { ok: false, status: 400, error: 'invalid_request' };
      }
      clientId = basicId;
      secret = basicSecret;
    }
    const client = this.clients.find((candidate) => candidate.clientId === clientId);
    if (client === undefined || secret === undefined || !sameSecret(secret, client.secret)) {
      this.log('warn', 'oidc.token.client_refused', context, {});
      return { ok: false, status: 401, error: 'invalid_client' };
    }
    return { ok: true, client };
  }

  // -----------------------------------------------------------------------------------------------
  // Token
  // -----------------------------------------------------------------------------------------------

  public async token(
    body: Readonly<Record<string, unknown>>,
    authorization: string | undefined,
    context: OidcRequestContext,
  ): Promise<TokenOutcome> {
    const field = (name: string): string | undefined =>
      typeof body[name] === 'string' ? (body[name] as string) : undefined;

    // Client authentication first, and for every grant.
    const authenticated = this.authenticateClient(body, authorization, context);
    if (!authenticated.ok) return authenticated;
    const client = authenticated.client;

    if (field('grant_type') !== 'authorization_code') {
      return { ok: false, status: 400, error: 'unsupported_grant_type' };
    }
    const code = field('code');
    if (code === undefined || !CODE.test(code))
      return { ok: false, status: 400, error: 'invalid_grant' };

    // Consumed before anything is compared: a code presented wrongly is spent, not retried.
    const key = this.key(code);
    const record = await this.security.cache.get<CodeRecord>(key);
    if (record?.v !== 1 || !(await this.security.cache.delete(key))) {
      return this.refuse(context, client.clientId, 'CODE_UNKNOWN');
    }
    if (Date.now() >= record.expiresAt)
      return this.refuse(context, client.clientId, 'CODE_EXPIRED');
    if (record.clientId !== client.clientId) {
      return this.refuse(context, client.clientId, 'CODE_OTHER_CLIENT');
    }
    if (field('redirect_uri') !== record.redirectUri) {
      return this.refuse(context, client.clientId, 'REDIRECT_URI_MISMATCH');
    }
    if (record.codeChallenge !== undefined) {
      const verifier = field('code_verifier');
      if (
        verifier === undefined ||
        !PKCE_VERIFIER.test(verifier) ||
        base64url(digest(verifier)) !== record.codeChallenge
      ) {
        return this.refuse(context, client.clientId, 'PKCE_MISMATCH');
      }
    } else if (field('code_verifier') !== undefined) {
      return this.refuse(context, client.clientId, 'PKCE_UNEXPECTED');
    }

    // The person again, now: a sign-out or a disablement since the code was issued wins.
    const account = await this.security.directory.findById(record.tenantId, record.userId);
    if (account === undefined || account.status !== 'active') {
      return this.refuse(context, client.clientId, 'ACCOUNT_NOT_ACTIVE');
    }
    const session = await this.security.sessions.validate(record.tenantId, record.sessionId, {
      tokenVersion: account.tokenVersion,
    });
    if (!session.valid || session.session.userId !== record.userId) {
      return this.refuse(context, client.clientId, 'SESSION_ENDED');
    }

    const idToken = this.idToken(client, {
      userId: record.userId,
      tenantId: record.tenantId,
      organisation: record.organisation,
      nonce: record.nonce,
      authTime: record.authTime,
      amr: record.amr,
      mfa: record.mfa,
      email: record.email,
      emailVerified: record.emailVerified === true,
    });
    await this.audit(record.tenantId, context, 'auth.token.issued', 'success', record.userId, {
      kind: 'oidc-id-token',
      client: client.clientId,
    });
    return {
      ok: true,
      body: {
        // RFC 6749 requires an access token in this response. This one is accepted nowhere: there
        // is no userinfo endpoint and no API takes it. The id token is the whole answer.
        access_token: secureToken(32),
        token_type: 'Bearer',
        expires_in: 60,
        id_token: idToken,
        scope: 'openid email profile',
      },
    };
  }

  /**
   * The id token for a client: its audience is the client id (never an access-token audience, as
   * startup ensures), with no permissions. Shared by the code flow and the native sign-in exchange
   * (ADR-0013), so both say the same things the same way.
   */
  public idToken(client: OidcClient, claims: IdTokenClaims): string {
    const now = Math.floor(Date.now() / 1_000);
    return this.sign({
      iss: this.issuer,
      sub: claims.userId,
      aud: client.clientId,
      exp: now + Math.floor(this.environment.IDENTITY_OIDC_ID_TOKEN_TTL / 1_000),
      iat: now,
      nbf: now,
      auth_time: claims.authTime,
      nonce: claims.nonce,
      amr: claims.amr,
      ...(claims.mfa ? { acr: 'mfa' } : {}),
      // A login with no email address (ADR-0015) has no address to give: its placeholder
      // identifier is never an `email` claim, and the product finds it by `sub` alone.
      ...(claims.email.includes('@') ? { email: claims.email } : {}),
      // The truth, not a promise: Docs and School find their user by this address, and only
      // trust it when it is checked (review L-2 of identity#33).
      email_verified: claims.email.includes('@') && claims.emailVerified,
      tid: claims.tenantId,
      org: claims.organisation,
    });
  }

  private sign(payload: Readonly<Record<string, unknown>>): string {
    const header = base64url(
      JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: this.security.signing.kid }),
    );
    const body = base64url(JSON.stringify(payload));
    const signature = this.security.signing.signer.sign(`${header}.${body}`);
    return `${header}.${body}.${signature.value}`;
  }

  /**
   * Whether this account's address is known to belong to the person. A federated account is bound
   * to its company directory by the address that directory verified (`SsoService.bind` matches the
   * verified email before it records the subject), so a bound one is checked. A local account is
   * checked once a recovery link sent to it was used, or a Munaxa operator recorded that they
   * confirmed it (`account-email-verified`).
   */
  /** The person's factor: a linked membership's is its home's (ADR-0010, the directory's projection). */
  private async mfaEnrolled(tenantId: TenantId, userId: UserId): Promise<boolean> {
    return (await this.security.directory.findById(tenantId, userId))?.mfaEnrolled === true;
  }

  public async emailVerified(tenantId: TenantId, userId: UserId): Promise<boolean> {
    const row = await this.prisma.withTenant(tenantId, (tx) =>
      tx.identityAccount.findFirst({
        where: { tenantId, id: userId },
        select: { identitySource: true, externalId: true, emailVerifiedAt: true },
      }),
    );
    if (row === null) return false;
    if (row.emailVerifiedAt !== null) return true;
    return row.identitySource === 'federated' && row.externalId !== null;
  }

  private key(code: string): string {
    return cacheKey('oidc', 'code', sha256Hex(code));
  }

  private async refuse(
    context: OidcRequestContext,
    clientId: string,
    reason: string,
  ): Promise<TokenOutcome> {
    this.log('warn', 'oidc.token.refused', context, { client: clientId, reason });
    return { ok: false, status: 400, error: 'invalid_grant' };
  }

  private async audit(
    tenantId: TenantId,
    context: OidcRequestContext,
    name: SecurityEventName,
    outcome: 'success' | 'failure',
    userId: UserId,
    payload: Readonly<Record<string, unknown>>,
  ): Promise<void> {
    await this.security.audit
      .write(
        anonymousAuditEvent(tenantId, toCorrelationId(context.correlationId), {
          name,
          outcome,
          actor: { kind: 'user' as const, id: userId },
          payload,
          ...(context.ipAddress === undefined && context.userAgent === undefined
            ? {}
            : {
                source: {
                  ...(context.ipAddress === undefined ? {} : { ipAddress: context.ipAddress }),
                  ...(context.userAgent === undefined ? {} : { userAgent: context.userAgent }),
                },
              }),
        }),
      )
      .catch((error: unknown) => {
        process.stderr.write(`[identity] oidc audit write failed: ${String(error)}\n`);
      });
  }

  /** Structured, and never a code, a secret, a token or an address. */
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
