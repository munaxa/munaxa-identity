import { Inject, Injectable, type NestMiddleware } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import { securityPipeline } from '@munaxa/security';
import {
  ROOT_TENANT_ID,
  emptyResponse,
  toCorrelationId,
  type PlatformRequest,
} from '@munaxa/types';
import type { NextFunction, Request, Response } from 'express';
import { randomUUID } from 'node:crypto';

import { ENVIRONMENT, SECURITY_STACK } from '../tokens.js';
import { MFA_CHALLENGE_COOKIE, SESSION_COOKIE } from '../auth/cookies.js';
import {
  INTROSPECTION_PATH,
  isIntrospection,
  normalisedPath,
} from '../auth/token-introspection.js';
import {
  canonicalRoute,
  credentialSubject,
  identifierSubject,
  isLogin,
  isMfa,
  isRefusedNativeForm,
  NATIVE_ACCOUNT_PREFIX,
  NATIVE_PASSKEY_ROUTES,
  NATIVE_RESET_ROUTES,
  typedOrganisation,
  type AuthEdgeDecision,
} from './auth-edge-limits.js';
import type { SecurityStack } from '../platform/security.js';
import type { IdentityEnvironment } from '@identity/config';

/**
 * The secure edge, in front of every authentication route.
 *
 * The order is Platform's and is fixed there rather than left to each product's framework
 * registration: headers first so they survive a later rejection, path inspection before anything
 * parses a body, rate limiting *before* authentication because the login endpoint is what gets
 * attacked and authentication is expensive by design, then origin checking, then advisory threat
 * scanning.
 *
 * Origin checking is the CSRF defence here rather than a double-submit token, and the choice is
 * deliberate. A `__Host-` cookie cannot be set or overwritten by a subdomain, `SameSite=Lax`
 * already withholds it from cross-site POSTs, and the sign-in form is served from the origin it
 * posts to. A token would be a third mechanism on the same door; a strict origin allow-list closes
 * the case `Lax` does not — a same-site subdomain — and `trustedOrigins` being empty is refused by
 * the configuration rather than quietly disabling the check.
 *
 * `CORRELATION` is set before anything else so a rejection at the edge is still traceable: a 429
 * with no correlation id is a support ticket nobody can answer.
 */
/** The routes a product calls server to server: no browser, no cookie, no Origin. */
const SERVER_TO_SERVER_ROUTES: ReadonlySet<string> = new Set([
  '/api/auth/oidc/token',
  // A product inviting a member of its organisation (`OidcAccountsService`): client secret only.
  '/api/auth/oidc/accounts',
  // The same product asking a setup code for a login with no email it made (ADR-0015).
  '/api/auth/oidc/accounts/setup-code',
  '/api/auth/oidc/sign-in-rule',
  // A product creating a new customer's organisation (`OidcOrganisationsService`): client secret only.
  '/api/auth/oidc/organisations',
  // The same product removing it once that customer's data is deleted: client secret only.
  '/api/auth/oidc/organisations/close',
  // Work's client giving that new customer its first administrator (`OidcWorkOwnerService`).
  '/api/auth/oidc/work-owner',
  // A native app redeeming a code (PKCE verifier) or a refresh token, or signing its device out
  // (`NativeSignInService`): neither reads a cookie, so a browser has nothing to ride into them.
  '/api/auth/native/token',
  '/api/auth/native/revoke',
  // The native apps' own sign-in form (ADR-0012): JSON from the app, no cookie read and none set,
  // so there is no session for a cross-site request to ride or plant. The sign-in limits below
  // (per identifier, per address, lockout, two-step attempts) apply to them as to the web form.
  '/api/auth/native/password',
  '/api/auth/native/organization',
  '/api/auth/native/two-step',
  // A forgotten password, reset on the app's own screens with a code (ADR-0014): JSON from the
  // app, no cookie read or set. The reset limits below apply to them as to the web pages.
  ...NATIVE_RESET_ROUTES,
  // A passkey sign-in from the app (ADR-0018): JSON, no cookie read or set; on the sign-in budget.
  ...NATIVE_PASSKEY_ROUTES,
]);

/**
 * Route prefixes that authenticate with `Authorization: Bearer` only and never read a cookie, so a
 * browser's cookies have nothing to ride into: a product's API calls them on a person's behalf,
 * with no Origin (ADR-0009, `OrganisationRolesController`). Any method.
 */
const SERVER_TO_SERVER_PREFIXES: readonly string[] = [
  '/api/auth/organisation/',
  // Two-step settings, my devices and changing my password from Munaxa's own app (ADR-0014): the
  // app's own session as a bearer token, never a cookie.
  NATIVE_ACCOUNT_PREFIX,
];

/** Whether the origin check is skipped for this request; see the two lists above. */
export const isServerToServer = (method: string, route: string): boolean =>
  (method.toUpperCase() === 'POST' && SERVER_TO_SERVER_ROUTES.has(route)) ||
  SERVER_TO_SERVER_PREFIXES.some((prefix) => route.startsWith(prefix));

@Injectable()
export class EdgeMiddleware implements NestMiddleware {
  private readonly pipeline: ReturnType<typeof securityPipeline>;
  private readonly serverToServer: ReturnType<typeof securityPipeline>;
  /**
   * Edge events precede any organisation — a rate limit fires before authentication, an origin
   * rejection before a session is resolved — so they are recorded against the platform's reserved
   * root tenant rather than against a customer who had nothing to do with them.
   */
  private readonly edgeTenant = ROOT_TENANT_ID;

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
  ) {
    const pipelineFor = (trustedOrigins: readonly string[]) =>
      securityPipeline({
        rateLimiter: security.rateLimiter,
        trustedOrigins: [...trustedOrigins],
        apiOnly: true,
        scanBodies: true,
        onEvent: (event) => {
          // Reported, never fatal. An audit sink that rejects must not take an authentication
          // service down with it — an unhandled rejection here would do exactly that, and the
          // outage would be caused by the machinery that exists to record outages.
          void this.security.audit
            .write(
              anonymousAuditEvent(this.edgeTenant, toCorrelationId(randomUUID()), {
                name: event.name,
                outcome: 'failure',
                ...(event.detail === undefined ? {} : { payload: event.detail }),
              }),
            )
            .catch((error: unknown) => {
              process.stderr.write(`[identity] edge audit write failed: ${String(error)}\n`);
            });
        },
      });
    this.pipeline = pipelineFor(environment.MUNAXA_TRUSTED_ORIGINS);
    // The OIDC token endpoint (ADR-0008) is called server to server by a product, with no Origin
    // header and no cookie: the client authenticates with its secret, and nothing a browser holds is
    // read. The origin check exists to stop a browser's cookies being ridden cross-site, so it has
    // nothing to protect here and would refuse every legitimate call. Everything else (headers, body
    // scanning, the per-address limit below) still applies.
    this.serverToServer = pipelineFor([]);
  }

  public async use(request: Request, response: Response, next: NextFunction): Promise<void> {
    const correlationId = headerOf(request, 'x-correlation-id') ?? randomUUID();
    response.setHeader('x-correlation-id', correlationId);
    (request as Request & { correlationId?: string }).correlationId = correlationId;

    const target = request.originalUrl || request.url || '/';
    const route = canonicalRoute(target);
    const platformRequest: PlatformRequest = {
      method: request.method,
      path: generalPathOf(target, route),
      headers: request.headers as Record<string, string | undefined>,
      cookies: (request as Request & { cookies?: Record<string, string> }).cookies ?? {},
      body: request.body as unknown,
      ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
    };

    const platformResponse = emptyResponse();
    const pipeline = isServerToServer(request.method, route) ? this.serverToServer : this.pipeline;
    const short = await pipeline(platformRequest, platformResponse);

    for (const [name, value] of Object.entries(platformResponse.headers)) {
      response.setHeader(name, value);
    }
    // `same-origin`, not the API default `no-referrer`. Identity serves its own forms (sign-in,
    // MFA, password recovery), and a browser that loaded a page under `no-referrer` sends
    // `Origin: null` on the page's form POST (Fetch, "append a request Origin header"), which the
    // origin check above can only refuse: every real sign-in failed with SECURITY_CSRF_INVALID in
    // Testing on 24 Nov 2026. `same-origin` sends the origin to Identity itself and still nothing
    // to any other site, so no URL (a reset token, a return path) leaks cross-origin.
    response.setHeader('referrer-policy', 'same-origin');
    if (short) {
      response.status(short.status).json(short.body);
      return;
    }

    if (
      isRefusedNativeForm(
        request.method,
        route,
        headerOf(request, 'content-type'),
        headerOf(request, 'sec-fetch-site'),
      )
    ) {
      response
        .status(415)
        .setHeader('cache-control', 'no-store')
        .json({ error: 'invalid_request' });
      return;
    }

    const decision = await this.authLimit(request, route);
    if (decision.kind === 'limited') {
      this.record('security.ratelimit.exceeded', {
        rule: decision.rule,
        retryAfterSeconds: decision.retryAfterSeconds,
      });
      response
        .status(429)
        .setHeader('retry-after', String(decision.retryAfterSeconds))
        .setHeader('ratelimit-limit', String(decision.limit))
        .setHeader('ratelimit-remaining', '0')
        .json({ code: 'SECURITY_RATE_LIMITED', retryAfterSeconds: decision.retryAfterSeconds });
      return;
    }
    if (decision.kind === 'unavailable') {
      // The limit on a credential route could not be read. Admitting would be an unlimited
      // guessing window for as long as the store is down, so the request is refused as an outage.
      this.record('security.ratelimit.exceeded', {
        rule: decision.rule,
        reason: 'store-unavailable',
      });
      response.status(503).setHeader('retry-after', '5').json({ code: 'AUTH_UNAVAILABLE' });
      return;
    }
    next();
  }

  /**
   * The credential-route limits, with the subject each one counts.
   *
   * Sign-in: the typed identifier, trimmed and lowercased exactly as the directory finds accounts,
   * digested (`identifierSubject`) whether or not an account exists, so the limit is not an oracle.
   * MFA: the session's `sid` when the session cookie verifies (signature and expiry, checked
   * locally, no database), else a digest of the challenge cookie; with neither, only the
   * per-address rule applies and the route itself refuses the request. Raw values never leave this
   * method — not into a key, not into a log.
   */
  private async authLimit(request: Request, route: string): Promise<AuthEdgeDecision> {
    const method = request.method;
    const login = isLogin(method, route);
    const mfa = isMfa(method, route);
    const body = request.body as Record<string, unknown> | undefined;
    // The organisation the sign-in resolves to, as `AuthService` resolves it: a missing or blank
    // field means the default, so naming the default explicitly is not a second budget.
    const typed = typedOrganisation(route, body);
    const organisation =
      typeof typed === 'string' && typed.trim() !== ''
        ? typed
        : this.environment.IDENTITY_DEFAULT_ORGANISATION;
    const identifier = login ? identifierSubject(body?.identifier, organisation) : undefined;
    const credential = mfa ? this.credentialOf(request, route) : undefined;
    return this.security.authEdgeLimiter.check({
      method,
      route,
      ...(request.ip === undefined ? {} : { ipAddress: request.ip }),
      ...(identifier === undefined ? {} : { identifier }),
      ...(credential === undefined ? {} : { credential }),
    });
  }

  private credentialOf(request: Request, route: string): string | undefined {
    const jar = (request as Request & { cookies?: Record<string, string> }).cookies ?? {};
    // The sign-in challenge is redeemed only with the challenge cookie; the enrolment routes accept
    // a session first, then a challenge (as the controller does); the rest take only a session.
    // The native apps send the challenge in the body, never a cookie (ADR-0012).
    if (route.startsWith(NATIVE_ACCOUNT_PREFIX)) {
      // The app's own session, as a bearer token (ADR-0014): counted per session like the web's.
      const bearer = /^Bearer (\S+)$/.exec(headerOf(request, 'authorization') ?? '')?.[1];
      if (bearer === undefined) return undefined;
      try {
        const sid = this.security.tokens.verifyAccessToken(bearer).sid;
        return typeof sid === 'string' && sid !== ''
          ? credentialSubject('session', sid)
          : undefined;
      } catch {
        return undefined;
      }
    }
    if (route === '/api/auth/native/two-step') {
      const body = request.body as Record<string, unknown> | undefined;
      const challenge = body?.challenge;
      return typeof challenge === 'string' && challenge !== ''
        ? credentialSubject('challenge', challenge)
        : undefined;
    }
    const challengeOnly = route === '/api/auth/mfa/verify';
    const challengeAllowed = challengeOnly || route.startsWith('/api/auth/mfa/enrollment');
    if (!challengeOnly) {
      const session = jar[SESSION_COOKIE];
      if (typeof session === 'string' && session !== '') {
        try {
          const sid = this.security.tokens.verifyAccessToken(session).sid;
          if (typeof sid === 'string' && sid !== '') return credentialSubject('session', sid);
        } catch {
          // Not a session we issued, or expired: the route refuses it; only the address counts.
        }
      }
    }
    const challenge = jar[MFA_CHALLENGE_COOKIE];
    if (challengeAllowed && typeof challenge === 'string' && challenge !== '') {
      return credentialSubject('challenge', challenge);
    }
    return undefined;
  }

  private record(name: 'security.ratelimit.exceeded', detail: Record<string, unknown>): void {
    void this.security.audit
      .write(
        anonymousAuditEvent(this.edgeTenant, toCorrelationId(randomUUID()), {
          name,
          outcome: 'failure',
          payload: detail,
        }),
      )
      .catch((error: unknown) => {
        process.stderr.write(`[identity] edge audit write failed: ${String(error)}\n`);
      });
  }
}

/**
 * The path the general rules see.
 *
 * The canonical route, except that only spellings Express itself routes to introspection (case,
 * repeated and trailing slashes; no percent-decoding) are carved out to its high address limit. A
 * percent-encoded spelling such as `/api/auth/%69ntrospect` is a 404 and stays under the browser
 * limit rather than buying 404 traffic at the product-egress rate.
 */
const generalPathOf = (target: string, route: string): string => {
  if (route !== INTROSPECTION_PATH) return route;
  const withoutHost = target.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '');
  const end = withoutHost.search(/[?#]/);
  const routed = isIntrospection(
    normalisedPath(end === -1 ? withoutHost : withoutHost.slice(0, end)),
  );
  return routed ? route : `${route}#encoded`;
};

const headerOf = (request: Request, name: string): string | undefined => {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : value;
};
