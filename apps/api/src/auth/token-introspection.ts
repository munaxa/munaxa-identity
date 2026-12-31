import { Controller, Get, Inject, Req, Res } from '@nestjs/common';
import type { CachePort } from '@munaxa/interfaces';
import { RateLimiter, type RateLimitRule } from '@munaxa/security';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';

import { LOGGER, SECURITY_STACK } from '../tokens.js';
import type { SecurityStack } from '../platform/security.js';
import { resolvePrincipal } from './principal.js';
import { introspectedProduct, type IntrospectedProduct } from './product-grants.js';

/**
 * Whether an access token Identity issued still stands, for a product that verified it locally.
 *
 *     GET /api/auth/introspect      Authorization: Bearer <access token>
 *
 * **Why it exists.** A product such as Munaxa Work verifies Identity's JWTs with public keys and no
 * round trip. That proves the token is genuine and unexpired; it cannot prove the session behind it
 * is still live, because a JWT cannot be un-issued. Logout, revoking a session, revoking the others,
 * a password reset or change, an MFA removal and an account lockdown all end in state only Identity
 * holds — a revoked session row, a bumped token version, a disabled account. Without asking, a
 * product honours a signed-out token until it expires.
 *
 * **What it decides with.** `resolvePrincipal`, the same gate every authenticated Identity route
 * goes through, and nothing else. So "active" here means exactly what it means to Identity itself:
 * a verified token with a `sid`, an active account whose current token version equals the token's,
 * and a live session row that belongs to the token's subject in the token's organisation. There is
 * one definition of a revoked session, and a product cannot disagree with it.
 *
 * **What it answers.** `{ active: true, sub, tid, sid, exp }` or `{ active: false }`, in the shape of
 * RFC 7662. The echoed identifiers let the caller check the answer is about the token it holds; it
 * already holds every one of them in the token, so nothing is disclosed. No permission set, no
 * account record, no token. Every inactive reason is the same `{ active: false }`, because which
 * check failed is not the caller's business. `Cache-Control: no-store` on every answer: a shared
 * cache that kept an "active" would bring a revoked session back.
 *
 * **Why the caller needs no credential of its own.** The bearer token is the only input and the
 * answer is about that token alone. Somebody who holds a token learns whether it still works, which
 * they could learn by using it. It is a `GET` with no side effect, so the edge's origin check (for
 * state-changing methods) does not apply, and the edge's rate limits do.
 *
 * **A product's grants (ADR-0009).** `?grants=munaxa-work` additionally answers `grants`: the
 * session's account's *current* grants in that product's namespace (`work:…`), resolved from the
 * database on this call. Answered only when the token's own `aud` names that product, and only
 * about the token's own session; any other request gets the answer above with no `grants` field,
 * which a product must read as "holds nothing". It is how Munaxa Work learns what somebody may do
 * now that its grants no longer travel in the cookie (MW-012), and why a role change reaches Work
 * without a restart. The bearer learns its own grants, which the token used to carry in plain
 * base64; nothing about anybody else is reachable through it. The same answer carries the bearer's
 * own address and `email_verified` (Work walkthrough C-1): Work accepts an invitation only for a
 * checked address that matches it, and never reads an address from anywhere else. And
 * `organisations`: how many organisations the bearer's own account is an active member of, so the
 * product offers "Switch organisation" only to somebody who has another one to switch to (owner, 31
 * Dec 2026). A number about the bearer alone, never which organisations.
 *
 * **When Identity cannot tell.** A database or cache failure is `503` with `Retry-After`, never
 * `{ active: false }` and never `{ active: true }`. The caller must treat it as "not verified" and
 * refuse; it must not cache it, because the next answer may be a real one.
 */
@Controller('auth')
export class TokenIntrospectionController {
  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(LOGGER) private readonly logger: Logger,
  ) {}

  @Get('introspect')
  public async introspect(@Req() request: Request, @Res() response: Response): Promise<void> {
    response.setHeader('cache-control', 'no-store');
    response.setHeader('pragma', 'no-cache');

    const outcome = await introspectAccessToken(
      this.security,
      bearerOf(request),
      this.security.introspectionLimiter,
      introspectedProduct((request.query as Record<string, unknown> | undefined)?.grants),
    );
    if (outcome.kind === 'limited') {
      response
        .status(429)
        .setHeader('retry-after', String(outcome.retryAfterSeconds))
        .json({ code: 'RATE_LIMITED' });
      return;
    }
    if (outcome.kind === 'unavailable') {
      // The token is never logged: it is a live credential until it expires.
      this.logger.error(
        { event: 'auth.introspection_unavailable' },
        'token introspection dependency unavailable',
      );
      response.status(503).setHeader('retry-after', '5').json({ code: 'AUTH_UNAVAILABLE' });
      return;
    }
    response.status(200).json(outcome.answer);
  }
}

export type IntrospectionAnswer =
  | {
      readonly active: true;
      readonly sub: string;
      readonly tid: string;
      readonly sid: string;
      readonly exp: number;
      /** Present only when asked for, and only for a product the token is for (ADR-0009). */
      readonly grants?: readonly string[];
      /**
       * With `grants`: the bearer's own sign-in address and whether it is checked (Work C-1), so
       * the product can match an invitation to it. Never another account's.
       */
      readonly email?: string;
      readonly email_verified?: boolean;
      /** With `grants`: how many organisations the bearer's own account is an active member of. */
      readonly organisations?: number;
    }
  | { readonly active: false };

export type IntrospectionOutcome =
  | { readonly kind: 'answered'; readonly answer: IntrospectionAnswer }
  | { readonly kind: 'limited'; readonly retryAfterSeconds: number }
  | { readonly kind: 'unavailable' };

export const INTROSPECTION_PATH = '/api/auth/introspect';

/** A path as Express routes it: case-insensitive, repeated and trailing slashes ignored. */
export const normalisedPath = (path: string): string =>
  path
    .toLowerCase()
    .replace(/\/{2,}/g, '/')
    .replace(/(.)\/$/, '$1');

/** True for exactly the introspection route, given a path from `normalisedPath`. */
export const isIntrospection = (path: string): boolean => path === INTROSPECTION_PATH;

/**
 * Per-account limit on introspection answers, applied once the token resolves to an account.
 *
 * The edge keys introspection by caller address, and every product task behind one NAT address
 * shares that key, so the edge limit is set high (`introspect-per-ip` in `platform/security.ts`)
 * and this one contains a single account: a product asks about each live token at most once per
 * cache window (5 s for Work), so 600 a minute is fifty concurrently live tokens. Past it, that
 * account's product requests are refused and nobody else's are.
 */
export const INTROSPECTION_RULES: readonly RateLimitRule[] = [
  { id: 'introspect-per-user', dimension: 'user', limit: 600, window: 60 * 1_000 },
];

export const createIntrospectionLimiter = (cache: CachePort): RateLimiter =>
  new RateLimiter({ cache, rules: [...INTROSPECTION_RULES] });

const INACTIVE: IntrospectionOutcome = { kind: 'answered', answer: { active: false } };

/**
 * The decision, apart from HTTP so it can be tested against the real stores.
 *
 * `resolvePrincipal` answers `{ ok: false }` for every credential-shaped refusal and *throws* when a
 * dependency fails, so the two are told apart here: a refusal is `active: false`, a throw is
 * `unavailable`. Folding the throw into `active: false` would make an outage look like a mass
 * logout to the caller, and folding it into `active: true` would make it a bypass.
 */
export const introspectAccessToken = async (
  security: Pick<SecurityStack, 'tokens' | 'sessions' | 'directory'> &
    Partial<Pick<SecurityStack, 'productGrants' | 'homes'>>,
  accessToken: string | undefined,
  limiter?: Pick<RateLimiter, 'check'>,
  product?: IntrospectedProduct,
): Promise<IntrospectionOutcome> => {
  if (accessToken === undefined) return INACTIVE;
  let resolved;
  try {
    resolved = await resolvePrincipal(security, accessToken);
  } catch {
    return { kind: 'unavailable' };
  }
  if (!resolved.ok) return INACTIVE;

  const { claims, sessionId, tenantId, userId } = resolved.principal;
  if (limiter !== undefined) {
    const decision = await limiter.check({
      method: 'GET',
      path: INTROSPECTION_PATH,
      tenantId,
      userId,
    });
    if (!decision.allowed)
      return { kind: 'limited', retryAfterSeconds: decision.retryAfterSeconds };
  }
  const answer = { active: true, sub: userId, tid: tenantId, sid: sessionId, exp: claims.exp };
  if (product === undefined || !audienceIncludes(claims.aud, product.audience)) {
    return { kind: 'answered', answer };
  }
  // A product that asked for its grants and cannot be told them must refuse, not proceed with
  // none: an outage would otherwise look like everybody's roles being removed at once.
  if (security.productGrants === undefined) return { kind: 'unavailable' };
  try {
    const grants = await security.productGrants.forProduct(tenantId, userId, product);
    const contact = await security.productGrants.contactOf(tenantId, userId);
    const organisations =
      security.homes === undefined
        ? undefined
        : (await security.homes.memberships(tenantId, userId)).filter(
            (membership) => membership.status === 'active',
          ).length;
    return {
      kind: 'answered',
      answer: {
        ...answer,
        grants,
        ...(contact === undefined
          ? {}
          : { email: contact.email, email_verified: contact.emailVerified }),
        ...(organisations === undefined ? {} : { organisations }),
      },
    };
  } catch {
    return { kind: 'unavailable' };
  }
};

/** `aud` as RFC 7519 allows it: one string, or a list. Compared exactly, never as a substring. */
const audienceIncludes = (aud: unknown, audience: string): boolean =>
  typeof aud === 'string'
    ? aud === audience
    : Array.isArray(aud) && aud.some((entry) => entry === audience);

/** `Authorization: Bearer <token>`, case-insensitive scheme, exactly one value. Anything else is none. */
const bearerOf = (request: Request): string | undefined => {
  const raw = request.headers.authorization;
  if (typeof raw !== 'string') return undefined;
  const match = /^Bearer[ ]+([^\s]+)$/i.exec(raw.trim());
  return match?.[1];
};
