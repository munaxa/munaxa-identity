import { sessionCookie, type TokenService } from '@munaxa/auth';
import { toSessionId, type TenantId, type UserId } from '@munaxa/types';

import { serializeCookie } from './cookies.js';
import { tokenGrants } from './product-grants.js';

/**
 * The browser's cookie ceiling, held as a refusal rather than discovered as a silent sign-out
 * (Munaxa Work H-2).
 *
 * Browsers store a cookie of at most 4,096 bytes (RFC 6265 §6.1's minimum, which Chromium,
 * Firefox and Safari all implement as the maximum) and drop a larger one without a word: the
 * sign-in "succeeds", the next page has no session, and the person is told they are not signed in.
 * The whole `Set-Cookie` line is measured, attributes included, which is stricter than any browser
 * and so never lets through a cookie some browser would drop.
 */
export const SESSION_COOKIE_LIMIT_BYTES = 4_096;

/** The bytes the browser would be asked to store for this access token. */
export const sessionCookieBytes = (accessToken: string, maxAgeMs: number): number =>
  Buffer.byteLength(serializeCookie(sessionCookie(accessToken, { maxAge: maxAgeMs })), 'utf8');

export const fitsInSessionCookie = (accessToken: string, maxAgeMs: number): boolean =>
  sessionCookieBytes(accessToken, maxAgeMs) <= SESSION_COOKIE_LIMIT_BYTES;

/**
 * The session cookie an account *would* get if it signed in now with these grants, measured with
 * the real signer: the largest token its sessions can produce, with a session id, both factors
 * and the longest version number Identity writes. Nothing it mints is returned or stored.
 *
 * Used where a role is granted, so an assignment that would break the person's next sign-in is
 * refused there, with a reason, instead of surfacing later as a sign-in refusal.
 */
export const projectedSessionCookieBytes = (
  tokens: Pick<TokenService, 'issueAccessToken'>,
  input: {
    readonly tenantId: TenantId;
    readonly userId: UserId;
    readonly permissions: readonly string[];
    readonly maxAgeMs: number;
  },
): number => {
  const probe = tokens.issueAccessToken({
    subject: input.userId,
    tenantId: input.tenantId,
    tokenVersion: 2_147_483_647,
    sessionId: toSessionId(`sess_${'f'.repeat(32)}`),
    permissions: input.permissions,
    authMethods: ['password', 'totp'],
    mfaSatisfied: true,
  });
  return sessionCookieBytes(probe.token, input.maxAgeMs);
};

/**
 * Whether the account's next session cookie would fit, given the roles it holds right now and
 * this deployment's grant transport. Asked after a role is granted; the caller undoes the grant
 * when it would not.
 */
export const accountSessionFits = async (
  security: {
    readonly tokens: Pick<TokenService, 'issueAccessToken'>;
    readonly productGrants: {
      current(tenantId: TenantId, userId: UserId): Promise<readonly string[]>;
    };
  },
  environment: {
    readonly SESSION_COOKIE_MAX_AGE: number;
    readonly IDENTITY_TOKEN_PRODUCT_GRANTS: 'omit' | 'embed';
  },
  account: { readonly tenantId: TenantId; readonly userId: UserId },
): Promise<boolean> => {
  const permissions = tokenGrants(
    await security.productGrants.current(account.tenantId, account.userId),
    environment.IDENTITY_TOKEN_PRODUCT_GRANTS,
  );
  const bytes = projectedSessionCookieBytes(security.tokens, {
    ...account,
    permissions,
    maxAgeMs: environment.SESSION_COOKIE_MAX_AGE,
  });
  return bytes <= SESSION_COOKIE_LIMIT_BYTES;
};
