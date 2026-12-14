import { SESSION_COOKIE, clearCookie, refreshCookie, sessionCookie } from '@munaxa/auth';
import type { CookieInstruction } from '@munaxa/types';
import type { Response } from 'express';

/**
 * The browser's half of the session, rendered onto an Express response.
 *
 * The cookies themselves are Platform's — `sessionCookie` and `refreshCookie` — and nothing here
 * chooses their attributes. That matters more than it looks: `httpOnly` and `secure` are not
 * parameters in Platform's builder, `sameSite` may be narrowed but never widened past `lax`, and
 * the `__Host-` prefix means the browser itself enforces `Secure`, `Path=/` and the absence of a
 * `Domain`. A subdomain therefore cannot set or overwrite the session, which is what closes the
 * cookie-injection route that session fixation relies on.
 *
 * The consequence for deployment is the one Phase 7B recorded: a `__Host-` cookie is host-only, so
 * Identity and the portal that reads it must be reachable on one public origin. That is a routing
 * decision, not an application one — the services stay separate.
 */
export { SESSION_COOKIE };

/** Where the refresh cookie is offered, and nowhere else. */
export const REFRESH_PATH = '/api/auth/refresh';

/**
 * The refresh cookie's name, which is Identity's and not Platform's — the one place this file
 * departs from `@munaxa/auth`, and it is a defect in Platform that forces it.
 *
 * `@munaxa/auth` exports `REFRESH_COOKIE = '__Host-mx_refresh'` and its own `refreshCookie` builder
 * defaults that cookie to `path: '/api/auth/refresh'`. Those two facts cannot both hold. The
 * `__Host-` prefix is not decoration: RFC 6265bis requires such a cookie to be `Secure`, carry no
 * `Domain`, and have `Path=/` **exactly**. A `__Host-` cookie on any narrower path is rejected
 * outright — not downgraded, not warned about, silently dropped.
 *
 * Measured, not reasoned about. Chromium was driven through the real sign-in form: the server sent
 * `set-cookie: __Host-mx_refresh=…; Path=/api/auth/refresh`, and the browser's cookie jar afterwards
 * contained the session cookie and nothing else. Every API-level test passed throughout, because
 * they parse `Set-Cookie` themselves and no parser enforces the prefix rules a browser does. The
 * user-visible consequence is that silent session renewal cannot work in a browser at all: when the
 * fifteen-minute access token expires the person is signed out, with no refresh token to rotate.
 *
 * `__Secure-` is the correct prefix for a path-scoped cookie: it requires `Secure` and allows any
 * path. What it does not carry is `__Host-`'s guarantee of host-only — but this cookie sets no
 * `Domain` and the serializer below cannot emit one, so it is host-only in fact; the prefix simply
 * stops enforcing it against an attacker who controls a sibling subdomain. Under ADR-0004 there is
 * one origin and no sibling to control, and keeping the path narrow — so the refresh token is never
 * sent to Munaxa Work's routes — is worth more here than a prefix the browser refuses to honour.
 *
 * Platform is frozen and this is not worked around silently: the defect is reported for its owners
 * rather than patched here, per the five laws. Widening the path to `/` would also satisfy the
 * prefix, and is the wrong trade — it would put the refresh token on every request to the shared
 * origin, including every call into another product.
 */
export const REFRESH_COOKIE = '__Secure-mx_refresh';

export const serializeCookie = (instruction: CookieInstruction): string => {
  const { name, value, options } = instruction;
  const parts = [`${name}=${encodeURIComponent(value)}`];

  if (options.path !== undefined) parts.push(`Path=${options.path}`);
  if (options.maxAgeSeconds !== undefined) parts.push(`Max-Age=${options.maxAgeSeconds}`);
  if (options.expires !== undefined) parts.push(`Expires=${options.expires.toUTCString()}`);
  // No `Domain` branch, and deliberately none: a `__Host-` cookie may not carry one, and a helper
  // that could emit it is a helper somebody eventually uses.
  if (options.secure === true) parts.push('Secure');
  if (options.httpOnly === true) parts.push('HttpOnly');
  if (options.sameSite !== undefined) {
    parts.push(`SameSite=${options.sameSite[0]?.toUpperCase()}${options.sameSite.slice(1)}`);
  }
  if (options.partitioned === true) parts.push('Partitioned');

  return parts.join('; ');
};

export const setCookies = (
  response: Response,
  instructions: readonly CookieInstruction[],
): void => {
  const existing = response.getHeader('Set-Cookie');
  const previous = existing === undefined ? [] : ([] as string[]).concat(existing as string[]);
  response.setHeader('Set-Cookie', [...previous, ...instructions.map(serializeCookie)]);
};

export const issueCookies = (
  response: Response,
  tokens: { readonly access: string; readonly refresh: string },
  sessionMaxAge: number,
): void => {
  setCookies(response, [
    sessionCookie(tokens.access, { maxAge: sessionMaxAge }),
    // Platform's builder for the attributes, Identity's name for the reason above.
    { ...refreshCookie(tokens.refresh, { path: REFRESH_PATH }), name: REFRESH_COOKIE },
  ]);
};

export const clearSessionCookies = (response: Response): void => {
  setCookies(response, [
    clearCookie(SESSION_COOKIE, '/'),
    clearCookie(REFRESH_COOKIE, REFRESH_PATH),
  ]);
};

/**
 * The pending second-factor challenge.
 *
 * `__Host-` (Secure, Path=/, no Domain, enforced by the browser), `HttpOnly`, and `SameSite=Strict`:
 * it is only ever sent by a same-site form or fetch to the MFA routes, never on a cross-site
 * navigation. Short-lived by `Max-Age` as well as by its server-side TTL. Its value is an opaque
 * random token that no verifier accepts as an access token.
 */
export const MFA_CHALLENGE_COOKIE = '__Host-mx_mfa';

export const issueChallengeCookie = (
  response: Response,
  token: string,
  ttlSeconds: number,
): void => {
  setCookies(response, [
    {
      name: MFA_CHALLENGE_COOKIE,
      value: token,
      options: {
        path: '/',
        maxAgeSeconds: ttlSeconds,
        secure: true,
        httpOnly: true,
        sameSite: 'strict',
      },
    },
  ]);
};

export const clearChallengeCookie = (response: Response): void => {
  setCookies(response, [clearCookie(MFA_CHALLENGE_COOKIE, '/')]);
};

/**
 * The organisation this browser last signed in to, remembered so staff are not asked for their
 * organisation key every time (Work walkthrough M-7).
 *
 * A hint and nothing more: it only prefills the sign-in form, and the sign-in checks the account
 * in whatever organisation is submitted exactly as it would a typed one, so a planted value can at
 * most make a sign-in fail. Set only after a password was accepted, so it never names an
 * organisation this browser did not just sign in to. `__Host-`, `HttpOnly` (no script needs it),
 * `SameSite=Lax`, 180 days. Its value is an organisation key, which is not secret.
 */
export const ORGANISATION_HINT_COOKIE = '__Host-mx_org';
const ORGANISATION_HINT_SECONDS = 180 * 24 * 60 * 60;
export const ORGANISATION_KEY_SHAPE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export const rememberOrganisation = (response: Response, key: string | undefined): void => {
  if (key === undefined || !ORGANISATION_KEY_SHAPE.test(key.trim())) return;
  setCookies(response, [
    {
      name: ORGANISATION_HINT_COOKIE,
      value: key.trim().toLowerCase(),
      options: {
        path: '/',
        maxAgeSeconds: ORGANISATION_HINT_SECONDS,
        secure: true,
        httpOnly: true,
        sameSite: 'lax',
      },
    },
  ]);
};

/** The remembered organisation, if the cookie holds a well-formed key. */
export const rememberedOrganisation = (value: unknown): string | undefined =>
  typeof value === 'string' && ORGANISATION_KEY_SHAPE.test(value) ? value : undefined;

/**
 * The pending "which organisation?" choice after a sign-in that named none (ADR-0010,
 * `OrganisationChoices`). Built like the MFA challenge cookie: `__Host-`, `HttpOnly`,
 * `SameSite=Strict`, short-lived, an opaque random value nothing else accepts.
 */
export const ORGANISATION_CHOICE_COOKIE = '__Host-mx_orgchoice';

export const issueOrganisationChoiceCookie = (
  response: Response,
  token: string,
  ttlSeconds: number,
): void => {
  setCookies(response, [
    {
      name: ORGANISATION_CHOICE_COOKIE,
      value: token,
      options: {
        path: '/',
        maxAgeSeconds: ttlSeconds,
        secure: true,
        httpOnly: true,
        sameSite: 'strict',
      },
    },
  ]);
};

export const clearOrganisationChoiceCookie = (response: Response): void => {
  setCookies(response, [clearCookie(ORGANISATION_CHOICE_COOKIE, '/')]);
};

/**
 * The handle of a passkey sign-in in progress (ADR-0018): which single-use challenge the browser was
 * given. Same shape as the second-factor challenge cookie: `__Host-`, `HttpOnly`, `SameSite=Strict`,
 * as short-lived as the challenge. It authorises nothing alone: the passkey's signature over the
 * challenge is what signs somebody in.
 */
export const PASSKEY_COOKIE = '__Host-mx_passkey';

export const issuePasskeyCookie = (
  response: Response,
  handle: string,
  ttlSeconds: number,
): void => {
  setCookies(response, [
    {
      name: PASSKEY_COOKIE,
      value: handle,
      options: {
        path: '/',
        maxAgeSeconds: ttlSeconds,
        secure: true,
        httpOnly: true,
        sameSite: 'strict',
      },
    },
  ]);
};

export const clearPasskeyCookie = (response: Response): void => {
  setCookies(response, [clearCookie(PASSKEY_COOKIE, '/')]);
};

/**
 * "Not now" to the passkey offer after a password sign-in (owner rule 4, 14 Dec 2026): this browser
 * is not asked again for 30 days. Remembers nothing about who said it.
 */
export const PASSKEY_LATER_COOKIE = '__Host-mx_pklater';
export const PASSKEY_LATER_SECONDS = 30 * 24 * 60 * 60;

export const rememberPasskeyLater = (response: Response): void => {
  setCookies(response, [
    {
      name: PASSKEY_LATER_COOKIE,
      value: '1',
      options: {
        path: '/',
        maxAgeSeconds: PASSKEY_LATER_SECONDS,
        secure: true,
        httpOnly: true,
        sameSite: 'lax',
      },
    },
  ]);
};
