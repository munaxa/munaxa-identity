import { oneOf, string } from '@munaxa/config';

/**
 * Sign-in for Munaxa's own native apps (the Munaxa Work mobile app): OAuth 2.0 for native apps
 * (RFC 8252) with PKCE (RFC 7636), off by default. Contract: `docs/runbooks/native-sign-in.md`.
 *
 * A native app cannot keep a secret, so these clients have none: what binds a code to the app that
 * asked for it is the PKCE verifier only the app holds, and the redirect URI, which must be one of
 * the URIs configured here exactly. The person signs in in the system browser (never a web view the
 * app controls), with Identity's own page, MFA and lockout; the app receives Identity's ordinary
 * short-lived access token for its product audience and a rotating refresh token whose reuse ends
 * the whole lineage.
 *
 *     IDENTITY_NATIVE_SIGN_IN   enabled | disabled (default; every route answers 404)
 *     IDENTITY_NATIVE_CLIENTS   work-mobile|https://work.example.com/app/signed-in com.munaxa.work:/signed-in
 *                               (`;` between clients, spaces between redirect URIs)
 *                               school-mobile|https://school.example.com/app/signed-in|school-x
 *                               (an optional third part: the `IDENTITY_OIDC_CLIENTS` ids that may
 *                               exchange this app's sign-in for an id token, ADR-0013)
 *
 * A redirect URI is one of:
 *
 * - an `https` URL, which the app claims as a verified App Link / Universal Link (preferred: no
 *   other app can claim it);
 * - outside production only, a private-use scheme in reverse-DNS form (`com.munaxa.work:/path`,
 *   RFC 8252 §7.1). Another app on the device can register the same scheme and run its own PKCE
 *   flow, and a code is issued without a prompt inside the re-authentication window, so production
 *   takes claimed https links only (Work security review 02, S2-9);
 * - outside production only, `http://127.0.0.1:<port>/…` (loopback, RFC 8252 §7.3) for a
 *   developer's emulator.
 *
 * Never `http` to anything else, never a fragment, never credentials, compared exactly.
 */
export const NATIVE_CLIENT_FIELDS = {
  IDENTITY_NATIVE_SIGN_IN: oneOf(['enabled', 'disabled'] as const, { default: 'disabled' }),
  IDENTITY_NATIVE_CLIENTS: string({ default: '', minLength: 0 }),
};

export interface NativeClient {
  readonly clientId: string;
  readonly redirectUris: readonly string[];
  /**
   * The confidential OIDC clients (`IDENTITY_OIDC_CLIENTS` ids) that may exchange a sign-in of this
   * app for an id token, once (ADR-0013): a product whose API keeps its own session, such as
   * School. Empty for an app whose product accepts Identity's access token itself (Work).
   */
  readonly exchangeClients: readonly string[];
}

const CLIENT_ID = /^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/;
const REVERSE_DNS_SCHEME = /^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+$/;

/** Whether this is a redirect URI a native client may register (see the header). */
export const isNativeRedirectUri = (uri: string, production: boolean): boolean => {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return false;
  }
  if (url.hash !== '' || url.username !== '' || url.password !== '' || uri.includes('#')) {
    return false;
  }
  if (url.protocol === 'https:') return url.href === uri && url.hostname !== '';
  if (url.protocol === 'http:') {
    return !production && url.hostname === '127.0.0.1' && url.href === uri;
  }
  if (production) return false;
  const scheme = url.protocol.slice(0, -1);
  return REVERSE_DNS_SCHEME.test(scheme) && url.host === '' && url.pathname.startsWith('/');
};

export const parseNativeClients = (
  value: string,
  production = false,
): { readonly clients: readonly NativeClient[]; readonly problems: readonly string[] } => {
  const clients: NativeClient[] = [];
  const problems: string[] = [];
  for (const entry of value
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part !== '')) {
    const [id = '', uris = '', exchange = '', ...extra] = entry
      .split('|')
      .map((part) => part.trim());
    if (!CLIENT_ID.test(id) || extra.length > 0) {
      problems.push(
        'IDENTITY_NATIVE_CLIENTS: each client is <id>|<redirect URIs>[|<exchange clients>], the id 3-64 characters of a-z, 0-9 and -.',
      );
      continue;
    }
    const exchangeClients = exchange.split(/\s+/).filter((client) => client !== '');
    if (exchangeClients.some((client) => !CLIENT_ID.test(client))) {
      problems.push(
        `IDENTITY_NATIVE_CLIENTS: ${id} names an exchange client that is not 3-64 characters of a-z, 0-9 and -.`,
      );
      continue;
    }
    const redirectUris = uris.split(/\s+/).filter((uri) => uri !== '');
    if (redirectUris.length === 0) {
      problems.push(`IDENTITY_NATIVE_CLIENTS: ${id} has no redirect URI.`);
      continue;
    }
    const refused = redirectUris.filter((uri) => !isNativeRedirectUri(uri, production));
    if (refused.length > 0) {
      problems.push(
        production
          ? `IDENTITY_NATIVE_CLIENTS: ${id} has a redirect URI that is not a claimed https link without a fragment or credentials (production takes no private-use scheme).`
          : `IDENTITY_NATIVE_CLIENTS: ${id} has a redirect URI that is not https, a reverse-DNS private-use scheme or http://127.0.0.1 without a fragment or credentials.`,
      );
      continue;
    }
    if (clients.some((client) => client.clientId === id)) {
      problems.push(`IDENTITY_NATIVE_CLIENTS: ${id} is listed twice.`);
      continue;
    }
    clients.push({ clientId: id, redirectUris, exchangeClients });
  }
  return { clients, problems };
};

export const nativeClientIssues = (resolved: {
  readonly MUNAXA_ENV: string;
  readonly IDENTITY_NATIVE_SIGN_IN: 'enabled' | 'disabled';
  readonly IDENTITY_NATIVE_CLIENTS: string;
  readonly IDENTITY_OIDC_CLIENTS: string;
}): { key: string; problem: string }[] => {
  const production = resolved.MUNAXA_ENV === 'production';
  const { clients, problems } = parseNativeClients(resolved.IDENTITY_NATIVE_CLIENTS, production);
  const issues = problems.map((problem) => ({ key: 'IDENTITY_NATIVE_CLIENTS', problem }));
  if (
    resolved.IDENTITY_NATIVE_SIGN_IN === 'enabled' &&
    clients.length === 0 &&
    issues.length === 0
  ) {
    issues.push({
      key: 'IDENTITY_NATIVE_CLIENTS',
      problem: 'names no client while IDENTITY_NATIVE_SIGN_IN=enabled.',
    });
  }
  // One id, one kind of client: a confidential OIDC client's id must never also be accepted
  // without its secret.
  const confidential = new Set(
    resolved.IDENTITY_OIDC_CLIENTS.split(';')
      .map((entry) => entry.split('|')[0]?.trim() ?? '')
      .filter((id) => id !== ''),
  );
  for (const client of clients) {
    if (confidential.has(client.clientId)) {
      issues.push({
        key: 'IDENTITY_NATIVE_CLIENTS',
        problem: `${client.clientId} is also an IDENTITY_OIDC_CLIENTS client; use another id.`,
      });
    }
    // An exchange client is a confidential client with a secret, never a guess: a name that is no
    // configured client would let nobody exchange today and somebody unexpected tomorrow.
    for (const exchange of client.exchangeClients) {
      if (!confidential.has(exchange)) {
        issues.push({
          key: 'IDENTITY_NATIVE_CLIENTS',
          problem: `${client.clientId} names ${exchange} as an exchange client, which is no IDENTITY_OIDC_CLIENTS client.`,
        });
      }
    }
  }
  return issues;
};
