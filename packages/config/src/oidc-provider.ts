import { duration, oneOf, string } from '@munaxa/config';

import { reusesSecret } from './mfa-keys.js';

/**
 * Identity as the OpenID Connect provider for other Munaxa products (ADR-0008).
 *
 * Munaxa Docs and School keep their own users, roles and permissions, and sign people in through
 * Identity exactly as they would through any company directory: Identity is the provider their
 * existing OIDC relying-party code points at. So a person has one Munaxa sign-in, with Identity's
 * MFA, lockout, session revocation and Microsoft/Google company sign-in, in every product.
 *
 * Clients are configuration, not data: there are a handful (one per product deployment, or one
 * per Docs organisation), each is a security decision reviewed with the deployment, and none is
 * ever created by a request. Each client is bound to **one Identity organisation**: a person whose
 * Identity session belongs to another organisation is refused with `access_denied`, so a Docs
 * tenant only ever receives people from the organisation it is paired with.
 *
 *     IDENTITY_OIDC_CLIENTS          docs-acme|acme|https://docs.example/auth/federation/callback
 *                                    (`;` between clients, spaces between redirect URIs)
 *     IDENTITY_OIDC_CLIENT_SECRETS   docs-acme=<at least 32 random characters>   (`,` between)
 *
 * The secrets are a mounted secret (`IDENTITY_OIDC_CLIENT_SECRETS_FILE` or an ECS secret
 * reference), compared in constant time, and never logged.
 *
 * **Multi-organisation clients** (walkthrough H-1, 29 Nov 2026). A client whose organisation is `*`
 * is one product deployment serving many customers, each in **its own** organisation:
 *
 *     IDENTITY_OIDC_CLIENTS          school-nonprod|*|https://school.example/api/v1/auth/identity/callback
 *
 * Which organisations it serves is data (`identity_oidc_client_organisation`), not configuration,
 * so a new school needs no change here and no restart. Every request names the organisation
 * (`organization` on authorize, `organisation` on an invitation) and is refused unless that client
 * serves it. An organisation is served by at most one such client, and a client listed in
 * `IDENTITY_OIDC_ORGANISATION_CLIENTS` may create new organisations for itself
 * (`POST /api/auth/oidc/organisations`), never take over an existing one.
 */
export const OIDC_PROVIDER_FIELDS = {
  /** Whether Identity answers as an OIDC provider at all. `disabled` answers the routes with 404. */
  IDENTITY_OIDC_PROVIDER: oneOf(['enabled', 'disabled'] as const, { default: 'disabled' }),
  IDENTITY_OIDC_CLIENTS: string({ default: '', minLength: 0 }),
  IDENTITY_OIDC_CLIENT_SECRETS: string({ secret: true, default: '', minLength: 0 }),
  /**
   * More `client_id=<secret>` entries, read exactly as `IDENTITY_OIDC_CLIENT_SECRETS` and joined to
   * it. So each relying party's secret can live in its own secret store entry: adding a client (Docs
   * beside School) writes a new entry and never needs anybody to read, copy or regenerate the
   * existing ones. A client listed in both is refused at startup, like one listed twice.
   */
  IDENTITY_OIDC_CLIENT_SECRETS_EXTRA: string({ secret: true, default: '', minLength: 0 }),
  /**
   * A third such list, for the products' own multi-organisation (`*`) clients that make new
   * customers (Work and Docs cloud setup). Their secrets are generated inside the cloud account into
   * a store entry of their own, so they never join an entry an operator wrote by hand.
   */
  IDENTITY_OIDC_CLIENT_SECRETS_CLOUD: string({ secret: true, default: '', minLength: 0 }),
  /** How long an authorization code may wait to be redeemed. One minute; codes are single use. */
  IDENTITY_OIDC_CODE_TTL: duration({ default: 60 * 1_000 }),
  /** The id token's lifetime. It is redeemed at once by the product, never kept. */
  IDENTITY_OIDC_ID_TOKEN_TTL: duration({ default: 5 * 60 * 1_000 }),
  /**
   * Whether a client may invite people into its own organisation (`POST /api/auth/oidc/accounts`):
   * a school adding a teacher creates that teacher's Munaxa account and emails them a link to choose
   * a password. Off by default. Needs password recovery on, because the invitation is a recovery
   * link with a longer life and its own wording, and using it is what marks the address checked.
   */
  IDENTITY_OIDC_ACCOUNT_INVITES: oneOf(['enabled', 'disabled'] as const, { default: 'disabled' }),
  /** How long an invitation link stays usable. Default 72 hours, between 1 hour and 7 days. */
  IDENTITY_OIDC_INVITE_TTL: duration({ default: 72 * 60 * 60 * 1_000 }),
  /**
   * The clients that may invite (comma-separated client ids). Empty: none may. A listed client must
   * be the only client of its organisation, because an invitation creates a checked account the
   * whole organisation trusts: a school must not be able to make accounts another product (Docs,
   * with just-in-time provisioning) accepts.
   */
  IDENTITY_OIDC_INVITE_CLIENTS: string({ default: '', minLength: 0 }),
  /**
   * The multi-organisation clients (organisation `*`) that may create a new organisation for
   * themselves (comma-separated client ids): how Munaxa Control's "New school" gives a school its
   * own Identity organisation without an operator. Empty (the default): none may.
   */
  IDENTITY_OIDC_ORGANISATION_CLIENTS: string({ default: '', minLength: 0 }),
  /**
   * Munaxa Control's public signing key (SPKI PEM, the one Control publishes at
   * `/api/v1/licensing/public-keys`; `\n` may stand for a line break). With it, a client in
   * `IDENTITY_OIDC_ORGANISATION_CLIENTS` may also serve an organisation that already exists, but
   * only with an approval Control signed for that organisation (an operator added a product to
   * that customer). Empty (the default): only new organisations, as before.
   */
  IDENTITY_CONTROL_APPROVAL_KEY: string({ default: '', minLength: 0 }),
};

/** The organisation of a multi-organisation client: the ones it serves are data. */
export const ANY_ORGANISATION = '*';

/** Whether a client serves many organisations, each granted in data. */
export const servesManyOrganisations = (client: { readonly organisation: string }): boolean =>
  client.organisation === ANY_ORGANISATION;

/** The client ids `IDENTITY_OIDC_INVITE_CLIENTS` (or `..._ORGANISATION_CLIENTS`) names. */
export const inviteClientIds = (value: string): string[] =>
  value
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry !== '');

/** Every client secret this deployment holds: the main list, the extra one and the cloud one, joined. */
export const oidcClientSecrets = (view: {
  readonly IDENTITY_OIDC_CLIENT_SECRETS: string;
  readonly IDENTITY_OIDC_CLIENT_SECRETS_EXTRA?: string | undefined;
  readonly IDENTITY_OIDC_CLIENT_SECRETS_CLOUD?: string | undefined;
}): string =>
  [
    view.IDENTITY_OIDC_CLIENT_SECRETS,
    view.IDENTITY_OIDC_CLIENT_SECRETS_EXTRA ?? '',
    view.IDENTITY_OIDC_CLIENT_SECRETS_CLOUD ?? '',
  ]
    .map((value) => value.trim())
    .filter((value) => value !== '')
    .join(',');

export interface OidcClient {
  readonly clientId: string;
  /** The Identity organisation key the client is bound to, or `*`: the ones granted in data. */
  readonly organisation: string;
  readonly redirectUris: readonly string[];
  readonly secret: string;
}

const CLIENT_ID = /^[a-z0-9][a-z0-9-]{2,63}$/;
const ORGANISATION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SECRET = /^[A-Za-z0-9_-]{32,256}$/;

/** The clients as configured, or a list of problems. Pure: shared by startup and the service. */
export const parseOidcClients = (
  clients: string,
  secrets: string,
): { readonly clients: readonly OidcClient[]; readonly problems: readonly string[] } => {
  const problems: string[] = [];
  const secretOf = new Map<string, string>();
  for (const entry of secrets
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part !== '')) {
    const at = entry.indexOf('=');
    const id = at < 0 ? '' : entry.slice(0, at).trim();
    const value = at < 0 ? '' : entry.slice(at + 1).trim();
    if (!CLIENT_ID.test(id) || !SECRET.test(value)) {
      problems.push(
        'IDENTITY_OIDC_CLIENT_SECRETS: every entry is client_id=<32+ base64url characters>.',
      );
      continue;
    }
    if (secretOf.has(id)) problems.push(`IDENTITY_OIDC_CLIENT_SECRETS: ${id} is listed twice.`);
    secretOf.set(id, value);
  }

  const parsed: OidcClient[] = [];
  const named = new Set<string>();
  for (const entry of clients
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part !== '')) {
    const [id = '', organisation = '', uris = ''] = entry.split('|').map((part) => part.trim());
    if (!CLIENT_ID.test(id)) {
      problems.push('IDENTITY_OIDC_CLIENTS: a client id is 3-64 characters of a-z, 0-9 and -.');
      continue;
    }
    named.add(id);
    if (organisation !== ANY_ORGANISATION && !ORGANISATION.test(organisation)) {
      problems.push(`IDENTITY_OIDC_CLIENTS: ${id} names no organisation key.`);
      continue;
    }
    const redirectUris = uris.split(/\s+/).filter((uri) => uri !== '');
    if (redirectUris.length === 0) {
      problems.push(`IDENTITY_OIDC_CLIENTS: ${id} has no redirect URI.`);
      continue;
    }
    for (const uri of redirectUris) {
      if (!isRedirectUri(uri)) {
        problems.push(
          `IDENTITY_OIDC_CLIENTS: ${id} redirect URI is not an absolute http(s) URL without a fragment or credentials.`,
        );
      }
    }
    if (parsed.some((client) => client.clientId === id)) {
      problems.push(`IDENTITY_OIDC_CLIENTS: ${id} is listed twice.`);
      continue;
    }
    const secret = secretOf.get(id);
    if (secret === undefined) {
      problems.push(`IDENTITY_OIDC_CLIENT_SECRETS: ${id} has no secret.`);
      continue;
    }
    parsed.push({ clientId: id, organisation, redirectUris, secret });
  }
  for (const id of secretOf.keys()) {
    if (!named.has(id)) {
      problems.push(`IDENTITY_OIDC_CLIENT_SECRETS: ${id} is not a configured client.`);
    }
  }
  return { clients: parsed, problems };
};

const isRedirectUri = (uri: string): boolean => {
  try {
    const url = new URL(uri);
    return (
      (url.protocol === 'https:' || url.protocol === 'http:') &&
      url.hash === '' &&
      url.username === '' &&
      url.password === '' &&
      url.href === uri
    );
  } catch {
    return false;
  }
};

interface OidcView {
  readonly MUNAXA_ENV: string;
  readonly MUNAXA_TOKEN_AUDIENCE: readonly string[];
  readonly MUNAXA_SIGNING_SECRET: string;
  readonly IDENTITY_SIGNING_PRIVATE_KEY: string;
  readonly MFA_ENCRYPTION_KEYS: string;
  readonly IDENTITY_SSO_MICROSOFT_CLIENT_SECRET: string;
  readonly IDENTITY_SSO_GOOGLE_CLIENT_SECRET: string;
  readonly IDENTITY_OIDC_PROVIDER: 'enabled' | 'disabled';
  readonly IDENTITY_OIDC_CLIENTS: string;
  readonly IDENTITY_OIDC_CLIENT_SECRETS: string;
  readonly IDENTITY_OIDC_CLIENT_SECRETS_EXTRA?: string | undefined;
  readonly IDENTITY_OIDC_CLIENT_SECRETS_CLOUD?: string | undefined;
  readonly IDENTITY_OIDC_CODE_TTL: number;
  readonly IDENTITY_OIDC_ID_TOKEN_TTL: number;
  readonly IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled' | 'disabled';
  readonly IDENTITY_OIDC_INVITE_TTL: number;
  readonly IDENTITY_OIDC_INVITE_CLIENTS: string;
  readonly IDENTITY_OIDC_ORGANISATION_CLIENTS: string;
  readonly IDENTITY_CONTROL_APPROVAL_KEY: string;
  readonly IDENTITY_PASSWORD_RESET: 'enabled' | 'disabled';
}

export const oidcProviderIssues = (resolved: OidcView): { key: string; problem: string }[] => {
  const issues: { key: string; problem: string }[] = [];
  const approvalKey = resolved.IDENTITY_CONTROL_APPROVAL_KEY.trim();
  if (approvalKey !== '' && !approvalKey.startsWith('-----BEGIN PUBLIC KEY-----')) {
    issues.push({
      key: 'IDENTITY_CONTROL_APPROVAL_KEY',
      problem: "is not a PEM public key (Control's, from /api/v1/licensing/public-keys).",
    });
  }
  if (resolved.IDENTITY_OIDC_CODE_TTL < 10_000 || resolved.IDENTITY_OIDC_CODE_TTL > 600_000) {
    issues.push({ key: 'IDENTITY_OIDC_CODE_TTL', problem: 'must be between 10s and 10m.' });
  }
  if (
    resolved.IDENTITY_OIDC_ID_TOKEN_TTL < 60_000 ||
    resolved.IDENTITY_OIDC_ID_TOKEN_TTL > 3_600_000
  ) {
    issues.push({ key: 'IDENTITY_OIDC_ID_TOKEN_TTL', problem: 'must be between 1m and 1h.' });
  }
  if (
    resolved.IDENTITY_OIDC_INVITE_TTL < 60 * 60 * 1_000 ||
    resolved.IDENTITY_OIDC_INVITE_TTL > 7 * 24 * 60 * 60 * 1_000
  ) {
    issues.push({ key: 'IDENTITY_OIDC_INVITE_TTL', problem: 'must be between 1h and 7d.' });
  }
  if (resolved.IDENTITY_OIDC_ACCOUNT_INVITES === 'enabled') {
    if (resolved.IDENTITY_OIDC_PROVIDER !== 'enabled') {
      issues.push({
        key: 'IDENTITY_OIDC_ACCOUNT_INVITES',
        problem: 'needs IDENTITY_OIDC_PROVIDER=enabled: invitations come from OIDC clients.',
      });
    }
    if (resolved.IDENTITY_PASSWORD_RESET !== 'enabled') {
      issues.push({
        key: 'IDENTITY_OIDC_ACCOUNT_INVITES',
        problem:
          'needs IDENTITY_PASSWORD_RESET=enabled: an invitation is a link to the password page.',
      });
    }
  }
  if (resolved.IDENTITY_OIDC_PROVIDER === 'disabled') return issues;

  const { clients, problems } = parseOidcClients(
    resolved.IDENTITY_OIDC_CLIENTS,
    oidcClientSecrets(resolved),
  );
  for (const problem of problems) {
    const [key = 'IDENTITY_OIDC_CLIENTS', ...rest] = problem.split(': ');
    issues.push({ key, problem: rest.join(': ') });
  }
  if (clients.length === 0 && problems.length === 0) {
    issues.push({
      key: 'IDENTITY_OIDC_CLIENTS',
      problem: 'is empty while IDENTITY_OIDC_PROVIDER=enabled. Configure a client or disable it.',
    });
  }
  const production = resolved.MUNAXA_ENV === 'production';
  for (const client of clients) {
    // An id token for a client whose id is also an access-token audience would be accepted by
    // that product as an access token. The two namespaces must never meet.
    if (resolved.MUNAXA_TOKEN_AUDIENCE.includes(client.clientId)) {
      issues.push({
        key: 'IDENTITY_OIDC_CLIENTS',
        problem: `${client.clientId} is also an access-token audience (IDENTITY_AUTH_AUDIENCE). Use another client id.`,
      });
    }
    if (production && client.redirectUris.some((uri) => !uri.startsWith('https://'))) {
      issues.push({
        key: 'IDENTITY_OIDC_CLIENTS',
        problem: `${client.clientId} redirect URIs must be https in production.`,
      });
    }
    const bytes = Buffer.from(client.secret, 'utf8');
    if (
      reusesSecret(bytes, resolved.MUNAXA_SIGNING_SECRET) ||
      reusesSecret(bytes, resolved.IDENTITY_SIGNING_PRIVATE_KEY) ||
      resolved.MFA_ENCRYPTION_KEYS.includes(client.secret) ||
      [resolved.IDENTITY_SSO_MICROSOFT_CLIENT_SECRET, resolved.IDENTITY_SSO_GOOGLE_CLIENT_SECRET]
        .map((value) => value.trim())
        .includes(client.secret)
    ) {
      issues.push({
        key: 'IDENTITY_OIDC_CLIENT_SECRETS',
        problem: `${client.clientId} uses another secret this service holds. It must be its own.`,
      });
    }
  }
  const secrets = clients.map((client) => client.secret);
  if (new Set(secrets).size !== secrets.length) {
    issues.push({
      key: 'IDENTITY_OIDC_CLIENT_SECRETS',
      problem: 'two clients share a secret. Each must be its own.',
    });
  }
  const inviters = inviteClientIds(resolved.IDENTITY_OIDC_INVITE_CLIENTS);
  if (resolved.IDENTITY_OIDC_ACCOUNT_INVITES === 'enabled' && inviters.length === 0) {
    issues.push({
      key: 'IDENTITY_OIDC_INVITE_CLIENTS',
      problem:
        'is empty while IDENTITY_OIDC_ACCOUNT_INVITES=enabled. Name the clients that may invite.',
    });
  }
  for (const id of inviters) {
    const client = clients.find((candidate) => candidate.clientId === id);
    if (client === undefined) {
      issues.push({
        key: 'IDENTITY_OIDC_INVITE_CLIENTS',
        problem: `${id} is not a configured client.`,
      });
      continue;
    }
    // An inviting client may share its organisation with other products' clients (owner decision,
    // 30 Nov 2026, ADR-0010): a customer with several products keeps one organisation. Each product
    // still decides access by its own roles; a product that provisions every member of the
    // organisation on first sign-in (Docs JIT) is configured to, by that customer.
  }
  for (const id of inviteClientIds(resolved.IDENTITY_OIDC_ORGANISATION_CLIENTS)) {
    const client = clients.find((candidate) => candidate.clientId === id);
    if (client === undefined) {
      issues.push({
        key: 'IDENTITY_OIDC_ORGANISATION_CLIENTS',
        problem: `${id} is not a configured client.`,
      });
    } else if (!servesManyOrganisations(client)) {
      issues.push({
        key: 'IDENTITY_OIDC_ORGANISATION_CLIENTS',
        problem: `${id} is bound to one organisation. Only a client with organisation * may create organisations.`,
      });
    }
  }
  return issues;
};
