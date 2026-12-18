import { generateKeyPairSync, randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { loadEnvironment } from './environment.js';
import { oidcClientSecrets, parseOidcClients } from './oidc-provider.js';

const EC_KEY = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
}).privateKey;

const complete: Record<string, string> = {
  NODE_ENV: 'development',
  IDENTITY_SIGNING_SECRET: 'a-development-signing-secret-at-least-32-chars',
  DATABASE_URL: 'postgresql://identity_app:pw@localhost:5432/identity',
  IDENTITY_BASE_URL: 'http://localhost:4001',
  IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
  IDENTITY_SIGNING_KID: 'identity-dev-2026-09',
  IDENTITY_SIGNING_PRIVATE_KEY: EC_KEY,
  CSRF_TRUSTED_ORIGINS: 'http://localhost:3001',
};

const secret = () => randomBytes(32).toString('base64url');
const REDIRECT = 'https://docs.example/auth/federation/callback';
const enabled = (clients: string, secrets: string) => ({
  ...complete,
  IDENTITY_OIDC_PROVIDER: 'enabled',
  IDENTITY_OIDC_CLIENTS: clients,
  IDENTITY_OIDC_CLIENT_SECRETS: secrets,
});

describe('Identity as an OIDC provider: configuration', () => {
  it('is off by default', () => {
    expect(loadEnvironment(complete).IDENTITY_OIDC_PROVIDER).toBe('disabled');
  });

  it('parses clients bound to one organisation each, with several redirect URIs', () => {
    const a = secret();
    const b = secret();
    const parsed = parseOidcClients(
      `docs-acme|acme|${REDIRECT} https://docs.example/other; school|acme|https://school.example/cb`,
      `docs-acme=${a},school=${b}`,
    );
    expect(parsed.problems).toEqual([]);
    expect(parsed.clients).toEqual([
      {
        clientId: 'docs-acme',
        organisation: 'acme',
        redirectUris: [REDIRECT, 'https://docs.example/other'],
        secret: a,
      },
      {
        clientId: 'school',
        organisation: 'acme',
        redirectUris: ['https://school.example/cb'],
        secret: b,
      },
    ]);
    expect(() =>
      loadEnvironment(enabled(`docs-acme|acme|${REDIRECT}`, `docs-acme=${a}`)),
    ).not.toThrow();
  });

  it.each([
    ['enabled with no client', '', ''],
    ['a client without a secret', `docs|acme|${REDIRECT}`, ''],
    ['a secret for no client', `docs|acme|${REDIRECT}`, `docs=${secret()},stray=${secret()}`],
    ['a short secret', `docs|acme|${REDIRECT}`, 'docs=short'],
    ['a redirect URI with a fragment', `docs|acme|${REDIRECT}#x`, `docs=${secret()}`],
    ['a relative redirect URI', 'docs|acme|/callback', `docs=${secret()}`],
    ['no organisation', `docs||${REDIRECT}`, `docs=${secret()}`],
    [
      'a client id that is also an access-token audience',
      `munaxa-work|acme|${REDIRECT}`,
      `munaxa-work=${secret()}`,
    ],
  ])('refuses %s', (_name, clients, secrets) => {
    expect(() => loadEnvironment(enabled(clients, secrets))).toThrowError(/IDENTITY_OIDC/);
  });

  it('refuses two clients sharing one secret, and a secret this service already holds', () => {
    const shared = secret();
    expect(() =>
      loadEnvironment(
        enabled(
          `a-one|acme|${REDIRECT}; b-two|acme|${REDIRECT}`,
          `a-one=${shared},b-two=${shared}`,
        ),
      ),
    ).toThrowError(/share a secret/);
    const signing = 'a-development-signing-secret-at-least-32-chars';
    expect(() => loadEnvironment(enabled(`docs|acme|${REDIRECT}`, `docs=${signing}`))).toThrowError(
      /must be its own/,
    );
  });

  it('joins the extra client secrets, one relying party per secret, and refuses one in both', () => {
    const school = secret();
    const docs = secret();
    const clients = `school-a|acme|${REDIRECT}; docs-acme|acme|${REDIRECT}`;
    const environment = loadEnvironment({
      ...enabled(clients, `school-a=${school}`),
      IDENTITY_OIDC_CLIENT_SECRETS_EXTRA: `docs-acme=${docs}`,
    });
    const parsed = parseOidcClients(
      environment.IDENTITY_OIDC_CLIENTS,
      oidcClientSecrets(environment),
    );
    expect(parsed.problems).toEqual([]);
    expect(parsed.clients.map((client) => [client.clientId, client.secret])).toEqual([
      ['school-a', school],
      ['docs-acme', docs],
    ]);
    expect(() =>
      loadEnvironment({
        ...enabled(clients, `school-a=${school},docs-acme=${docs}`),
        IDENTITY_OIDC_CLIENT_SECRETS_EXTRA: `docs-acme=${docs}`,
      }),
    ).toThrowError(/docs-acme is listed twice/);
    expect(() => loadEnvironment(enabled(clients, `school-a=${school}`))).toThrowError(
      /docs-acme has no secret/,
    );
  });

  it('joins the cloud client secrets too, from their own entry', () => {
    const school = secret();
    const docs = secret();
    const work = secret();
    const clients = `school-a|acme|${REDIRECT}; docs-acme|acme|${REDIRECT}; work-nonprod|*|${REDIRECT}`;
    const environment = loadEnvironment({
      ...enabled(clients, `school-a=${school}`),
      IDENTITY_OIDC_CLIENT_SECRETS_EXTRA: `docs-acme=${docs}`,
      IDENTITY_OIDC_CLIENT_SECRETS_CLOUD: `work-nonprod=${work}`,
    });
    const parsed = parseOidcClients(
      environment.IDENTITY_OIDC_CLIENTS,
      oidcClientSecrets(environment),
    );
    expect(parsed.problems).toEqual([]);
    expect(parsed.clients.map((client) => client.clientId)).toEqual([
      'school-a',
      'docs-acme',
      'work-nonprod',
    ]);
    expect(() =>
      loadEnvironment({
        ...enabled(clients, `school-a=${school},work-nonprod=${work}`),
        IDENTITY_OIDC_CLIENT_SECRETS_EXTRA: `docs-acme=${docs}`,
        IDENTITY_OIDC_CLIENT_SECRETS_CLOUD: `work-nonprod=${work}`,
      }),
    ).toThrowError(/work-nonprod is listed twice/);
  });

  it('requires https redirect URIs in production', () => {
    const problems = parseOidcClients(`docs|acme|http://docs.example/cb`, `docs=${secret()}`);
    expect(problems.problems).toEqual([]);
    expect(() =>
      loadEnvironment({
        ...enabled(`docs|acme|http://docs.example/cb`, `docs=${secret()}`),
        NODE_ENV: 'production',
      }),
    ).toThrowError(/docs redirect URIs must be https in production/);
  });

  it('never prints a client secret', () => {
    const value = secret();
    try {
      loadEnvironment(enabled(`docs|acme|${REDIRECT}#frag`, `docs=${value}`));
      expect.unreachable();
    } catch (error) {
      expect(String((error as Error).message)).not.toContain(value);
    }
  });
});

describe('account invitations: configuration', () => {
  const refusal = (source: Record<string, string>): string => {
    try {
      loadEnvironment(source);
      return '';
    } catch (error) {
      return String((error as Error).message);
    }
  };
  const clients = () => enabled(`school-acme|acme|${REDIRECT}`, `school-acme=${secret()}`);

  it('is off by default, with a 72 hour link', () => {
    const env = loadEnvironment(clients());
    expect(env.IDENTITY_OIDC_ACCOUNT_INVITES).toBe('disabled');
    expect(env.IDENTITY_OIDC_INVITE_TTL).toBe(72 * 60 * 60 * 1_000);
  });

  it('needs the provider on, because invitations come from its clients', () => {
    expect(refusal({ ...complete, IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled' })).toContain(
      'IDENTITY_OIDC_ACCOUNT_INVITES: needs IDENTITY_OIDC_PROVIDER=enabled',
    );
  });

  it('needs password recovery on, because the invitation is a recovery link', () => {
    expect(
      refusal({
        ...clients(),
        IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled',
        IDENTITY_OIDC_INVITE_CLIENTS: 'school-acme',
        IDENTITY_PASSWORD_RESET: 'disabled',
      }),
    ).toContain('IDENTITY_OIDC_ACCOUNT_INVITES: needs IDENTITY_PASSWORD_RESET=enabled');
    expect(
      loadEnvironment({
        ...clients(),
        IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled',
        IDENTITY_OIDC_INVITE_CLIENTS: 'school-acme',
      }),
    ).toBeDefined();
  });

  it('needs the inviting clients named, each a configured client', () => {
    expect(refusal({ ...clients(), IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled' })).toContain(
      'IDENTITY_OIDC_INVITE_CLIENTS: is empty',
    );
    expect(
      refusal({
        ...clients(),
        IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled',
        IDENTITY_OIDC_INVITE_CLIENTS: 'school-other',
      }),
    ).toContain('school-other is not a configured client');
  });

  it('lets an inviting client share its organisation with other clients (ADR-0010)', () => {
    for (const organisation of ['acme', 'Acme']) {
      const shared = enabled(
        `school-acme|${organisation}|${REDIRECT};docs-acme|acme|${REDIRECT}`,
        `school-acme=${secret()},docs-acme=${secret()}`,
      );
      expect(
        refusal({
          ...shared,
          IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled',
          IDENTITY_OIDC_INVITE_CLIENTS: 'school-acme',
        }),
      ).not.toContain('shares organisation');
    }
  });

  it('keeps the link between an hour and a week', () => {
    for (const ttl of ['30m', '8d']) {
      expect(refusal({ ...clients(), IDENTITY_OIDC_INVITE_TTL: ttl })).toContain(
        'IDENTITY_OIDC_INVITE_TTL',
      );
    }
    expect(
      loadEnvironment({ ...clients(), IDENTITY_OIDC_INVITE_TTL: '7d' }).IDENTITY_OIDC_INVITE_TTL,
    ).toBe(7 * 24 * 60 * 60 * 1_000);
  });

  it('accepts a multi-organisation client (organisation *), which may invite and create organisations', () => {
    const many = enabled(`school-nonprod|*|${REDIRECT}`, `school-nonprod=${secret()}`);
    const loaded = loadEnvironment({
      ...many,
      IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled',
      IDENTITY_OIDC_INVITE_CLIENTS: 'school-nonprod',
      IDENTITY_OIDC_ORGANISATION_CLIENTS: 'school-nonprod',
    });
    expect(loaded.IDENTITY_OIDC_ORGANISATION_CLIENTS).toBe('school-nonprod');
    expect(
      parseOidcClients(many.IDENTITY_OIDC_CLIENTS, many.IDENTITY_OIDC_CLIENT_SECRETS).clients[0],
    ).toMatchObject({ clientId: 'school-nonprod', organisation: '*' });
  });

  it('lets only a configured multi-organisation client create organisations', () => {
    expect(refusal({ ...clients(), IDENTITY_OIDC_ORGANISATION_CLIENTS: 'school-acme' })).toContain(
      'IDENTITY_OIDC_ORGANISATION_CLIENTS: school-acme is bound to one organisation',
    );
    expect(refusal({ ...clients(), IDENTITY_OIDC_ORGANISATION_CLIENTS: 'school-other' })).toContain(
      'IDENTITY_OIDC_ORGANISATION_CLIENTS: school-other is not a configured client',
    );
  });
});
