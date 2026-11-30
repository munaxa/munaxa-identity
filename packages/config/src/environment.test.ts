import { generateKeyPairSync, randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { loadEnvironment, describeEnvironment } from './environment.js';
import { isLoopbackHost, redactRedisUrl } from './redis-url.js';
import { WORK_PRIVILEGED_ROLES } from './work-roles.js';

/** A production cache URL of the approved shape: TLS, a generated password (never a real token). */
const CACHE_PASSWORD = randomBytes(24).toString('base64url');
const CACHE_URL = `rediss://:${CACHE_PASSWORD}@cache.example.internal:6379`;

/**
 * What this suite is actually about: a misconfigured authentication authority must refuse to
 * start, and must say everything that is wrong in one breath. The alternative — a service that
 * boots and mints tokens nobody can verify — is indistinguishable from an outage and takes an
 * afternoon to diagnose.
 */

/**
 * A real key, generated when the suite runs rather than written down.
 *
 * The configuration refuses anything that is not a PEM private key, so this branch cannot be
 * reached with a placeholder — which is the point of refusing it. Generating one here keeps
 * key-shaped material out of the repository entirely, so the CI check for a committed key can be a
 * blunt search rather than a list of exceptions.
 */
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

describe('a complete environment', () => {
  it('resolves, with the platform owning the security defaults', () => {
    const env = loadEnvironment(complete);

    expect(env.MUNAXA_ACCESS_TOKEN_TTL).toBe(900_000);
    expect(env.MUNAXA_REFRESH_TOKEN_TTL).toBe(2_592_000_000);
    expect(env.MUNAXA_SESSION_IDLE_TIMEOUT).toBe(900_000);
    expect(env.MUNAXA_SESSION_ABSOLUTE_TIMEOUT).toBe(43_200_000);
    expect(env.MUNAXA_PASSWORD_MIN_LENGTH).toBe(12);
    expect(env.IDENTITY_SIGNING_ALGORITHM).toBe('ES256');
  });

  it('reads the issuer and the audience from the names an operator sets', () => {
    const env = loadEnvironment(complete);

    expect(env.MUNAXA_TOKEN_ISSUER).toBe('http://localhost:4001');
    expect(env.MUNAXA_TOKEN_AUDIENCE).toEqual(['munaxa-work']);
  });
});

describe('the proxies in front', () => {
  it('trusts none unless told how many there are', () => {
    expect(loadEnvironment(complete).TRUST_PROXY_HOPS).toBe(0);
  });

  it('takes the count an operator sets behind a load balancer', () => {
    expect(loadEnvironment({ ...complete, TRUST_PROXY_HOPS: '1' }).TRUST_PROXY_HOPS).toBe(1);
  });

  it('refuses a count that is not a small whole number', () => {
    expect(() => loadEnvironment({ ...complete, TRUST_PROXY_HOPS: '-1' })).toThrow(
      /TRUST_PROXY_HOPS/,
    );
    expect(() => loadEnvironment({ ...complete, TRUST_PROXY_HOPS: 'true' })).toThrow(
      /TRUST_PROXY_HOPS/,
    );
  });
});

describe('what it refuses', () => {
  const rejects = (overrides: Record<string, string | undefined>, expected: RegExp): void => {
    expect(() => loadEnvironment({ ...complete, ...overrides })).toThrowError(expected);
  };

  it('a public key where the private half belongs', () => {
    rejects(
      {
        IDENTITY_SIGNING_PRIVATE_KEY: `-----BEGIN PUBLIC KEY-----\n${'A'.repeat(120)}\n-----END PUBLIC KEY-----`,
      },
      /public key/,
    );
  });

  it('anything that is not a PEM private key', () => {
    rejects({ IDENTITY_SIGNING_PRIVATE_KEY: 'x'.repeat(120) }, /not a PEM private key/);
  });

  it('an issuer that is not an absolute URL', () => {
    rejects({ IDENTITY_BASE_URL: 'identity.example' }, /absolute URL/);
  });

  it('an empty audience', () => {
    rejects({ IDENTITY_AUTH_AUDIENCE: '' }, /at least one audience/);
  });

  it('no trusted origin, because empty accepts every cross-site post', () => {
    rejects({ CSRF_TRUSTED_ORIGINS: '' }, /every cross-site post/);
  });

  it('a symmetric algorithm, which would hand Munaxa Work the minting key', () => {
    rejects({ IDENTITY_SIGNING_ALGORITHM: 'HS256' }, /IDENTITY_SIGNING_ALGORITHM/);
  });

  it('a missing database URL', () => {
    rejects({ DATABASE_URL: undefined }, /DATABASE_URL/);
  });

  it('reports every problem at once, not one per restart', () => {
    let message = '';
    try {
      loadEnvironment({ NODE_ENV: 'development' });
    } catch (error) {
      message = error instanceof Error ? error.message : String(error);
    }
    for (const key of ['DATABASE_URL', 'IDENTITY_SIGNING_KID', 'IDENTITY_SIGNING_PRIVATE_KEY']) {
      expect(message).toContain(key);
    }
  });
});

describe('production fails closed', () => {
  const production = {
    ...complete,
    NODE_ENV: 'production',
    IDENTITY_BASE_URL: 'https://id.example',
    // No production email transport exists yet, so production must say recovery is off.
    // `password-recovery.test.ts` covers what happens when it does not.
    IDENTITY_PASSWORD_RESET: 'disabled',
  };

  it('requires https for the issuer', () => {
    expect(() =>
      loadEnvironment({ ...production, IDENTITY_BASE_URL: 'http://id.example' }),
    ).toThrowError(/https in production/);
  });

  it('requires Redis, because without it lockout is silently disabled', () => {
    expect(() => loadEnvironment(production)).toThrowError(/login lockout is disabled/);
  });

  it('refuses pretty logging', () => {
    expect(() =>
      loadEnvironment({ ...production, REDIS_URL: CACHE_URL, LOG_PRETTY: 'true' }),
    ).toThrowError(/LOG_PRETTY/);
  });

  it('requires the MFA key ring', () => {
    expect(() => loadEnvironment({ ...production, REDIS_URL: CACHE_URL })).toThrowError(
      /MFA_ENCRYPTION_KEYS: is required in production/,
    );
  });

  it('accepts a complete production environment', () => {
    expect(() =>
      loadEnvironment({
        ...production,
        REDIS_URL: CACHE_URL,
        ...MFA,
        IDENTITY_PRODUCT_CREDENTIAL_WORK: 'w'.repeat(40),
      }),
    ).not.toThrow();
  });

  it('binds the organisation role API to its product, or has it off (Work review M-4)', () => {
    const base = { ...production, REDIS_URL: CACHE_URL, ...MFA };
    expect(() => loadEnvironment(base)).toThrowError(
      /IDENTITY_PRODUCT_CREDENTIAL_WORK: is required in production/,
    );
    expect(
      loadEnvironment({ ...base, IDENTITY_ORGANISATION_API: 'disabled' }).IDENTITY_ORGANISATION_API,
    ).toBe('disabled');
    expect(() =>
      loadEnvironment({ ...base, IDENTITY_PRODUCT_CREDENTIAL_WORK: 'short' }),
    ).toThrowError(/at least 32 characters/);
  });
});

describe('the organisation role API outside production', () => {
  it('is on, with no product credential required, until one is configured', () => {
    const env = loadEnvironment(complete);
    expect([env.IDENTITY_ORGANISATION_API, env.IDENTITY_PRODUCT_CREDENTIAL_WORK]).toEqual([
      'enabled',
      '',
    ]);
  });

  it('never shows the credential when the configuration is rendered', () => {
    const credential = `cred-${randomBytes(24).toString('base64url')}`;
    const described = JSON.stringify(
      describeEnvironment(
        loadEnvironment({ ...complete, IDENTITY_PRODUCT_CREDENTIAL_WORK: credential }),
      ),
    );
    expect(described).not.toContain(credential);
  });

  it('takes a next credential for a rotation, but only beside a different current one (N-1)', () => {
    const current = randomBytes(32).toString('base64url');
    const next = randomBytes(32).toString('base64url');
    const env = loadEnvironment({
      ...complete,
      IDENTITY_PRODUCT_CREDENTIAL_WORK: current,
      IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT: next,
    });
    expect(env.IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT).toBe(next);
    expect(JSON.stringify(describeEnvironment(env))).not.toContain(next);
    expect(() =>
      loadEnvironment({ ...complete, IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT: next }),
    ).toThrowError(/IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT: is set while/);
    expect(() =>
      loadEnvironment({
        ...complete,
        IDENTITY_PRODUCT_CREDENTIAL_WORK: current,
        IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT: current,
      }),
    ).toThrowError(/equals the current credential/);
    expect(() =>
      loadEnvironment({
        ...complete,
        IDENTITY_PRODUCT_CREDENTIAL_WORK: current,
        IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT: 'short',
      }),
    ).toThrowError(/IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT: must be at least 32/);
  });
});

const MFA_KEY = randomBytes(32).toString('base64url');
const MFA = { MFA_ENCRYPTION_KEYS: `mfa-1=${MFA_KEY}`, MFA_ENCRYPTION_PRIMARY_KID: 'mfa-1' };

describe('the MFA key ring', () => {
  it('is optional in development, where MFA is then unavailable', () => {
    const env = loadEnvironment(complete);
    expect(env.MFA_ENCRYPTION_KEYS).toBe('');
  });

  it('resolves a ring with a primary and a retired key', () => {
    const retired = randomBytes(32).toString('base64');
    const env = loadEnvironment({
      ...complete,
      MFA_ENCRYPTION_KEYS: `mfa-1=${MFA_KEY}, mfa-0=${retired}`,
      MFA_ENCRYPTION_PRIMARY_KID: 'mfa-1',
    });
    expect(env.MFA_ENCRYPTION_PRIMARY_KID).toBe('mfa-1');
  });

  it('refuses a key that is not 32 bytes, without echoing it', () => {
    const short = randomBytes(16).toString('base64url');
    let message = '';
    try {
      loadEnvironment({
        ...complete,
        MFA_ENCRYPTION_KEYS: `k=${short}`,
        MFA_ENCRYPTION_PRIMARY_KID: 'k',
      });
    } catch (error) {
      message = String(error);
    }
    expect(message).toMatch(/key k is not 32 bytes/);
    expect(message).not.toContain(short);
  });

  it('refuses a ring with no primary, or a primary it does not contain', () => {
    expect(() =>
      loadEnvironment({ ...complete, MFA_ENCRYPTION_KEYS: `a=${MFA_KEY}` }),
    ).toThrowError(/MFA_ENCRYPTION_PRIMARY_KID: is required/);
    expect(() =>
      loadEnvironment({
        ...complete,
        MFA_ENCRYPTION_KEYS: `a=${MFA_KEY}`,
        MFA_ENCRYPTION_PRIMARY_KID: 'b',
      }),
    ).toThrowError(/names b, which is not a key/);
  });

  it('refuses duplicate key ids and malformed entries', () => {
    expect(() =>
      loadEnvironment({
        ...complete,
        MFA_ENCRYPTION_KEYS: `a=${MFA_KEY},a=${MFA_KEY}`,
        MFA_ENCRYPTION_PRIMARY_KID: 'a',
      }),
    ).toThrowError(/more than once/);
    expect(() =>
      loadEnvironment({
        ...complete,
        MFA_ENCRYPTION_KEYS: MFA_KEY,
        MFA_ENCRYPTION_PRIMARY_KID: 'a',
      }),
    ).toThrowError(/not of the form kid=key/);
  });

  it('refuses a repeated-byte key', () => {
    expect(() =>
      loadEnvironment({
        ...complete,
        MFA_ENCRYPTION_KEYS: `a=${Buffer.alloc(32, 7).toString('base64')}`,
        MFA_ENCRYPTION_PRIMARY_KID: 'a',
      }),
    ).toThrowError(/repeated byte/);
  });

  it('refuses the signing secret — the refresh-token pepper — as the MFA key', () => {
    const pepper = randomBytes(32);
    expect(() =>
      loadEnvironment({
        ...complete,
        IDENTITY_SIGNING_SECRET: pepper.toString('base64url'),
        MFA_ENCRYPTION_KEYS: `a=${pepper.toString('base64url')}`,
        MFA_ENCRYPTION_PRIMARY_KID: 'a',
      }),
    ).toThrowError(/is IDENTITY_SIGNING_SECRET/);
    const textual = 'p'.repeat(16) + 'q'.repeat(16);
    expect(() =>
      loadEnvironment({
        ...complete,
        IDENTITY_SIGNING_SECRET: textual,
        MFA_ENCRYPTION_KEYS: `a=${Buffer.from(textual).toString('base64')}`,
        MFA_ENCRYPTION_PRIMARY_KID: 'a',
      }),
    ).toThrowError(/is IDENTITY_SIGNING_SECRET/);
  });

  it('is read from a secret file and never rendered', () => {
    const env = loadEnvironment(
      {
        ...complete,
        MFA_ENCRYPTION_KEYS_FILE: '/run/secrets/mfa',
        MFA_ENCRYPTION_PRIMARY_KID: 'mfa-1',
      },
      (path) => {
        if (path !== '/run/secrets/mfa') throw new Error('no such file');
        return `mfa-1=${MFA_KEY}\n`;
      },
    );
    expect(env.MFA_ENCRYPTION_KEYS).toBe(`mfa-1=${MFA_KEY}`);
    expect(JSON.stringify(describeEnvironment(env))).not.toContain(MFA_KEY);
  });

  it('refuses MFA enforcement with nowhere to enrol', () => {
    expect(() => loadEnvironment({ ...complete, MFA_POLICY: 'all' })).toThrowError(
      /MFA_POLICY: is all, but MFA_ENCRYPTION_KEYS is empty/,
    );
  });

  it('refuses a privileged policy that names no privileged role', () => {
    expect(() =>
      loadEnvironment({ ...complete, ...MFA, MFA_POLICY: 'privileged', MFA_PRIVILEGED_ROLES: ',' }),
    ).toThrowError(/MFA_PRIVILEGED_ROLES: must name at least one role/);
    const env = loadEnvironment({
      ...complete,
      ...MFA,
      MFA_POLICY: 'privileged',
      MFA_PRIVILEGED_ROLES: 'control-operator-admin, work-admin',
    });
    expect(env.MFA_PRIVILEGED_ROLES).toEqual(['control-operator-admin', 'work-admin']);
  });

  it('defaults to a five-minute challenge with five attempts, and bounds the windows', () => {
    const env = loadEnvironment(complete);
    expect(env.MFA_POLICY).toBe('off');
    expect(env.MFA_CHALLENGE_TTL).toBe(300_000);
    expect(env.MFA_CHALLENGE_MAX_ATTEMPTS).toBe(5);
    expect(() => loadEnvironment({ ...complete, MFA_CHALLENGE_TTL: '1h' })).toThrowError(
      /MFA_CHALLENGE_TTL: must be between/,
    );
    expect(() => loadEnvironment({ ...complete, MFA_REAUTH_WINDOW: '10s' })).toThrowError(
      /MFA_REAUTH_WINDOW: must be between/,
    );
    expect(() => loadEnvironment({ ...complete, MFA_CHALLENGE_MAX_ATTEMPTS: '50' })).toThrow();
  });

  it('defaults the credential-route limits for a shared address, and refuses values below their floors', () => {
    const env = loadEnvironment(complete);
    expect(env.EDGE_LOGIN_PER_IP_LIMIT).toBe(300);
    expect(env.EDGE_LOGIN_PER_IDENTIFIER_LIMIT).toBe(20);
    expect(env.EDGE_PASSWORD_RESET_PER_IP_LIMIT).toBe(60);
    expect(env.EDGE_MFA_PER_IP_LIMIT).toBe(300);
    expect(env.EDGE_MFA_PER_SESSION_LIMIT).toBe(10);
    expect(env.PASSWORD_RESET_REQUESTS_PER_IP).toBe(30);
    expect(
      loadEnvironment({ ...complete, EDGE_LOGIN_PER_IP_LIMIT: '1200' }).EDGE_LOGIN_PER_IP_LIMIT,
    ).toBe(1200);
    // A typo must not hold a whole school to a handful of sign-ins.
    expect(() => loadEnvironment({ ...complete, EDGE_LOGIN_PER_IP_LIMIT: '10' })).toThrow(
      /EDGE_LOGIN_PER_IP_LIMIT/,
    );
    expect(() => loadEnvironment({ ...complete, EDGE_MFA_PER_SESSION_LIMIT: '1' })).toThrow(
      /EDGE_MFA_PER_SESSION_LIMIT/,
    );
    expect(() => loadEnvironment({ ...complete, PASSWORD_RESET_REQUESTS_PER_IP: 'many' })).toThrow(
      /PASSWORD_RESET_REQUESTS_PER_IP/,
    );
  });

  it('names a primary only when there is a ring', () => {
    expect(() => loadEnvironment({ ...complete, MFA_ENCRYPTION_PRIMARY_KID: 'a' })).toThrowError(
      /MFA_ENCRYPTION_KEYS is empty/,
    );
  });
});

describe('rendering the configuration', () => {
  it('never reveals the signing key or the signing secret', () => {
    const rendered = JSON.stringify(describeEnvironment(loadEnvironment(complete)));

    expect(rendered).not.toContain('BEGIN PRIVATE KEY');
    expect(rendered).not.toContain('a-development-signing-secret');
    expect(rendered).toContain('identity-dev-2026-09');
  });
});

describe('secrets mounted as files', () => {
  const files: Record<string, string> = {
    '/run/secrets/key': `${EC_KEY}\n`,
    '/run/secrets/db': 'postgresql://identity_app:mounted@db:5432/identity\n',
  };
  const read = (path: string): string => {
    const contents = files[path];
    if (contents === undefined) throw new Error(`no such file ${path}`);
    return contents;
  };

  it('reads a value from the file its _FILE variable names', () => {
    const env = loadEnvironment(
      {
        ...complete,
        IDENTITY_SIGNING_PRIVATE_KEY: undefined,
        IDENTITY_SIGNING_PRIVATE_KEY_FILE: '/run/secrets/key',
        DATABASE_URL: undefined,
        DATABASE_URL_FILE: '/run/secrets/db',
      },
      read,
    );

    expect(env.IDENTITY_SIGNING_PRIVATE_KEY.startsWith('-----BEGIN')).toBe(true);
    expect(env.DATABASE_URL).toBe('postgresql://identity_app:mounted@db:5432/identity');
  });

  it('strips the trailing newline every editor and `echo` adds', () => {
    const env = loadEnvironment(
      { ...complete, DATABASE_URL: undefined, DATABASE_URL_FILE: '/run/secrets/db' },
      read,
    );

    expect(env.DATABASE_URL.endsWith('\n')).toBe(false);
  });

  it('overrides an ambient value, because a mount is deliberate and an inherited variable is not', () => {
    // The rule that cost a staging afternoon when it ran the other way. Prisma's client loads a
    // `.env` at import time to resolve its own datasource, so `DATABASE_URL` is populated from a
    // development file before configuration is read at all. Preferring it meant the service
    // started, passed readiness, and answered every sign-in with a generic 401 — from the wrong
    // database, which is indistinguishable from a wrong password.
    const env = loadEnvironment(
      {
        ...complete,
        DATABASE_URL: 'postgresql://a-stray-dot-env@localhost:5432/development',
        DATABASE_URL_FILE: '/run/secrets/db',
      },
      read,
    );

    expect(env.DATABASE_URL).toBe('postgresql://identity_app:mounted@db:5432/identity');
  });

  it('still runs on a plain variable when no mount is named', () => {
    const env = loadEnvironment(
      { ...complete, DATABASE_URL: 'postgresql://direct@localhost:5432/x' },
      read,
    );

    expect(env.DATABASE_URL).toBe('postgresql://direct@localhost:5432/x');
  });

  it('refuses to start when the named mount is absent', () => {
    // The alternative is a service that runs without the secret it was configured to need, which
    // for a signing key means every token it issues is signed by something nobody chose.
    expect(() =>
      loadEnvironment(
        { ...complete, DATABASE_URL: undefined, DATABASE_URL_FILE: '/run/secrets/gone' },
        read,
      ),
    ).toThrowError(/could not be read/);
  });
});

describe('REDIS_URL in production (shared cache over TLS, or the loopback sidecar)', () => {
  const production = {
    ...complete,
    NODE_ENV: 'production',
    IDENTITY_BASE_URL: 'https://id.example',
    IDENTITY_PASSWORD_RESET: 'disabled',
    IDENTITY_ORGANISATION_API: 'disabled',
    ...MFA,
  };
  const password = randomBytes(24).toString('base64url');

  it('accepts the shared cache over TLS with a password', () => {
    expect(() => loadEnvironment({ ...production, REDIS_URL: CACHE_URL })).not.toThrow();
  });

  it('refuses plaintext to a network host', () => {
    expect(() =>
      loadEnvironment({
        ...production,
        REDIS_URL: `redis://:${password}@cache.example.internal:6379`,
      }),
    ).toThrowError(/must use rediss:\/\/ \(TLS\) in production for a host that is not loopback/);
  });

  it('refuses plaintext to a private address, which is still the network', () => {
    expect(() =>
      loadEnvironment({ ...production, REDIS_URL: `redis://:${password}@10.131.64.10:6379` }),
    ).toThrowError(/rediss:\/\//);
  });

  it('accepts the in-task sidecar on loopback without TLS', () => {
    for (const host of ['127.0.0.1', 'localhost', '[::1]']) {
      expect(() =>
        loadEnvironment({ ...production, REDIS_URL: `redis://:${password}@${host}:6379` }),
      ).not.toThrow();
    }
  });

  it('refuses a production URL without a password, loopback or not', () => {
    expect(() =>
      loadEnvironment({ ...production, REDIS_URL: 'rediss://cache.example.internal:6379' }),
    ).toThrowError(/must carry a password/);
    expect(() =>
      loadEnvironment({ ...production, REDIS_URL: 'redis://127.0.0.1:6379' }),
    ).toThrowError(/must carry a password/);
  });

  it('refuses connection options in a query string', () => {
    expect(() =>
      loadEnvironment({ ...production, REDIS_URL: `${CACHE_URL}?tls=false` }),
    ).toThrowError(/query string/);
  });

  it('refuses another scheme', () => {
    expect(() =>
      loadEnvironment({
        ...production,
        REDIS_URL: `https://:${password}@cache.example.internal:6379`,
      }),
    ).toThrowError(/must use redis:\/\/ \(loopback sidecar\) or rediss:\/\//);
  });

  it('never quotes the URL, which holds the password', () => {
    let message = '';
    try {
      loadEnvironment({
        ...production,
        REDIS_URL: `redis://:${password}@cache.example.internal:6379`,
      });
    } catch (error) {
      message = String((error as Error).message);
    }
    expect(message).toMatch(/REDIS_URL/);
    expect(message).not.toContain(password);
  });

  it('keeps development unchanged: plaintext and no password are fine outside production', () => {
    expect(() =>
      loadEnvironment({ ...complete, REDIS_URL: 'redis://cache.example.internal:6379' }),
    ).not.toThrow();
    expect(() =>
      loadEnvironment({ ...complete, REDIS_URL: 'redis://localhost:6379' }),
    ).not.toThrow();
  });

  it('treats only 127.0.0.0/8, ::1 and localhost as loopback', () => {
    expect(isLoopbackHost('127.0.0.1')).toBe(true);
    expect(isLoopbackHost('127.255.0.9')).toBe(true);
    expect(isLoopbackHost('[::1]')).toBe(true);
    expect(isLoopbackHost('LOCALHOST')).toBe(true);
    expect(isLoopbackHost('127.0.0.1.example.com')).toBe(false);
    expect(isLoopbackHost('128.0.0.1')).toBe(false);
    expect(isLoopbackHost('127.0.0.256')).toBe(false);
    expect(isLoopbackHost('localhost.example.com')).toBe(false);
    expect(isLoopbackHost('::ffff:127.0.0.1')).toBe(false);
    // Only canonical decimal octets.
    expect(isLoopbackHost('127.0.0.01')).toBe(false);
    expect(isLoopbackHost('0127.0.0.1')).toBe(false);
    expect(isLoopbackHost('127.0.0.0')).toBe(true);
  });

  it('refuses a blank REDIS_URL, which would give each task its own in-process store', () => {
    for (const blank of ['', '   ', '\t']) {
      expect(() => loadEnvironment({ ...production, REDIS_URL: blank })).toThrowError(
        /REDIS_URL.*is required in production/s,
      );
    }
  });

  it('never shows the store password when the configuration is described', () => {
    const described = describeEnvironment(loadEnvironment({ ...production, REDIS_URL: CACHE_URL }));
    const shown = String(described.MUNAXA_REDIS_URL);
    expect(shown).not.toContain(new URL(CACHE_URL).password);
    expect(shown).toMatch(/^rediss:\/\/\[redacted\]@/);
    expect(redactRedisUrl('not a url')).toBe('[redacted: not a valid URL]');
    expect(redactRedisUrl('redis://localhost:6379')).toBe('redis://localhost:6379');
    expect(redactRedisUrl(`redis://localhost:6379?password=${CACHE_PASSWORD}`)).toBe(
      'redis://localhost:6379',
    );
  });
});

describe('Munaxa Work grant transport and privileged roles (MW-012, H-5)', () => {
  it('leaves Work grants out of the token by default, and embeds them only when asked', () => {
    expect(loadEnvironment(complete).IDENTITY_TOKEN_PRODUCT_GRANTS).toBe('omit');
    expect(
      loadEnvironment({ ...complete, IDENTITY_TOKEN_PRODUCT_GRANTS: 'embed' })
        .IDENTITY_TOKEN_PRODUCT_GRANTS,
    ).toBe('embed');
    expect(() =>
      loadEnvironment({ ...complete, IDENTITY_TOKEN_PRODUCT_GRANTS: 'sometimes' }),
    ).toThrowError(/IDENTITY_TOKEN_PRODUCT_GRANTS/);
  });

  it('counts the Work administration roles as privileged unless told otherwise', () => {
    const env = loadEnvironment({ ...complete, ...MFA, MFA_POLICY: 'privileged' });
    expect(env.MFA_PRIVILEGED_ROLES).toEqual([...WORK_PRIVILEGED_ROLES]);
    expect(env.MFA_PRIVILEGED_ROLES).toContain('work-hr-admin');
    expect(env.MFA_PRIVILEGED_ROLES).not.toContain('work-employee');
    expect(env.MFA_PRIVILEGED_ROLES).not.toContain('work-manager');
  });
});
