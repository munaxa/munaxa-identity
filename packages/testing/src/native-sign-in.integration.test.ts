import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';

import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment, parseNativeClients } from '../../config/src/index.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';
import type { AuthService as AuthServiceType } from '../../../apps/api/src/auth/auth.service.js';
import type { SecurityStack } from '../../../apps/api/src/platform/security.js';

/**
 * Native app sign-in (RFC 8252 with PKCE, `NativeSignInService`) over real HTTP: exact redirect
 * URIs, PKCE S256 required and checked, single-use codes, a fresh sign-in, the device's own
 * session with rotating refresh tokens whose reuse ends the lineage, a checked organisation, and
 * off unless enabled.
 */

const DIST = new URL('../../../apps/api/dist/', import.meta.url);
if (!existsSync(new URL('application.js', DIST))) {
  throw new Error('apps/api/dist is missing: run `pnpm build` before the integration tests.');
}
const compiled = createRequire(import.meta.url);
const load = <T>(path: string): T => compiled(new URL(path, DIST).pathname) as T;
const { createApplication } = load<{ createApplication: typeof CreateApplication }>(
  'application.js',
);
const { AuthService } = load<{ AuthService: typeof AuthServiceType }>('auth/auth.service.js');
const { PrismaService } = load<{ PrismaService: new (...args: never[]) => unknown }>(
  'persistence/prisma.service.js',
);
const { SECURITY_STACK } = load<{ SECURITY_STACK: symbol }>('tokens.js');
const { nativeSessionKey } = load<{ nativeSessionKey: (sessionId: string) => string }>(
  'oidc/native-sign-in.service.js',
);

const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
}).privateKey;
const run = randomUUID().slice(0, 8);
const org = { key: `native-${run}`, id: randomUUID() as TenantId };
const other = { key: `native-other-${run}`, id: randomUUID() as TenantId };
const ISSUER = 'http://localhost:4001';
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const CLIENT = 'work-mobile';
const APP_LINK = 'https://work.example.test/app/signed-in';
const SCHEME = 'com.munaxa.work:/signed-in';

let variables: Record<string, string>;
let saved: NodeJS.ProcessEnv;
let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let security: SecurityStack;
let auth: AuthServiceType;
let ownerPool: pg.Pool;

const asOwner = async (tenant: TenantId, sql: string, values: unknown[] = []): Promise<void> => {
  const owner = await ownerPool.connect();
  try {
    await owner.query('begin');
    await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', tenant]);
    await owner.query(sql, values);
    await owner.query('commit');
  } finally {
    owner.release();
  }
};

const person = async (tenant: TenantId = org.id): Promise<{ id: UserId; email: string }> => {
  const id = randomUUID() as UserId;
  const email = `n-${randomUUID().slice(0, 10)}@example.test`;
  await asOwner(
    tenant,
    `insert into identity_account
       (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
        password_updated_at, status, token_version, mfa_enrolled, must_change_password,
        identity_source, created_at, updated_at, version)
     values ($1, $2, $3, $3, $4, 'scrypt', now(), 'active', 1, false, false, 'local', now(), now(), 1)`,
    [id, tenant, email, await defaultPasswordHasher.hash(PASSWORD)],
  );
  return { id, email };
};

const browserSession = async (email: string, organisation = org.key): Promise<string> => {
  const signed = await auth.login({
    identifier: email,
    password: PASSWORD,
    organisation,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
  });
  if (!signed.ok) throw new Error('sign-in failed');
  return signed.access;
};

const pkce = (): { verifier: string; challenge: string } => {
  const verifier = randomBytes(48).toString('base64url');
  return {
    verifier,
    challenge: createHash('sha256').update(verifier).digest().toString('base64url'),
  };
};

const authorize = (params: Record<string, string>, session?: string): Promise<Response> =>
  fetch(`${base}/api/auth/native/authorize?${new URLSearchParams(params).toString()}`, {
    redirect: 'manual',
    headers: session === undefined ? {} : { cookie: `__Host-mx_session=${session}` },
  });

const token = (params: Record<string, string>): Promise<Response> =>
  fetch(`${base}/api/auth/native/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params).toString(),
  });

const codeFor = async (
  session: string,
  challenge: string,
  redirectUri = SCHEME,
  extra: Record<string, string> = {},
): Promise<string> => {
  const answer = await authorize(
    {
      response_type: 'code',
      client_id: CLIENT,
      redirect_uri: redirectUri,
      state: `state-${randomUUID()}`,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      ...extra,
    },
    session,
  );
  expect(answer.status).toBe(303);
  const location = new URL(answer.headers.get('location') ?? '');
  expect(location.href.split('?')[0]).toBe(redirectUri);
  expect(location.searchParams.get('iss')).toBe(ISSUER);
  const code = location.searchParams.get('code');
  if (code === null) throw new Error(`no code: ${location.toString()}`);
  return code;
};

const introspect = async (access: string): Promise<{ active: boolean; sub?: string }> =>
  (await (
    await fetch(`${base}/api/auth/introspect`, { headers: { authorization: `Bearer ${access}` } })
  ).json()) as { active: boolean; sub?: string };

beforeAll(async () => {
  variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-native-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
    IDENTITY_NATIVE_SIGN_IN: 'enabled',
    IDENTITY_NATIVE_CLIENTS: `${CLIENT}|${APP_LINK} ${SCHEME}`,
  };
  saved = { ...process.env };
  for (const key of Object.keys(process.env)) {
    if (key.endsWith('_FILE')) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, variables);
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  const owner = await ownerPool.connect();
  await createOrganisation(owner, org.key, org.id);
  await createOrganisation(owner, other.key, other.id);
  owner.release();
  app = await createApplication(loadEnvironment(variables), { quiet: true });
  await app.listen(0, '127.0.0.1');
  base = `http://127.0.0.1:${String((app.getHttpServer().address() as AddressInfo).port)}`;
  security = app.get<SecurityStack>(SECURITY_STACK);
  auth = new AuthService(security, loadEnvironment(variables), app.get(PrismaService) as never);
});

afterAll(async () => {
  await app?.close();
  await ownerPool?.end();
  for (const key of Object.keys(process.env)) {
    if (!(key in saved)) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, saved);
});

describe('native sign-in (PKCE, no secret)', () => {
  it('gives the app its own session, with a refresh token that rotates and dies on reuse', async () => {
    const who = await person();
    const session = await browserSession(who.email);
    const { verifier, challenge } = pkce();
    const code = await codeFor(session, challenge);

    const answer = await token({
      grant_type: 'authorization_code',
      client_id: CLIENT,
      code,
      redirect_uri: SCHEME,
      code_verifier: verifier,
    });
    expect(answer.status).toBe(200);
    expect(answer.headers.get('cache-control')).toBe('no-store');
    const issued = (await answer.json()) as {
      access_token: string;
      refresh_token: string;
      expires_in: number;
      organization: string;
      token_type: string;
    };
    expect(issued.token_type).toBe('Bearer');
    expect(issued.organization).toBe(org.key);
    expect(issued.expires_in).toBeGreaterThan(0);
    expect(issued.expires_in).toBeLessThanOrEqual(3_600);
    expect(await introspect(issued.access_token)).toMatchObject({ active: true, sub: who.id });
    // Its own session: not the browser's.
    const sid = (jwt: string): string =>
      (JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString()) as { sid: string })
        .sid;
    expect(sid(issued.access_token)).not.toBe(sid(session));

    // The code is single use.
    const again = await token({
      grant_type: 'authorization_code',
      client_id: CLIENT,
      code,
      redirect_uri: SCHEME,
      code_verifier: verifier,
    });
    expect(again.status).toBe(400);
    expect(await again.json()).toEqual({ error: 'invalid_grant' });

    const rotated = await token({
      grant_type: 'refresh_token',
      client_id: CLIENT,
      refresh_token: issued.refresh_token,
      organization: org.key,
    });
    expect(rotated.status).toBe(200);
    const next = (await rotated.json()) as { access_token: string; refresh_token: string };
    expect(next.refresh_token).not.toBe(issued.refresh_token);

    // Presenting the used one again ends the whole lineage, the new token with it.
    const reuse = await token({
      grant_type: 'refresh_token',
      client_id: CLIENT,
      refresh_token: issued.refresh_token,
      organization: org.key,
    });
    expect(reuse.status).toBe(400);
    const afterReuse = await token({
      grant_type: 'refresh_token',
      client_id: CLIENT,
      refresh_token: next.refresh_token,
      organization: org.key,
    });
    expect(afterReuse.status).toBe(400);
  });

  it('keeps a phone session through a pause longer than the browser 15 minutes (owner test, 6 Dec 2026)', async () => {
    const who = await person();
    const session = await browserSession(who.email);
    const { verifier, challenge } = pkce();
    const code = await codeFor(session, challenge);
    const answer = await token({
      grant_type: 'authorization_code',
      client_id: CLIENT,
      code,
      redirect_uri: SCHEME,
      code_verifier: verifier,
    });
    expect(answer.status).toBe(200);
    const issued = (await answer.json()) as { access_token: string; refresh_token: string };
    const sid = (
      JSON.parse(Buffer.from(issued.access_token.split('.')[1] ?? '', 'base64url').toString()) as {
        sid: string;
      }
    ).sid;
    const deadlines = async (): Promise<{ idle: number; absolute: number; created: number }> => {
      const owner = await ownerPool.connect();
      try {
        await owner.query('begin');
        await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
        const rows = await owner.query<{ idle: Date; absolute: Date; created: Date }>(
          `select idle_expires_at as idle, absolute_expires_at as absolute, created_at as created
             from identity_session where id = $1`,
          [sid],
        );
        await owner.query('commit');
        const row = rows.rows[0];
        if (row === undefined) throw new Error('session row missing');
        return {
          idle: row.idle.getTime(),
          absolute: row.absolute.getTime(),
          created: row.created.getTime(),
        };
      } finally {
        owner.release();
      }
    };
    const HOUR = 3_600_000;
    const YEAR = 365 * 24 * HOUR;
    const first = await deadlines();
    // Owner, 13 Dec 2026: a phone stays signed in until Sign out; ten years is no practical limit.
    expect(first.idle - Date.now()).toBeGreaterThan(9 * YEAR);
    expect(first.absolute - first.created).toBe(10 * YEAR);

    // Twenty minutes without use: past the browser's window, well inside the phone's.
    await asOwner(
      org.id,
      `update identity_session
          set idle_expires_at = now() + interval '7 hours 40 minutes',
              last_seen_at = now() - interval '20 minutes'
        where id = $1`,
      [sid],
    );
    const rotated = await token({
      grant_type: 'refresh_token',
      client_id: CLIENT,
      refresh_token: issued.refresh_token,
      organization: org.key,
    });
    expect(rotated.status).toBe(200);
    // The refresh slides the phone's window again, not the browser's 15 minutes.
    expect((await deadlines()).idle - Date.now()).toBeGreaterThan(9 * YEAR);
  });

  it('keeps a phone signed in after more than 30 days without opening the app (owner, 13 Dec 2026)', async () => {
    const who = await person();
    const session = await browserSession(who.email);
    const { verifier, challenge } = pkce();
    const code = await codeFor(session, challenge);
    const answer = await token({
      grant_type: 'authorization_code',
      client_id: CLIENT,
      code,
      redirect_uri: SCHEME,
      code_verifier: verifier,
    });
    expect(answer.status).toBe(200);
    const issued = (await answer.json()) as { access_token: string; refresh_token: string };
    const sid = (
      JSON.parse(Buffer.from(issued.access_token.split('.')[1] ?? '', 'base64url').toString()) as {
        sid: string;
      }
    ).sid;
    const liveTokenExpiry = async (): Promise<number> => {
      const owner = await ownerPool.connect();
      try {
        await owner.query('begin');
        await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
        const rows = await owner.query<{ expires: Date }>(
          `select expires_at as expires from identity_refresh_token
            where session_id = $1 and rotated_at is null and revoked_at is null`,
          [sid],
        );
        await owner.query('commit');
        const row = rows.rows[0];
        if (row === undefined) throw new Error('live refresh token missing');
        return row.expires.getTime();
      } finally {
        owner.release();
      }
    };
    const DAY = 24 * 3_600_000;
    // The refresh token does not run out after the deployment's 30 days.
    expect((await liveTokenExpiry()) - Date.now()).toBeGreaterThan(9 * 365 * DAY);

    // Forty days on: issued and last seen long ago, the phone opens the app again.
    await asOwner(
      org.id,
      `update identity_session
          set created_at = now() - interval '40 days',
              last_seen_at = now() - interval '40 days'
        where id = $1`,
      [sid],
    );
    await asOwner(
      org.id,
      `update identity_refresh_token set issued_at = now() - interval '40 days' where session_id = $1`,
      [sid],
    );
    const rotated = await token({
      grant_type: 'refresh_token',
      client_id: CLIENT,
      refresh_token: issued.refresh_token,
      organization: org.key,
    });
    expect(rotated.status).toBe(200);
    expect((await liveTokenExpiry()) - Date.now()).toBeGreaterThan(9 * 365 * DAY);

    // The spent token is still spent: presenting it again ends the session (reuse detection).
    const replay = await token({
      grant_type: 'refresh_token',
      client_id: CLIENT,
      refresh_token: issued.refresh_token,
      organization: org.key,
    });
    expect(replay.status).toBe(400);
  });

  it('keeps a phone signed in when the cache forgets which app holds the session (owner test, 7 Dec 2026)', async () => {
    const who = await person();
    const session = await browserSession(who.email);
    const { verifier, challenge } = pkce();
    const code = await codeFor(session, challenge);
    const answer = await token({
      grant_type: 'authorization_code',
      client_id: CLIENT,
      code,
      redirect_uri: SCHEME,
      code_verifier: verifier,
    });
    expect(answer.status).toBe(200);
    const issued = (await answer.json()) as { access_token: string; refresh_token: string };
    const sid = (
      JSON.parse(Buffer.from(issued.access_token.split('.')[1] ?? '', 'base64url').toString()) as {
        sid: string;
      }
    ).sid;

    // An Identity restart on Testing (or the cache entry's 12 hours) loses the cached binding.
    await security.cache.delete(nativeSessionKey(sid));
    const rotated = await token({
      grant_type: 'refresh_token',
      client_id: CLIENT,
      refresh_token: issued.refresh_token,
      organization: org.key,
    });
    expect(rotated.status).toBe(200);
    // And the binding is back in the cache for the next refresh.
    expect(await security.cache.get<string>(nativeSessionKey(sid))).toBe(CLIENT);
  });

  it('S2-10: the session row does not make a browser session a phone one', async () => {
    const who = await person();
    const session = await browserSession(who.email);
    const sid = (
      JSON.parse(Buffer.from(session.split('.')[1] ?? '', 'base64url').toString()) as {
        sid: string;
      }
    ).sid;
    // No row names a client for a browser session, so the cache miss stays a refusal.
    await security.cache.delete(nativeSessionKey(sid));
    const owner = await ownerPool.connect();
    try {
      await owner.query('begin');
      await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
      const rows = await owner.query<{ attributes: unknown }>(
        'select attributes from identity_session where id = $1',
        [sid],
      );
      await owner.query('commit');
      expect(rows.rows[0]?.attributes ?? null).toBeNull();
    } finally {
      owner.release();
    }
  });

  it('accepts the App Link, and signs the device out on revoke', async () => {
    const who = await person();
    const { verifier, challenge } = pkce();
    const code = await codeFor(await browserSession(who.email), challenge, APP_LINK);
    const issued = (await (
      await token({
        grant_type: 'authorization_code',
        client_id: CLIENT,
        code,
        redirect_uri: APP_LINK,
        code_verifier: verifier,
      })
    ).json()) as { access_token: string; refresh_token: string };
    const revoked = await fetch(`${base}/api/auth/native/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        access_token: issued.access_token,
        refresh_token: issued.refresh_token,
      }).toString(),
    });
    expect(revoked.status).toBe(200);
    expect((await introspect(issued.access_token)).active).toBe(false);
    const refreshed = await token({
      grant_type: 'refresh_token',
      client_id: CLIENT,
      refresh_token: issued.refresh_token,
      organization: org.key,
    });
    expect(refreshed.status).toBe(400);
  });

  it('signs the device out with only its refresh token and organisation (security review L-1, 13 Dec 2026)', async () => {
    const who = await person();
    const { verifier, challenge } = pkce();
    const code = await codeFor(await browserSession(who.email), challenge, APP_LINK);
    const issued = (await (
      await token({
        grant_type: 'authorization_code',
        client_id: CLIENT,
        code,
        redirect_uri: APP_LINK,
        code_verifier: verifier,
      })
    ).json()) as { access_token: string; refresh_token: string };
    // A phone after a restart holds no access token: only the refresh token and its organisation.
    const revoked = await fetch(`${base}/api/auth/native/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        refresh_token: issued.refresh_token,
        organization: org.key,
      }).toString(),
    });
    expect(revoked.status).toBe(200);
    // The session itself ended at Identity, not only that one token.
    expect((await introspect(issued.access_token)).active).toBe(false);
  });

  it('refuses a wrong verifier, another redirect URI, a secret, and an unknown client', async () => {
    const who = await person();
    const session = await browserSession(who.email);
    const { challenge } = pkce();
    const code = await codeFor(session, challenge);
    const wrong = await token({
      grant_type: 'authorization_code',
      client_id: CLIENT,
      code,
      redirect_uri: SCHEME,
      code_verifier: pkce().verifier,
    });
    expect(wrong.status).toBe(400);

    const second = pkce();
    const code2 = await codeFor(session, second.challenge);
    expect(
      (
        await token({
          grant_type: 'authorization_code',
          client_id: CLIENT,
          code: code2,
          redirect_uri: APP_LINK,
          code_verifier: second.verifier,
        })
      ).status,
    ).toBe(400);
    expect(
      (await token({ grant_type: 'authorization_code', client_id: 'nobody', code: code2 })).status,
    ).toBe(401);
    expect(
      (
        await token({
          grant_type: 'authorization_code',
          client_id: CLIENT,
          client_secret: 'x'.repeat(40),
          code: code2,
        })
      ).status,
    ).toBe(401);
    expect((await token({ grant_type: 'password', client_id: CLIENT })).status).toBe(400);
  });

  it('never redirects to an unregistered URI, and requires PKCE S256 and state', async () => {
    const session = await browserSession((await person()).email);
    const { challenge } = pkce();
    const common = {
      response_type: 'code',
      client_id: CLIENT,
      state: `state-${randomUUID()}`,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    };
    for (const redirect of [
      'https://evil.example.test/',
      'com.munaxa.work:/other',
      `${SCHEME}#x`,
    ]) {
      const answer = await authorize({ ...common, redirect_uri: redirect }, session);
      expect(answer.status).toBe(400);
      expect(answer.headers.get('location')).toBeNull();
    }
    const unknown = await authorize(
      { ...common, client_id: 'other', redirect_uri: SCHEME },
      session,
    );
    expect(unknown.status).toBe(400);

    for (const missing of [
      { code_challenge_method: 'plain' },
      { code_challenge: 'short' },
      { state: '' },
    ]) {
      const answer = await authorize({ ...common, redirect_uri: SCHEME, ...missing }, session);
      expect(answer.status).toBe(303);
      const location = new URL(answer.headers.get('location') ?? '');
      expect(location.searchParams.get('error')).toBe('invalid_request');
      expect(location.searchParams.get('code')).toBeNull();
    }
  });

  it('sends a person to sign in, titled for Work, with no session, an old one, or another organisation', async () => {
    const who = await person();
    const { challenge } = pkce();
    const params = {
      response_type: 'code',
      client_id: CLIENT,
      redirect_uri: SCHEME,
      state: `state-${randomUUID()}`,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    };
    const none = await authorize(params);
    expect(none.status).toBe(303);
    expect(none.headers.get('location')).toMatch(/^\/api\/auth\/login\?product=work&returnTo=/);

    const session = await browserSession(who.email);
    const elsewhere = await authorize({ ...params, organization: other.key }, session);
    expect(elsewhere.headers.get('location')).toMatch(
      new RegExp(`^/api/auth/login\\?product=work&organisation=${other.key}&returnTo=`),
    );

    const sid = (
      JSON.parse(Buffer.from(session.split('.')[1] ?? '', 'base64url').toString()) as {
        sid: string;
      }
    ).sid;
    await asOwner(
      org.id,
      `update identity_session set created_at = now() - interval '1 hour' where id = $1`,
      [sid],
    );
    const old = await authorize(params, session);
    expect(old.headers.get('location')).toMatch(/^\/api\/auth\/login\?product=work/);
  });

  it('S2-10: refuses a browser session refresh token, and signs out what it produced', async () => {
    const who = await person();
    const signed = await auth.login({
      identifier: who.email,
      password: PASSWORD,
      organisation: org.key,
      correlationId: toCorrelationId(`corr-${randomUUID()}`),
    });
    if (!signed.ok) throw new Error('sign-in failed');
    const exchanged = await token({
      grant_type: 'refresh_token',
      client_id: CLIENT,
      refresh_token: signed.refresh,
      organization: org.key,
    });
    expect(exchanged.status).toBe(400);
    expect(await exchanged.json()).toEqual({ error: 'invalid_grant' });
    // The browser's token was rotated by that attempt and the result signed out: it is spent.
    const browser = await auth.refresh({ refreshToken: signed.refresh, organisation: org.key });
    expect(browser.ok).toBe(false);
  });

  it('checks its configuration', () => {
    expect(parseNativeClients(`${CLIENT}|${APP_LINK} ${SCHEME}`).problems).toEqual([]);
    for (const refused of [
      'app|http://work.example.test/cb',
      'app|myapp:/cb',
      'app|com.munaxa.work://evil.example/cb',
      'app|https://work.example.test/cb#x',
      'app|',
    ]) {
      expect(parseNativeClients(refused).problems).toHaveLength(1);
    }
    expect(parseNativeClients('app|http://127.0.0.1:8080/cb').problems).toEqual([]);
    expect(parseNativeClients('app|http://127.0.0.1:8080/cb', true).problems).toHaveLength(1);
    // Production: claimed https links only; any app can register a private-use scheme (S2-9).
    expect(parseNativeClients(`app|${SCHEME}`, true).problems).toHaveLength(1);
    expect(parseNativeClients(`app|${APP_LINK}`, true).problems).toEqual([]);
  });
});
