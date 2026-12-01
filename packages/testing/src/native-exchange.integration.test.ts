import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';

import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId, type SessionId, type TenantId, type UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment, parseNativeClients } from '../../config/src/index.js';
import { nativeClientIssues } from '../../config/src/native-clients.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';
import type { AuthService as AuthServiceType } from '../../../apps/api/src/auth/auth.service.js';
import type { SecurityStack } from '../../../apps/api/src/platform/security.js';
import type { verifyIdToken as VerifyIdToken, Jwk } from '../../../apps/api/src/sso/id-token.js';

/**
 * A native app's sign-in, exchanged once for an id token by its product's server (ADR-0013, RFC
 * 8693 at the OIDC token endpoint), over real HTTP: only the paired confidential client, only a
 * native session of the paired app, only in an organisation the client serves, and only once.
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
const { verifyIdToken } = load<{ verifyIdToken: typeof VerifyIdToken }>('sso/id-token.js');

const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
}).privateKey;
const run = randomUUID().slice(0, 8);
const org = { key: `native-x-${run}`, id: randomUUID() as TenantId };
const other = { key: `native-x-other-${run}`, id: randomUUID() as TenantId };
const ISSUER = 'http://localhost:4001';
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const SCHOOL_APP = 'school-mobile';
const WORK_APP = 'work-mobile';
const SCHOOL = 'school-test';
const SCHOOL_SECRET = randomBytes(32).toString('base64url');
const DOCS = 'docs-test';
const DOCS_SECRET = randomBytes(32).toString('base64url');
const UA = 'MunaxaSchool/1 (Android)';
const GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS = 'urn:ietf:params:oauth:token-type:access_token';

let saved: NodeJS.ProcessEnv;
let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let security: SecurityStack;
let auth: AuthServiceType;
let ownerPool: pg.Pool;

const person = async (tenant: { id: TenantId } = org): Promise<{ id: UserId; email: string }> => {
  const id = randomUUID() as UserId;
  const email = `x-${randomUUID().slice(0, 10)}@example.test`;
  const owner = await ownerPool.connect();
  try {
    await owner.query('begin');
    await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', tenant.id]);
    await owner.query(
      `insert into identity_account
         (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
          password_updated_at, status, token_version, mfa_enrolled, must_change_password,
          identity_source, created_at, updated_at, version)
       values ($1, $2, $3, $3, $4, 'scrypt', now(), 'active', 1, false, false, 'local', now(), now(), 1)`,
      [id, tenant.id, email, await defaultPasswordHasher.hash(PASSWORD)],
    );
    await owner.query('commit');
  } finally {
    owner.release();
  }
  return { id, email };
};

/** The in-app form's sign-in, as the School app makes it. */
const appSignIn = async (
  email: string,
  client = SCHOOL_APP,
  organization = org.key,
): Promise<{ access_token: string; refresh_token: string }> => {
  const response = await fetch(`${base}/api/auth/native/password`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': UA },
    body: JSON.stringify({
      client_id: client,
      identifier: email,
      password: PASSWORD,
      organization,
    }),
  });
  expect(response.status).toBe(200);
  return (await response.json()) as { access_token: string; refresh_token: string };
};

const exchange = async (
  subjectToken: string,
  options: {
    readonly client?: string;
    readonly secret?: string;
    readonly extra?: Record<string, string>;
  } = {},
): Promise<{ status: number; body: Record<string, unknown>; headers: Headers }> => {
  const client = options.client ?? SCHOOL;
  const secret = options.secret ?? SCHOOL_SECRET;
  const response = await fetch(`${base}/api/auth/oidc/token`, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: `Basic ${Buffer.from(`${client}:${secret}`).toString('base64')}`,
    },
    body: new URLSearchParams({
      grant_type: GRANT,
      subject_token: subjectToken,
      subject_token_type: ACCESS,
      nonce: 'nonce-of-the-school-server',
      ...options.extra,
    }).toString(),
  });
  return {
    status: response.status,
    body: (await response.json()) as Record<string, unknown>,
    headers: response.headers,
  };
};

const keys = async (): Promise<readonly Jwk[]> =>
  ((await (await fetch(`${base}/api/auth/oidc/jwks`)).json()) as { keys: Jwk[] }).keys;

const introspect = async (access: string): Promise<{ active: boolean }> =>
  (await (
    await fetch(`${base}/api/auth/introspect`, { headers: { authorization: `Bearer ${access}` } })
  ).json()) as { active: boolean };

const VARIABLES = {
  NODE_ENV: 'test',
  IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
  DATABASE_URL: APPLICATION_URL,
  IDENTITY_BASE_URL: ISSUER,
  IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
  IDENTITY_SIGNING_KID: 'identity-native-exchange-test',
  IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
  CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
  REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
  IDENTITY_OIDC_PROVIDER: 'enabled',
  IDENTITY_OIDC_CLIENTS: `${SCHOOL}|${org.key}|https://school.example.test/callback;${DOCS}|${org.key}|https://docs.example.test/callback`,
  IDENTITY_OIDC_CLIENT_SECRETS: `${SCHOOL}=${SCHOOL_SECRET},${DOCS}=${DOCS_SECRET}`,
  IDENTITY_NATIVE_SIGN_IN: 'enabled',
  IDENTITY_NATIVE_CLIENTS: `${SCHOOL_APP}|https://school.example.test/app/signed-in|${SCHOOL};${WORK_APP}|https://work.example.test/app/signed-in`,
};

beforeAll(async () => {
  saved = { ...process.env };
  for (const key of Object.keys(process.env)) {
    if (key.endsWith('_FILE')) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, VARIABLES);
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  const owner = await ownerPool.connect();
  await createOrganisation(owner, org.key, org.id);
  await createOrganisation(owner, other.key, other.id);
  owner.release();
  app = await createApplication(loadEnvironment(VARIABLES), { quiet: true });
  await app.listen(0, '127.0.0.1');
  base = `http://127.0.0.1:${String((app.getHttpServer().address() as AddressInfo).port)}`;
  security = app.get<SecurityStack>(SECURITY_STACK);
  auth = new AuthService(security, loadEnvironment(VARIABLES), app.get(PrismaService) as never);
});

afterAll(async () => {
  await app?.close();
  await ownerPool?.end();
  for (const key of Object.keys(process.env)) {
    if (!(key in saved)) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, saved);
});

describe('a native app’s sign-in, exchanged by its product (ADR-0013)', () => {
  it('gives the paired client an id token it can verify, once, and ends the app’s Identity session', async () => {
    const who = await person();
    const tokens = await appSignIn(who.email);
    const answer = await exchange(tokens.access_token);
    expect(answer.status).toBe(200);
    expect(answer.headers.get('cache-control')).toBe('no-store');
    expect(answer.body).toMatchObject({
      issued_token_type: 'urn:ietf:params:oauth:token-type:id_token',
      token_type: 'N_A',
    });
    expect(answer.body['access_token']).toBe(answer.body['id_token']);
    const outcome = verifyIdToken(answer.body['id_token'] as string, await keys(), {
      issuers: [ISSUER],
      audience: SCHOOL,
      nonce: 'nonce-of-the-school-server',
      now: new Date(),
    });
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    expect(outcome.claims).toMatchObject({
      sub: who.id,
      email: who.email,
      email_verified: false,
      tid: org.id,
      org: org.key,
      amr: ['password'],
    });
    expect(outcome.claims).not.toHaveProperty('perms');

    // Once: the same token again is refused, and the app's Identity tokens no longer work.
    expect((await exchange(tokens.access_token)).body).toEqual({ error: 'invalid_grant' });
    expect(await introspect(tokens.access_token)).toEqual({ active: false });
    const refresh = await fetch(`${base}/api/auth/native/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': UA },
      body: JSON.stringify({
        grant_type: 'refresh_token',
        client_id: SCHOOL_APP,
        refresh_token: tokens.refresh_token,
        organization: org.key,
      }),
    });
    expect(refresh.status).toBe(400);
  });

  it('exchanges only one of two simultaneous attempts', async () => {
    const who = await person();
    const tokens = await appSignIn(who.email);
    const answers = await Promise.all([
      exchange(tokens.access_token),
      exchange(tokens.access_token),
    ]);
    expect(answers.map((answer) => answer.status).sort()).toEqual([200, 400]);
  });

  it('refuses another app’s sign-in, a browser session, and a client the app is not paired with', async () => {
    const who = await person();
    // The Work app's sign-in: a native session, but not School's app.
    const work = await appSignIn(who.email, WORK_APP);
    expect((await exchange(work.access_token)).body).toEqual({ error: 'invalid_grant' });
    expect(await introspect(work.access_token)).toEqual({ active: true });

    // A browser session's access token: no native binding at all.
    const browser = await auth.login({
      identifier: who.email,
      password: PASSWORD,
      organisation: org.key,
      correlationId: toCorrelationId(`corr-${randomUUID()}`),
      userAgent: 'Mozilla/5.0',
    });
    if (!browser.ok) throw new Error('expected a sign-in');
    expect((await exchange(browser.access)).body).toEqual({ error: 'invalid_grant' });

    // Docs is a configured client of the same organisation, but not this app's: refused, and the
    // sign-in is still there for School to exchange.
    const school = await appSignIn(who.email);
    const docs = await exchange(school.access_token, { client: DOCS, secret: DOCS_SECRET });
    expect(docs.body).toEqual({ error: 'invalid_grant' });
    expect((await exchange(school.access_token)).status).toBe(200);
  });

  it('refuses a wrong secret, a malformed request and a forged token, before anything else', async () => {
    const who = await person();
    const tokens = await appSignIn(who.email);
    const wrong = await exchange(tokens.access_token, { secret: DOCS_SECRET });
    expect(wrong.status).toBe(401);
    expect(wrong.body).toEqual({ error: 'invalid_client' });
    const malformed: Record<string, string>[] = [
      { subject_token_type: 'urn:ietf:params:oauth:token-type:refresh_token' },
      { requested_token_type: ACCESS },
      { nonce: 'short' },
      { audience: 'munaxa-work' },
      { actor_token: tokens.access_token },
    ];
    for (const extra of malformed) {
      expect((await exchange(tokens.access_token, { extra })).body).toEqual({
        error: 'invalid_request',
      });
    }
    const [header, payload] = tokens.access_token.split('.');
    const forged = `${header ?? ''}.${payload ?? ''}.${Buffer.from('x'.repeat(64)).toString('base64url')}`;
    expect((await exchange(forged)).body).toEqual({ error: 'invalid_grant' });
    // None of that spent the real sign-in.
    expect((await exchange(tokens.access_token)).status).toBe(200);
  });

  it('refuses a sign-in to an organisation the client does not serve', async () => {
    const outsider = await person(other);
    const tokens = await appSignIn(outsider.email, SCHOOL_APP, other.key);
    expect((await exchange(tokens.access_token)).body).toEqual({ error: 'invalid_grant' });
    // The refused sign-in does not outlive the attempt, even if the app never revokes it.
    expect(await introspect(tokens.access_token)).toEqual({ active: false });
  });

  it('refuses an older session, even one that reauthenticated since, and ends it', async () => {
    const who = await person();
    const tokens = await appSignIn(who.email);
    const [, payload] = tokens.access_token.split('.');
    const { sid } = JSON.parse(Buffer.from(payload ?? '', 'base64url').toString()) as {
      sid: string;
    };
    const owner = await ownerPool.connect();
    try {
      await owner.query('begin');
      await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
      await owner.query(
        `update identity_session set created_at = now() - interval '1 hour' where id = $1`,
        [sid],
      );
      await owner.query('commit');
    } finally {
      owner.release();
    }
    // A fresh reauthentication marker does not make an hour-old sign-in a new one.
    await security.reauthentication.record(org.id, sid as SessionId);
    expect((await exchange(tokens.access_token)).body).toEqual({ error: 'invalid_grant' });
    expect(await introspect(tokens.access_token)).toEqual({ active: false });
  });

  it('checks its configuration', () => {
    const parsed = parseNativeClients(`${SCHOOL_APP}|https://s.example/app|${SCHOOL} ${DOCS}`);
    expect(parsed.problems).toEqual([]);
    expect(parsed.clients[0]?.exchangeClients).toEqual([SCHOOL, DOCS]);
    expect(
      parseNativeClients(`${WORK_APP}|https://w.example/app`).clients[0]?.exchangeClients,
    ).toEqual([]);
    expect(
      parseNativeClients(`${SCHOOL_APP}|https://s.example/app|Not_A_Client`).problems,
    ).toHaveLength(1);
    expect(parseNativeClients(`${SCHOOL_APP}|https://s.example/app|a|b`).problems).toHaveLength(1);
    const issues = nativeClientIssues({
      MUNAXA_ENV: 'development',
      IDENTITY_NATIVE_SIGN_IN: 'enabled',
      IDENTITY_NATIVE_CLIENTS: `${SCHOOL_APP}|https://s.example/app|school-unknown`,
      IDENTITY_OIDC_CLIENTS: `${SCHOOL}|${org.key}|https://s.example/cb`,
    });
    expect(issues).toHaveLength(1);
    expect(issues[0]?.problem).toContain('school-unknown');
  });
});
