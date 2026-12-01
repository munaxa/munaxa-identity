import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';

import { totpCode } from '@munaxa/auth';
import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment } from '../../config/src/index.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';
import type { AuthService as AuthServiceType } from '../../../apps/api/src/auth/auth.service.js';
import type { resolvePrincipal as ResolvePrincipal } from '../../../apps/api/src/auth/principal.js';
import type { MfaFlowService as MfaFlowServiceType } from '../../../apps/api/src/mfa/mfa-flow.service.js';
import type { SecurityStack } from '../../../apps/api/src/platform/security.js';

/**
 * The native apps' own sign-in form (ADR-0012) over real HTTP: the same sign-in as the web form,
 * answers that never tell a wrong address from a wrong password, the two-step code on the app's own
 * screen, and every intermediate step bound to the client that started it.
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
const { resolvePrincipal } = load<{ resolvePrincipal: typeof ResolvePrincipal }>(
  'auth/principal.js',
);
const { MfaFlowService } = load<{ MfaFlowService: typeof MfaFlowServiceType }>(
  'mfa/mfa-flow.service.js',
);
const { PrismaService } = load<{ PrismaService: new (...args: never[]) => unknown }>(
  'persistence/prisma.service.js',
);
const { SECURITY_STACK } = load<{ SECURITY_STACK: symbol }>('tokens.js');

const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
}).privateKey;
const run = randomUUID().slice(0, 8);
const org = { key: `native-form-${run}`, id: randomUUID() as TenantId };
const ISSUER = 'http://localhost:4001';
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const CLIENT = 'work-mobile';
const OTHER_CLIENT = 'school-mobile';
const UA = 'MunaxaWork/1.0 (Android 15)';

let saved: NodeJS.ProcessEnv;
let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let security: SecurityStack;
let auth: AuthServiceType;
let flow: MfaFlowServiceType;
let ownerPool: pg.Pool;

const asOwner = async (sql: string, values: unknown[] = []): Promise<void> => {
  const owner = await ownerPool.connect();
  try {
    await owner.query('begin');
    await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
    await owner.query(sql, values);
    await owner.query('commit');
  } finally {
    owner.release();
  }
};

const person = async (): Promise<{ id: UserId; email: string }> => {
  const id = randomUUID() as UserId;
  const email = `f-${randomUUID().slice(0, 10)}@example.test`;
  await asOwner(
    `insert into identity_account
       (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
        password_updated_at, status, token_version, mfa_enrolled, must_change_password,
        identity_source, created_at, updated_at, version)
     values ($1, $2, $3, $3, $4, 'scrypt', now(), 'active', 1, false, false, 'local', now(), now(), 1)`,
    [id, org.id, email, await defaultPasswordHasher.hash(PASSWORD)],
  );
  return { id, email };
};

const steadyNow = async (): Promise<number> => {
  for (;;) {
    const into = (Date.now() / 1_000) % 30;
    if (into > 1 && into < 27) return Date.now();
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
};

/** A person with two-step set up, through the session path; returns the TOTP secret. */
const enrolled = async (): Promise<{ id: UserId; email: string; secret: string }> => {
  const who = await person();
  const signed = await auth.login({
    identifier: who.email,
    password: PASSWORD,
    organisation: org.key,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
    userAgent: UA,
  });
  if (!signed.ok) throw new Error('expected a password-only sign-in');
  const resolved = await resolvePrincipal(security, signed.access);
  if (!resolved.ok) throw new Error('expected a principal');
  const actor = { via: 'session', principal: resolved.principal } as const;
  const context = { correlationId: `corr-${randomUUID()}`, userAgent: UA };
  const started = await flow.startEnrollment(actor, context);
  if (!started.ok) throw new Error(started.refusal);
  const confirmed = await flow.confirmEnrollment(
    actor,
    totpCode(started.value.secret, await steadyNow()),
    context,
  );
  if (!confirmed.ok) throw new Error(confirmed.refusal);
  return { ...who, secret: started.value.secret };
};

const post = async (
  path: string,
  body: Record<string, unknown>,
  userAgent = UA,
): Promise<{ status: number; body: Record<string, unknown>; headers: Headers }> => {
  const response = await fetch(`${base}/api/auth/native/${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': userAgent },
    body: JSON.stringify(body),
  });
  return {
    status: response.status,
    body: (await response.json()) as Record<string, unknown>,
    headers: response.headers,
  };
};

const introspect = async (access: string): Promise<{ active: boolean; sub?: string }> =>
  (await (
    await fetch(`${base}/api/auth/introspect`, { headers: { authorization: `Bearer ${access}` } })
  ).json()) as { active: boolean; sub?: string };

beforeAll(async () => {
  const variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-native-form-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
    IDENTITY_NATIVE_SIGN_IN: 'enabled',
    IDENTITY_NATIVE_CLIENTS: `${CLIENT}|https://work.example.test/app/signed-in;${OTHER_CLIENT}|https://school.example.test/app/signed-in`,
    MFA_ENCRYPTION_KEYS: `mfa-test=${randomBytes(32).toString('base64url')}`,
    MFA_ENCRYPTION_PRIMARY_KID: 'mfa-test',
  };
  saved = { ...process.env };
  for (const key of Object.keys(process.env)) {
    if (key.endsWith('_FILE')) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, variables);
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  const owner = await ownerPool.connect();
  await createOrganisation(owner, org.key, org.id);
  owner.release();
  app = await createApplication(loadEnvironment(variables), { quiet: true });
  await app.listen(0, '127.0.0.1');
  base = `http://127.0.0.1:${String((app.getHttpServer().address() as AddressInfo).port)}`;
  security = app.get<SecurityStack>(SECURITY_STACK);
  auth = new AuthService(security, loadEnvironment(variables), app.get(PrismaService) as never);
  flow = app.get(MfaFlowService);
});

afterAll(async () => {
  await app?.close();
  await ownerPool?.end();
  for (const key of Object.keys(process.env)) {
    if (!(key in saved)) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, saved);
});

describe('the native apps’ own sign-in form (ADR-0012)', () => {
  it('signs in with an address and password, to a session only this app may refresh', async () => {
    const who = await person();
    const answer = await post('password', {
      client_id: CLIENT,
      identifier: who.email,
      password: PASSWORD,
      organization: org.key,
    });
    expect(answer.status).toBe(200);
    expect(answer.headers.get('cache-control')).toBe('no-store');
    expect(answer.body).toMatchObject({ token_type: 'Bearer', organization: org.key });
    const issued = answer.body as { access_token: string; refresh_token: string };
    expect(await introspect(issued.access_token)).toMatchObject({ active: true, sub: who.id });

    const rotated = await post('token', {
      grant_type: 'refresh_token',
      client_id: CLIENT,
      refresh_token: issued.refresh_token,
      organization: org.key,
    });
    expect(rotated.status).toBe(200);
    // Another app cannot rotate this device's session.
    const other = await post('token', {
      grant_type: 'refresh_token',
      client_id: OTHER_CLIENT,
      refresh_token: (rotated.body as { refresh_token: string }).refresh_token,
      organization: org.key,
    });
    expect(other.status).toBe(400);
  });

  it('answers a wrong password and an unknown address the same way', async () => {
    const who = await person();
    const wrong = await post('password', {
      client_id: CLIENT,
      identifier: who.email,
      password: `${PASSWORD}-not`,
      organization: org.key,
    });
    const nobody = await post('password', {
      client_id: CLIENT,
      identifier: `nobody-${randomUUID()}@example.test`,
      password: PASSWORD,
      organization: org.key,
    });
    expect(wrong).toMatchObject({ status: 400, body: { error: 'invalid_credentials' } });
    expect(nobody).toMatchObject({ status: 400, body: { error: 'invalid_credentials' } });
    expect(JSON.stringify(wrong.body)).not.toMatch(/token/);
  });

  it('refuses an unknown client, a client secret, and oversized input', async () => {
    const who = await person();
    const typed = { identifier: who.email, password: PASSWORD, organization: org.key };
    expect((await post('password', { ...typed, client_id: 'nope' })).status).toBe(401);
    expect(
      (await post('password', { ...typed, client_id: CLIENT, client_secret: 'x' })).status,
    ).toBe(401);
    expect(
      (await post('password', { ...typed, client_id: CLIENT, password: 'x'.repeat(2_000) })).body,
    ).toEqual({ error: 'invalid_request' });
  });

  it('takes JSON only, so no web page can post a password through a visitor’s browser', async () => {
    const who = await person();
    const form = new URLSearchParams({
      client_id: CLIENT,
      identifier: who.email,
      password: PASSWORD,
      organization: org.key,
    });
    const simple = await fetch(`${base}/api/auth/native/password`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': UA },
      body: form.toString(),
    });
    expect(simple.status).toBe(415);
    expect(await simple.json()).toEqual({ error: 'invalid_request' });
    const crossSite = await fetch(`${base}/api/auth/native/password`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': UA,
        'sec-fetch-site': 'cross-site',
      },
      body: JSON.stringify(Object.fromEntries(form)),
    });
    expect(crossSite.status).toBe(415);
  });

  it('asks for the two-step code on the app’s screen, and signs in only with the right one', async () => {
    const who = await enrolled();
    const first = await post('password', {
      client_id: CLIENT,
      identifier: who.email,
      password: PASSWORD,
      organization: org.key,
    });
    expect(first.status).toBe(200);
    expect(first.body.next).toBe('two_step');
    expect(first.body).not.toHaveProperty('access_token');
    const challenge = first.body.challenge as string;

    const wrong = await post('two-step', { client_id: CLIENT, challenge, code: '000000' });
    expect(wrong).toMatchObject({ status: 400, body: { error: 'invalid_code' } });

    // Another app cannot finish this app's challenge.
    // The next time step: the enrolment just used this one, and a code is accepted once.
    const at = (await steadyNow()) + 30_000;
    const stolen = await post('two-step', {
      client_id: OTHER_CLIENT,
      challenge,
      code: totpCode(who.secret, at),
    });
    expect(stolen).toMatchObject({ status: 400, body: { error: 'expired' } });

    const right = await post('two-step', {
      client_id: CLIENT,
      challenge,
      code: totpCode(who.secret, at),
    });
    expect(right.status).toBe(200);
    expect(await introspect((right.body as { access_token: string }).access_token)).toMatchObject({
      active: true,
      sub: who.id,
    });

    // Spent.
    const again = await post('two-step', {
      client_id: CLIENT,
      challenge,
      code: totpCode(who.secret, at),
    });
    expect(again).toMatchObject({ status: 400, body: { error: 'expired' } });
  });

  it('never finishes a web sign-in’s challenge, nor one from another device', async () => {
    const who = await enrolled();
    const web = await auth.login({
      identifier: who.email,
      password: PASSWORD,
      organisation: org.key,
      correlationId: toCorrelationId(`corr-${randomUUID()}`),
      userAgent: UA,
    });
    if (web.ok || web.failure.kind !== 'mfa-required' || web.failure.challenge === undefined) {
      throw new Error('expected a two-step challenge');
    }
    // The next time step: the enrolment just used this one, and a code is accepted once.
    const at = (await steadyNow()) + 30_000;
    const fromWeb = await post('two-step', {
      client_id: CLIENT,
      challenge: web.failure.challenge.token,
      code: totpCode(who.secret, at),
    });
    expect(fromWeb).toMatchObject({ status: 400, body: { error: 'expired' } });

    const first = await post('password', {
      client_id: CLIENT,
      identifier: who.email,
      password: PASSWORD,
      organization: org.key,
    });
    const elsewhere = await post(
      'two-step',
      { client_id: CLIENT, challenge: first.body.challenge, code: totpCode(who.secret, at) },
      'SomethingElse/1.0',
    );
    expect(elsewhere).toMatchObject({ status: 400, body: { error: 'expired' } });
  });
});
