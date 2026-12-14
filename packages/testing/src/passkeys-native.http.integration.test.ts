import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';

import { defaultPasswordHasher } from '@munaxa/crypto';
import type { TenantId, UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { SoftwareAuthenticator } from './passkey-authenticator.js';
import { loadEnvironment } from '../../config/src/index.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';

/**
 * Passkeys from Munaxa's Android app and at the edge (ADR-0018), over real HTTP against the built
 * service: Credential Manager's answer signed for the app's signing key, the app's own passkey list,
 * the Digital Asset Links statement at the host's root, and the edge rules the new routes sit under.
 */

const DIST = new URL('../../../apps/api/dist/', import.meta.url);
if (!existsSync(new URL('application.js', DIST))) {
  throw new Error('apps/api/dist is missing: run `pnpm build` before the integration tests.');
}
const compiled = createRequire(import.meta.url);
const { createApplication } = compiled(new URL('application.js', DIST).pathname) as {
  createApplication: typeof CreateApplication;
};

const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
}).privateKey;
const org = { key: `passkeys-app-${randomUUID().slice(0, 8)}`, id: randomUUID() as TenantId };
const ISSUER = 'http://localhost:4001';
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const CLIENT = 'work-mobile';
const UA = 'MunaxaWork/1.0 (Android 15)';
const PACKAGE = 'com.munaxa.work';
/** A made-up signing key's SHA-256, as keytool prints it. */
const FINGERPRINT = createHash('sha256')
  .update(randomBytes(32))
  .digest('hex')
  .toUpperCase()
  .match(/../g)!
  .join(':');
const ANDROID_ORIGIN = `android:apk-key-hash:${Buffer.from(FINGERPRINT.replaceAll(':', ''), 'hex').toString('base64url')}`;

let saved: NodeJS.ProcessEnv;
let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let ownerPool: pg.Pool;
const who = { id: randomUUID() as UserId, email: `a-${randomUUID().slice(0, 8)}@example.test` };

const post = async (
  path: string,
  body: Record<string, unknown>,
  headers: Record<string, string> = {},
): Promise<{ status: number; body: Record<string, unknown> }> => {
  const response = await fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': UA, ...headers },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  return {
    status: response.status,
    body: text === '' ? {} : (JSON.parse(text) as Record<string, unknown>),
  };
};

beforeAll(async () => {
  const variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-passkeys-app-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
    IDENTITY_NATIVE_SIGN_IN: 'enabled',
    IDENTITY_NATIVE_CLIENTS: `${CLIENT}|https://work.example.test/app/signed-in`,
    IDENTITY_PASSKEYS: 'enabled',
    IDENTITY_PASSKEY_ANDROID_APPS: `${PACKAGE}|${FINGERPRINT}`,
    IDENTITY_PASSKEY_WEB_ORIGINS: 'http://localhost:3001',
  };
  saved = { ...process.env };
  for (const key of Object.keys(process.env)) {
    if (key.endsWith('_FILE')) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, variables);
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  const owner = await ownerPool.connect();
  await createOrganisation(owner, org.key, org.id);
  await owner.query('begin');
  await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
  await owner.query(
    `insert into identity_account
       (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
        password_updated_at, status, token_version, mfa_enrolled, must_change_password,
        identity_source, created_at, updated_at, version)
     values ($1, $2, $3, $3, $4, 'scrypt', now(), 'active', 1, false, false, 'local', now(), now(), 1)`,
    [who.id, org.id, who.email, await defaultPasswordHasher.hash(PASSWORD)],
  );
  await owner.query('commit');
  owner.release();
  app = await createApplication(loadEnvironment(variables), { quiet: true });
  await app.listen(0, '127.0.0.1');
  base = `http://127.0.0.1:${String((app.getHttpServer().address() as AddressInfo).port)}`;
});

afterAll(async () => {
  await app?.close();
  await ownerPool?.end();
  for (const key of Object.keys(process.env)) {
    if (!(key in saved)) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, saved);
});

describe('passkeys in the Android app (ADR-0018)', () => {
  const phone = new SoftwareAuthenticator('localhost', ANDROID_ORIGIN);
  let access = '';

  it('publishes the app statement at the host root, not under /api', async () => {
    const response = await fetch(`${base}/.well-known/assetlinks.json`);
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toMatch(/application\/json/);
    expect(await response.json()).toEqual([
      {
        relation: [
          'delegate_permission/common.handle_all_urls',
          'delegate_permission/common.get_login_creds',
        ],
        target: {
          namespace: 'android_app',
          package_name: PACKAGE,
          sha256_cert_fingerprints: [FINGERPRINT],
        },
      },
    ]);
    expect((await fetch(`${base}/api/.well-known/assetlinks.json`)).status).toBe(404);
  });

  it('publishes the related web origins at the host root', async () => {
    const response = await fetch(`${base}/.well-known/webauthn`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ origins: ['http://localhost:3001'] });
  });

  it('adds a passkey from the app session, signed for the app', async () => {
    const signed = await post('/api/auth/native/password', {
      client_id: CLIENT,
      identifier: who.email,
      password: PASSWORD,
      organization: org.key,
    });
    expect(signed.status).toBe(200);
    access = signed.body.access_token as string;
    const bearer = { authorization: `Bearer ${access}` };

    const listed = await fetch(`${base}/api/auth/native/account/passkeys?client_id=${CLIENT}`, {
      headers: { ...bearer, 'user-agent': UA },
    });
    expect(listed.status).toBe(200);
    expect(await listed.json()).toMatchObject({
      passkeys: [],
      confirmed: true,
      password_off: false,
    });

    const options = await post(
      '/api/auth/native/account/passkeys/options',
      { client_id: CLIENT },
      bearer,
    );
    expect(options.status).toBe(200);
    const started = options.body as {
      handle: string;
      options: { challenge: string; user: { id: string } };
    };
    const added = await post(
      '/api/auth/native/account/passkeys',
      { client_id: CLIENT, handle: started.handle, credential: phone.create(started.options) },
      bearer,
    );
    expect(added).toMatchObject({ status: 200, body: { ok: true, name: 'Android phone' } });
  });

  it('refuses the app routes without the app session', async () => {
    const options = await post('/api/auth/native/account/passkeys/options', { client_id: CLIENT });
    expect(options.status).toBe(401);
  });

  it('signs the app in with the passkey: tokens, no code', async () => {
    const options = await post('/api/auth/native/passkey/options', { client_id: CLIENT });
    expect(options.status).toBe(200);
    const { handle, options: request } = options.body as {
      handle: string;
      options: { challenge: string; rpId: string; userVerification: string };
    };
    expect(request).toMatchObject({ rpId: 'localhost', userVerification: 'required' });
    const signed = await post('/api/auth/native/passkey', {
      client_id: CLIENT,
      handle,
      credential: phone.get(request.challenge),
    });
    expect(signed.status).toBe(200);
    expect(signed.body).toMatchObject({ token_type: 'Bearer', organization: org.key });
  });

  it('does not let another client finish a challenge it did not start', async () => {
    const options = await post('/api/auth/native/passkey/options', { client_id: CLIENT });
    const { handle, options: request } = options.body as {
      handle: string;
      options: { challenge: string };
    };
    const signed = await post('/api/auth/native/passkey', {
      client_id: 'school-mobile',
      handle,
      credential: phone.get(request.challenge),
    });
    expect(signed.status).toBe(401);
  });

  it('refuses an answer signed for another app', async () => {
    const options = await post('/api/auth/native/passkey/options', { client_id: CLIENT });
    const { handle, options: request } = options.body as {
      handle: string;
      options: { challenge: string };
    };
    const signed = await post('/api/auth/native/passkey', {
      client_id: CLIENT,
      handle,
      credential: phone.get(
        request.challenge,
        'android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      ),
    });
    expect(signed).toMatchObject({ status: 400, body: { error: 'invalid_passkey' } });
  });

  it('takes JSON only on the app passkey routes', async () => {
    const response = await fetch(`${base}/api/auth/native/passkey/options`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `client_id=${CLIENT}`,
    });
    expect(response.status).toBeGreaterThanOrEqual(400);
    expect(response.status).not.toBe(200);
  });

  it('refuses a cross-site browser on the web passkey routes (origin check)', async () => {
    const response = await fetch(`${base}/api/auth/passkey/options`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://evil.example' },
      body: '{}',
    });
    expect(response.status).toBe(403);
  });
});
