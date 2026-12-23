import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId, type TenantId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment } from '../../config/src/index.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';
import type { AuthService as AuthServiceType } from '../../../apps/api/src/auth/auth.service.js';
import type { SecurityStack } from '../../../apps/api/src/platform/security.js';

/**
 * One School deployment, many schools, each in its own Identity organisation (walkthrough H-1).
 *
 * A multi-organisation client (organisation `*`) creates a new customer's organisation
 * (`POST /api/auth/oidc/organisations`), then signs people in and invites them there, all without
 * a configuration change or a restart. Proved over real HTTP against the real database roles: the
 * runtime role cannot write organisations itself, Munaxa's own keys are never handed out, an
 * existing organisation is never taken over, and a client only ever acts in organisations it
 * serves.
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

const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
}).privateKey;
const run = randomUUID().slice(0, 8);
const ISSUER = 'http://localhost:4001';
const REDIRECT = 'https://school.example.test/api/v1/auth/identity/callback';
const SCHOOL = 'school-many';
const SCHOOL_SECRET = randomBytes(32).toString('base64url');
/** Serves many organisations but may not create any. */
const SIGN_IN_ONLY = 'school-sign-in-only';
const SIGN_IN_ONLY_SECRET = randomBytes(32).toString('base64url');
/** A second creator, for the hourly limit. */
const BUSY = 'school-busy';
const BUSY_SECRET = randomBytes(32).toString('base64url');
/** Docs, bound to one organisation the usual way. */
const DOCS = 'docs-bound';
const DOCS_SECRET = randomBytes(32).toString('base64url');
const docsOrg = { key: `docs-org-${run}`, id: randomUUID() as TenantId };
/** A single-organisation inviter whose organisation a multi-organisation client later serves. */
const LATE = 'docs-late';
const LATE_SECRET = randomBytes(32).toString('base64url');
const lateOrg = { key: `late-org-${run}`, id: randomUUID() as TenantId };
/** An organisation an operator made, served by nobody here. */
const existing = { key: `existing-${run}`, id: randomUUID() as TenantId };
const PASSWORD = `A-test-password-${randomUUID()}`;

let saved: NodeJS.ProcessEnv;
let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let auth: AuthServiceType;
let ownerPool: pg.Pool;
let appPool: pg.Pool;

const basic = (id: string, secret: string): string =>
  `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;

const post = (
  path: string,
  body: Record<string, unknown>,
  credentials: [string, string] = [SCHOOL, SCHOOL_SECRET],
): Promise<Response> =>
  fetch(`${base}/api/auth/oidc/${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
      authorization: basic(...credentials),
    },
    body: JSON.stringify(body),
  });

const create = (key: unknown, name: unknown = `School ${run}`, credentials?: [string, string]) =>
  post('organisations', { key, name }, credentials);

/** Munaxa Control's licence key, as Identity is told it (ADR-0011). */
const control = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const CONTROL_PUBLIC_KEY = control.publicKey.export({ type: 'spki', format: 'pem' }).toString();

/** An approval as Control signs it: a compact ES256 JWS. */
const approval = (
  claims: Record<string, unknown>,
  key: Parameters<typeof sign>[2] = control.privateKey,
): string => {
  const now = Math.floor(Date.now() / 1_000);
  const head = Buffer.from(JSON.stringify({ alg: 'ES256', kid: 'control-test' })).toString(
    'base64url',
  );
  const body = Buffer.from(
    JSON.stringify({
      typ: 'munaxa-organisation-approval',
      iss: 'munaxa-control',
      aud: 'munaxa-identity',
      product: 'school',
      jti: randomUUID(),
      iat: now,
      exp: now + 7 * 24 * 3_600,
      ...claims,
    }),
  ).toString('base64url');
  const signature = sign('sha256', Buffer.from(`${head}.${body}`), {
    key: key as never,
    dsaEncoding: 'ieee-p1363',
  }).toString('base64url');
  return `${head}.${body}.${signature}`;
};

const tenantOf = async (key: string): Promise<string | undefined> =>
  (await ownerPool.query<{ id: string }>('select id from identity_tenant where key = $1', [key]))
    .rows[0]?.id;

const servedBy = async (tenantId: string): Promise<string | undefined> =>
  (
    await ownerPool.query<{ client_id: string }>(
      'select client_id from identity_oidc_client_organisation where tenant_id = $1',
      [tenantId],
    )
  ).rows[0]?.client_id;

const addMember = async (tenant: string, email: string): Promise<void> => {
  const hash = await defaultPasswordHasher.hash(PASSWORD);
  const owner = await ownerPool.connect();
  try {
    await owner.query('begin');
    await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', tenant]);
    await owner.query(
      `insert into identity_account (id, tenant_id, identifier, identifier_normalized, password_hash,
         password_algorithm, status, identity_source, created_by, updated_by, updated_at)
       values ($1, $2, $3, $4, $5, $6, 'active', 'local', 'test', 'test', now())`,
      [randomUUID(), tenant, email, email.toLowerCase(), hash, hash.split('$')[1] ?? 'argon2id'],
    );
    await owner.query('commit');
  } finally {
    owner.release();
  }
};

const sessionIn = async (email: string, organisation: string): Promise<string> => {
  const result = await auth.login({
    identifier: email,
    password: PASSWORD,
    organisation,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
  });
  if (!result.ok) throw new Error('sign-in failed');
  return result.access;
};

const authorize = (params: Record<string, string | undefined>, session?: string) => {
  const query = new URLSearchParams();
  const all: Record<string, string | undefined> = {
    response_type: 'code',
    client_id: SCHOOL,
    redirect_uri: REDIRECT,
    scope: 'openid email profile',
    state: `state-${randomUUID()}`,
    nonce: `nonce-${randomUUID()}`,
    ...params,
  };
  for (const [key, value] of Object.entries(all)) if (value !== undefined) query.set(key, value);
  return fetch(`${base}/api/auth/oidc/authorize?${query.toString()}`, {
    redirect: 'manual',
    headers: session === undefined ? {} : { cookie: `__Host-mx_session=${session}` },
  });
};

const idTokenClaims = (idToken: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(idToken.split('.')[1]!, 'base64url').toString('utf8')) as Record<
    string,
    unknown
  >;

beforeAll(async () => {
  const outbox = await mkdtemp(join(tmpdir(), 'identity-organisations-outbox-'));
  const variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-organisations-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    IDENTITY_OIDC_PROVIDER: 'enabled',
    IDENTITY_OIDC_CLIENTS: [
      `${SCHOOL}|*|${REDIRECT}`,
      `${SIGN_IN_ONLY}|*|${REDIRECT}`,
      `${BUSY}|*|${REDIRECT}`,
      `${DOCS}|${docsOrg.key}|https://docs.example.test/callback`,
      `${LATE}|${lateOrg.key}|https://docs.example.test/callback`,
    ].join(';'),
    IDENTITY_OIDC_CLIENT_SECRETS: `${SCHOOL}=${SCHOOL_SECRET},${SIGN_IN_ONLY}=${SIGN_IN_ONLY_SECRET},${BUSY}=${BUSY_SECRET},${DOCS}=${DOCS_SECRET},${LATE}=${LATE_SECRET}`,
    IDENTITY_OIDC_ORGANISATION_CLIENTS: `${SCHOOL},${BUSY}`,
    IDENTITY_CONTROL_APPROVAL_KEY: CONTROL_PUBLIC_KEY,
    IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled',
    IDENTITY_OIDC_INVITE_CLIENTS: `${SCHOOL},${SIGN_IN_ONLY},${LATE}`,
    IDENTITY_EMAIL_TRANSPORT: 'outbox',
    IDENTITY_EMAIL_FROM: 'no-reply@example.test',
    IDENTITY_EMAIL_OUTBOX_DIR: outbox,
    IDENTITY_PASSWORD_RESET_URL: `${ISSUER}/api/auth/password/reset`,
  };
  saved = { ...process.env };
  for (const key of Object.keys(process.env)) {
    if (key.endsWith('_FILE')) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, variables);
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  appPool = new pg.Pool({ connectionString: APPLICATION_URL, max: 1 });
  const owner = await ownerPool.connect();
  await createOrganisation(owner, docsOrg.key, docsOrg.id);
  await createOrganisation(owner, existing.key, existing.id);
  await createOrganisation(owner, lateOrg.key, lateOrg.id);
  owner.release();

  app = await createApplication(loadEnvironment(variables), { quiet: true });
  await app.listen(0, '127.0.0.1');
  base = `http://127.0.0.1:${String((app.getHttpServer().address() as AddressInfo).port)}`;
  auth = new AuthService(
    app.get<SecurityStack>(SECURITY_STACK),
    loadEnvironment(variables),
    app.get(PrismaService) as never,
  );
});

afterAll(async () => {
  await app?.close();
  await ownerPool?.end();
  await appPool?.end();
  process.env = saved;
});

describe('a product creates a new customer organisation', () => {
  it('creates it once, served by the calling client; a retry changes nothing', async () => {
    const key = `al-noor-${run}`;
    const first = await create(key, 'Al Noor School');
    expect(first.status).toBe(201);
    expect(await first.json()).toEqual({ result: 'created', organisation: key });
    const tenantId = await tenantOf(key);
    expect(tenantId).toBeDefined();
    expect(await servedBy(tenantId!)).toBe(SCHOOL);

    const again = await create(key.toUpperCase(), 'Another name');
    expect(again.status).toBe(200);
    expect(await again.json()).toEqual({ result: 'exists', organisation: key });
    expect(await tenantOf(key)).toBe(tenantId);
    const { rows } = await ownerPool.query<{ name: string }>(
      'select name from identity_tenant where key = $1',
      [key],
    );
    expect(rows[0]?.name).toBe('Al Noor School');
  });

  it('answers two simultaneous requests for one new key with created and exists', async () => {
    const key = `twice-${run}`;
    const answers = await Promise.all([create(key), create(key)]);
    expect(answers.map((r) => r.status).sort()).toEqual([200, 201]);
    expect(await servedBy((await tenantOf(key))!)).toBe(SCHOOL);
  });

  it("never creates Munaxa's own organisations, nor reserved words", async () => {
    for (const key of ['munaxa-group', 'munaxa', `munaxa-${run}`, 'root', 'admin']) {
      const response = await create(key);
      expect(response.status, key).toBe(403);
      expect(await response.json()).toEqual({ error: 'organisation_reserved' });
    }
    expect(await tenantOf(`munaxa-${run}`)).toBeUndefined();
  });

  it('never hands over an existing organisation, nor one a configured client is bound to', async () => {
    const taken = await create(existing.key);
    expect(taken.status).toBe(409);
    expect(await taken.json()).toEqual({ error: 'organisation_taken' });
    expect(await servedBy(existing.id)).toBeUndefined();

    const docs = await create(docsOrg.key);
    expect(docs.status).toBe(409);
    expect(await servedBy(docsOrg.id)).toBeUndefined();

    // Another creator cannot take one this client made either.
    const mine = `mine-${run}`;
    expect((await create(mine)).status).toBe(201);
    const theirs = await create(mine, 'x', [BUSY, BUSY_SECRET]);
    expect(theirs.status).toBe(409);
    expect(await servedBy((await tenantOf(mine))!)).toBe(SCHOOL);
  });

  it('serves an existing customer organisation only with an approval Control signed for it (ADR-0011)', async () => {
    const customer = { key: `customer-${run}`, id: randomUUID() as TenantId };
    const owner = await ownerPool.connect();
    await createOrganisation(owner, customer.key, customer.id);
    owner.release();
    const withApproval = (token: unknown, credentials?: [string, string]) =>
      post('organisations', { key: customer.key, name: 'Customer', approval: token }, credentials);

    // Without one, or with one that is not Control's, for another organisation or product,
    // expired, or tampered: nothing is handed over.
    expect((await create(customer.key)).status).toBe(409);
    const stranger = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const now = Math.floor(Date.now() / 1_000);
    const good = approval({ org: customer.key });
    const [h, b] = good.split('.');
    const tampered = `${h ?? ''}.${Buffer.from(
      JSON.stringify({ ...JSON.parse(Buffer.from(b ?? '', 'base64url').toString()), org: 'x' }),
    ).toString('base64url')}.${good.split('.')[2] ?? ''}`;
    for (const token of [
      approval({ org: customer.key }, stranger.privateKey),
      approval({ org: `other-${run}` }),
      approval({ org: customer.key, product: 'docs' }),
      approval({ org: customer.key, aud: 'someone-else' }),
      approval({ org: customer.key, iat: now - 40 * 86_400, exp: now - 3_600 }),
      approval({ org: customer.key, exp: now + 60 * 86_400 }),
      tampered,
      'not-a-token',
      42,
    ]) {
      const refused = await withApproval(token);
      expect(refused.status).toBe(403);
      expect(await refused.json()).toEqual({ error: 'approval_refused' });
    }
    expect(await servedBy(customer.id)).toBeUndefined();

    // With it, the client serves the customer's organisation; a retry changes nothing.
    const granted = await withApproval(good);
    expect(granted.status).toBe(200);
    expect(await granted.json()).toEqual({ result: 'exists', organisation: customer.key });
    expect(await servedBy(customer.id)).toBe(SCHOOL);
    expect((await withApproval(good)).status).toBe(200);
    // Another multi-organisation client (the customer's second product) never gets it unapproved,
    // nor with an approval already used, but joins with its own (23 Dec 2026: Docs and Work both
    // made from Control); the first keeps it.
    const unapproved = await post('organisations', { key: customer.key, name: 'Customer' }, [
      BUSY,
      BUSY_SECRET,
    ]);
    expect(unapproved.status).toBe(409);
    expect(await unapproved.json()).toEqual({ error: 'organisation_taken' });
    const reused = await withApproval(good, [BUSY, BUSY_SECRET]);
    expect(reused.status).toBe(403);
    expect(await reused.json()).toEqual({ error: 'approval_refused' });
    const joined = await withApproval(approval({ org: customer.key }), [BUSY, BUSY_SECRET]);
    expect(joined.status).toBe(200);
    expect(await joined.json()).toEqual({ result: 'exists', organisation: customer.key });
    const servers = (
      await ownerPool.query<{ client_id: string }>(
        'select client_id from identity_oidc_client_organisation where tenant_id = $1 order by 1',
        [customer.id],
      )
    ).rows.map((row) => row.client_id);
    expect(servers).toEqual([BUSY, SCHOOL].sort());
    // Each approval grants once: with the grant removed (an operator taking it back), the same
    // approval does not grant again, and the grant's audit names the approval behind it.
    const again = { key: `again-${run}`, id: randomUUID() as TenantId };
    const second = await ownerPool.connect();
    await createOrganisation(second, again.key, again.id);
    second.release();
    const once = approval({ org: again.key });
    const first = await post('organisations', { key: again.key, name: 'Again', approval: once });
    expect(first.status).toBe(200);
    // As a database administrator would (the grants table has no delete policy).
    const revoke = new pg.Client({ connectionString: process.env['TEST_SUPERUSER_URL'] });
    await revoke.connect();
    try {
      const removed = await revoke.query(
        'delete from identity_oidc_client_organisation where tenant_id = $1',
        [again.id],
      );
      expect(removed.rowCount).toBe(1);
    } finally {
      await revoke.end();
    }
    const replay = await post('organisations', { key: again.key, name: 'Again', approval: once });
    expect(replay.status).toBe(403);
    expect(await replay.json()).toEqual({ error: 'approval_refused' });
    expect(await servedBy(again.id)).toBeUndefined();
    // Munaxa's own organisations stay out of reach.
    const ours = await post('organisations', {
      key: 'munaxa-group',
      name: 'x',
      approval: approval({ org: 'munaxa-group' }),
    });
    expect(ours.status).toBe(403);
  });

  it('refuses a client not allowed to create, a wrong secret and a malformed request', async () => {
    const notAllowed = await create(`x-${run}`, 'x', [SIGN_IN_ONLY, SIGN_IN_ONLY_SECRET]);
    expect(notAllowed.status).toBe(403);
    expect(await notAllowed.json()).toEqual({ error: 'organisations_not_allowed' });
    const bound = await create(`y-${run}`, 'y', [DOCS, DOCS_SECRET]);
    expect(bound.status).toBe(403);
    const wrong = await create(`z-${run}`, 'z', [SCHOOL, randomBytes(32).toString('base64url')]);
    expect(wrong.status).toBe(401);
    for (const [key, name] of [
      ['a', 'one letter'],
      ['-leading', 'x'],
      ['has space', 'x'],
      ['x'.repeat(65), 'x'],
      [`ok-${run}`, ''],
      [`ok-${run}`, 'n'.repeat(201)],
      [`ok-${run}`, 'line\nbreak'],
      [42, 'x'],
    ] as const) {
      const response = await create(key, name);
      expect(response.status, String(key)).toBe(400);
    }
    expect(await tenantOf(`ok-${run}`)).toBeUndefined();
  });

  it('creates at most 20 organisations per client per hour', async () => {
    // Twenty made in the last hour (written as the owner: the edge's per-address budget would
    // stop a test that made them over HTTP first).
    for (let index = 0; index < 20; index += 1) {
      const id = randomUUID();
      await ownerPool.query(`insert into identity_tenant (id, key, name) values ($1, $2, 'x')`, [
        id,
        `busy-${run}-${index}`,
      ]);
      const owner = await ownerPool.connect();
      try {
        await owner.query('begin');
        await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', id]);
        await owner.query(
          `insert into identity_oidc_client_organisation (client_id, tenant_id, created_by)
           values ($1, $2, 'test')`,
          [BUSY, id],
        );
        await owner.query('commit');
      } finally {
        owner.release();
      }
    }
    const limited = await create(`busy-${run}-20`, 'x', [BUSY, BUSY_SECRET]);
    expect(limited.status).toBe(429);
    expect(await limited.json()).toEqual({ error: 'too_many_organisations' });
    expect(await tenantOf(`busy-${run}-20`)).toBeUndefined();
  });

  it('binds even the owner: a grant is written only in its own organisation', async () => {
    await expect(
      ownerPool.query(
        `insert into identity_oidc_client_organisation (client_id, tenant_id, created_by)
         values ($1, $2, 'x')`,
        [SCHOOL, existing.id],
      ),
    ).rejects.toThrow(/row-level security/);
  });

  it('leaves the runtime role unable to write organisations or grants directly', async () => {
    await expect(
      appPool.query(`insert into identity_tenant (id, key, name) values ($1, $2, 'x')`, [
        randomUUID(),
        `direct-${run}`,
      ]),
    ).rejects.toThrow(/permission denied/);
    await expect(
      appPool.query(
        `insert into identity_oidc_client_organisation (client_id, tenant_id, created_by)
         values ($1, $2, 'x')`,
        [SCHOOL, existing.id],
      ),
    ).rejects.toThrow(/permission denied/);
    await expect(
      appPool.query(`update identity_tenant set name = 'x' where id = $1`, [existing.id]),
    ).rejects.toThrow(/permission denied/);
  });
});

describe('signing in and inviting in a served organisation', () => {
  const key = `sign-in-${run}`;
  const member = `principal-${run}@example.test`;
  let tenantId = '';

  beforeAll(async () => {
    expect((await create(key, 'Sign-in School')).status).toBe(201);
    tenantId = (await tenantOf(key))!;
    await addMember(tenantId, member);
  });

  it('issues a code for the named organisation, and an id token that says which', async () => {
    const session = await sessionIn(member, key);
    const nonce = `nonce-${randomUUID()}`;
    const response = await authorize({ organization: key, nonce }, session);
    expect(response.status).toBe(303);
    const location = new URL(response.headers.get('location')!);
    const code = location.searchParams.get('code');
    expect(code).not.toBeNull();

    const token = await fetch(`${base}/api/auth/oidc/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code!,
        redirect_uri: REDIRECT,
        client_id: SCHOOL,
        client_secret: SCHOOL_SECRET,
      }).toString(),
    });
    expect(token.status).toBe(200);
    const claims = idTokenClaims(((await token.json()) as { id_token: string }).id_token);
    expect(claims).toMatchObject({ aud: SCHOOL, org: key, tid: tenantId, nonce });
  });

  it('sends somebody not signed in to sign in to that organisation', async () => {
    const response = await authorize({ organization: key });
    expect(response.status).toBe(303);
    const location = response.headers.get('location')!;
    expect(location).toMatch(new RegExp(`^/api/auth/login\\?organisation=${key}&`));
  });

  it("uses the person's own organisation when the request names none (School without a code)", async () => {
    // Not signed in: sign in with the address alone, then back to this same request.
    const anonymous = await authorize({});
    expect(anonymous.status).toBe(303);
    const login = anonymous.headers.get('location')!;
    expect(login).toMatch(/^\/api\/auth\/login\?returnTo=%2Fapi%2Fauth%2Foidc%2Fauthorize%3F/);
    expect(login).not.toContain('organisation=');
    // Under prompt=none there is no page to show.
    const silent = await authorize({ prompt: 'none' });
    expect(new URL(silent.headers.get('location')!).searchParams.get('error')).toBe(
      'login_required',
    );

    // Signed in to an organisation this client serves: a code for it, and the id token says which.
    const session = await sessionIn(member, key);
    const nonce = `nonce-${randomUUID()}`;
    const response = await authorize({ nonce }, session);
    expect(response.status).toBe(303);
    const code = new URL(response.headers.get('location')!).searchParams.get('code');
    expect(code).not.toBeNull();
    const token = await fetch(`${base}/api/auth/oidc/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code!,
        redirect_uri: REDIRECT,
        client_id: SCHOOL,
        client_secret: SCHOOL_SECRET,
      }).toString(),
    });
    expect(token.status).toBe(200);
    const claims = idTokenClaims(((await token.json()) as { id_token: string }).id_token);
    expect(claims).toMatchObject({ aud: SCHOOL, org: key, tid: tenantId, nonce });
  });

  it('refuses a request naming no organisation from somebody in none this client serves', async () => {
    const stranger = `stranger-${run}@example.test`;
    await addMember(docsOrg.id, stranger);
    const session = await sessionIn(stranger, docsOrg.key);
    const response = await authorize({}, session);
    expect(response.status).toBe(303);
    const location = new URL(response.headers.get('location')!);
    expect(location.origin + location.pathname).toBe(REDIRECT);
    expect(location.searchParams.get('error')).toBe('access_denied');
    expect(location.searchParams.get('code')).toBeNull();
  });

  it('refuses an authorize request for an organisation it does not serve', async () => {
    for (const organization of [existing.key, docsOrg.key, 'munaxa-group', 'nope']) {
      const response = await authorize({ organization });
      expect(response.status, String(organization)).toBe(303);
      const location = new URL(response.headers.get('location')!);
      expect(location.origin + location.pathname).toBe(REDIRECT);
      expect(location.searchParams.get('error')).toBe('invalid_request');
      expect(location.searchParams.get('code')).toBeNull();
    }
  });

  it("refuses a person whose session is in another organisation, even this client's", async () => {
    const otherKey = `sign-in-other-${run}`;
    expect((await create(otherKey, 'Other School')).status).toBe(201);
    const outsider = `outsider-${run}@example.test`;
    await addMember((await tenantOf(otherKey))!, outsider);
    const session = await sessionIn(outsider, otherKey);
    const response = await authorize({ organization: key }, session);
    expect(response.status).toBe(303);
    expect(new URL(response.headers.get('location')!).searchParams.get('error')).toBe(
      'access_denied',
    );
  });

  it('invites only into a served organisation that no other configured client shares', async () => {
    const invite = (organisation: unknown, credentials?: [string, string]) =>
      post(
        'accounts',
        { email: `teacher-${randomUUID().slice(0, 6)}@example.test`, organisation },
        credentials,
      );
    expect((await invite(key)).status).toBe(201);
    expect(await (await invite(undefined)).json()).toEqual({ error: 'organisation_required' });
    for (const organisation of [existing.key, docsOrg.key, 'munaxa-group']) {
      const response = await invite(organisation);
      expect(response.status, organisation).toBe(403);
      expect(await response.json()).toEqual({ error: 'organisation_not_served' });
    }
    // Another multi-organisation client cannot invite into this client's school.
    expect((await invite(key, [SIGN_IN_ONLY, SIGN_IN_ONLY_SECRET])).status).toBe(403);
  });

  // ADR-0010: an organisation is the customer, whichever products it uses. A school that also uses
  // Docs or Work keeps one organisation, so a second client serving it no longer stops invitations.
  it("keeps a single-organisation inviter's invitations working once a multi-organisation client serves its organisation too", async () => {
    const invite = () =>
      post('accounts', { email: `late-${randomUUID().slice(0, 6)}@example.test` }, [
        LATE,
        LATE_SECRET,
      ]);
    expect((await invite()).status).toBe(201);
    const owner = await ownerPool.connect();
    try {
      await owner.query('begin');
      await owner.query("select set_config('identity.tenant_id', $1, true)", [lateOrg.id]);
      await owner.query(
        `insert into identity_oidc_client_organisation (client_id, tenant_id, created_by)
         values ($1, $2, 'test')`,
        [SCHOOL, lateOrg.id],
      );
      await owner.query('commit');
    } finally {
      owner.release();
    }
    expect((await invite()).status).toBe(201);
  });
});
