import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';

import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment } from '../../config/src/index.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';
import type { AuthService as AuthServiceType } from '../../../apps/api/src/auth/auth.service.js';
import type { SecurityStack } from '../../../apps/api/src/platform/security.js';

/**
 * The organisation role routes and introspection's `grants` over real HTTP, through the whole
 * application as `main.ts` builds it (ADR-0009): the `api` prefix, the edge (which must let a
 * product's API call these routes with no `Origin`), and the controllers. The decisions are proved
 * against the stores in `work-grant-transport.integration.test.ts`; this proves the contract a
 * product codes against: paths, status codes, response codes and shapes.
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
});
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const org = { key: `roles-http-${randomUUID().slice(0, 8)}`, id: randomUUID() as TenantId };
const VARIABLES = {
  NODE_ENV: 'test',
  IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
  DATABASE_URL: APPLICATION_URL,
  IDENTITY_BASE_URL: 'http://localhost:4001',
  IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
  IDENTITY_SIGNING_KID: 'identity-roles-http-test',
  IDENTITY_SIGNING_PRIVATE_KEY: signingKey.privateKey,
  CSRF_TRUSTED_ORIGINS: 'http://localhost:3001',
};
const ADMIN_GRANTS = ['work:identity:membership:manage', 'work:organization:unit:read'];
const EMPLOYEE_GRANTS = ['work:leave:read-own', 'work:leave:request-own'];

let saved: NodeJS.ProcessEnv;
let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let security: SecurityStack;
let auth: AuthServiceType;
let ownerPool: pg.Pool;

const asOwner = async (sql: string, values: unknown[]): Promise<void> => {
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

const person = async (): Promise<{ id: UserId; identifier: string }> => {
  const id = randomUUID() as UserId;
  const identifier = `r-${randomUUID().slice(0, 10)}@example.test`;
  const encoded = await defaultPasswordHasher.hash(PASSWORD);
  await asOwner(
    `insert into identity_account
       (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
        password_updated_at, status, token_version, mfa_enrolled, must_change_password,
        identity_source, created_at, updated_at, version)
     values ($1, $2, $3, $3, $4, 'scrypt', now(), 'active', 1, false, false, 'local', now(), now(), 1)`,
    [id, org.id, identifier, encoded],
  );
  return { id, identifier };
};

/**
 * A signed-in token. `secondFactor` marks its session as an MFA sign-in leaves it: the routes refuse
 * an administrator without one whatever `MFA_POLICY` says (Work security review H-1).
 */
const tokenFor = async (identifier: string, secondFactor = true): Promise<string> => {
  const result = await auth.login({
    identifier,
    password: PASSWORD,
    organisation: org.key,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
  });
  if (!result.ok) throw new Error('sign-in failed');
  if (secondFactor) {
    const { sid } = JSON.parse(
      Buffer.from(result.access.split('.')[1] ?? '', 'base64url').toString('utf8'),
    ) as { sid: string };
    await asOwner('update identity_session set mfa_satisfied = true where id = $1', [sid]);
  }
  return result.access;
};

const call = (method: string, path: string, token?: string, extra: Record<string, string> = {}) =>
  fetch(`${base}${path}`, {
    method,
    headers: { ...(token === undefined ? {} : { authorization: `Bearer ${token}` }), ...extra },
  });

const ROUTES = '/api/auth/organisation/products/work';

beforeAll(async () => {
  saved = { ...process.env };
  for (const key of Object.keys(process.env)) {
    if (key.endsWith('_FILE')) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, VARIABLES);
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  const owner = await ownerPool.connect();
  await createOrganisation(owner, org.key, org.id);
  owner.release();
  for (const [key, grants] of [
    ['work-org-admin', ADMIN_GRANTS],
    ['work-employee', EMPLOYEE_GRANTS],
  ] as const) {
    await asOwner(
      `insert into identity_role (id, tenant_id, key, name, description, permissions, inherits, system, created_at, updated_at)
       values ($1, $2, $3, $3, 'test', $4, '{}', true, now(), now())`,
      [randomUUID(), org.id, key, grants],
    );
  }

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

describe('the organisation role routes (ADR-0009)', () => {
  it('list, give and take a Work role, with no Origin, as a product API calls them', async () => {
    const admin = await person();
    await security.roles.assign({
      tenantId: org.id,
      userId: admin.id,
      roleId: 'work-org-admin',
      assignedAt: Date.now(),
    });
    const token = await tokenFor(admin.identifier);
    const member = await person();

    const roles = await call('GET', `${ROUTES}/roles`, token);
    expect(roles.status).toBe(200);
    expect(roles.headers.get('cache-control')).toBe('no-store');
    expect(await roles.json()).toEqual({
      roles: [
        { key: 'work-employee', name: 'work-employee', description: 'test', requiresMfa: false },
        { key: 'work-org-admin', name: 'work-org-admin', description: 'test', requiresMfa: true },
      ],
    });

    const given = await call('PUT', `${ROUTES}/members/${member.id}/roles/work-employee`, token);
    expect(given.status).toBe(200);
    expect(await given.json()).toEqual({
      accountId: member.id,
      role: 'work-employee',
      changed: true,
    });

    const listed = await call('GET', `${ROUTES}/members/${member.id}/roles`, token);
    const body = (await listed.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      accountId: member.id,
      identifier: member.identifier,
      status: 'active',
      roles: [{ key: 'work-employee' }],
    });

    // The member's own session now answers the new grants, with no restart and no new sign-in.
    const memberToken = await tokenFor(member.identifier);
    const introspected = await fetch(`${base}/api/auth/introspect?grants=munaxa-work`, {
      headers: { authorization: `Bearer ${memberToken}` },
    });
    expect(await introspected.json()).toMatchObject({ active: true, grants: EMPLOYEE_GRANTS });

    const taken = await call('DELETE', `${ROUTES}/members/${member.id}/roles/work-employee`, token);
    expect(await taken.json()).toEqual({
      accountId: member.id,
      role: 'work-employee',
      changed: true,
    });
    const after = await fetch(`${base}/api/auth/introspect?grants=munaxa-work`, {
      headers: { authorization: `Bearer ${memberToken}` },
    });
    expect(await after.json()).toMatchObject({ active: true, grants: [] });
  });

  it('answer the documented codes for each refusal', async () => {
    const admin = await person();
    await security.roles.assign({
      tenantId: org.id,
      userId: admin.id,
      roleId: 'work-org-admin',
      assignedAt: Date.now(),
    });
    const token = await tokenFor(admin.identifier);
    const plain = await person();
    const plainToken = await tokenFor(plain.identifier);
    const passwordOnly = await tokenFor(admin.identifier, false);
    // Two-step is optional (ADR-0014): a password session administers until the administrator
    // turns two-step on; then it must have been used.
    expect((await call('GET', `${ROUTES}/roles`, passwordOnly)).status).toBe(200);
    await asOwner('update identity_account set mfa_enrolled = true where id = $1', [admin.id]);

    const expectations: [Response, number, string][] = [
      [await call('GET', `${ROUTES}/roles`), 401, 'AUTH_UNAUTHENTICATED'],
      [await call('GET', `${ROUTES}/roles`, plainToken), 403, 'AUTH_FORBIDDEN'],
      // Two-step turned on, and this session did not use it: no administration (H-1, ADR-0014).
      [await call('GET', `${ROUTES}/roles`, passwordOnly), 403, 'AUTH_MFA_REQUIRED'],
      [
        await call('PUT', `${ROUTES}/members/${admin.id}/roles/work-employee`, token),
        403,
        'SELF_ASSIGNMENT',
      ],
      [
        await call('GET', '/api/auth/organisation/products/control/roles', token),
        404,
        'PRODUCT_NOT_FOUND',
      ],
      [
        await call('PUT', `${ROUTES}/members/${randomUUID()}/roles/work-employee`, token),
        404,
        'ACCOUNT_NOT_FOUND',
      ],
      [
        await call('PUT', `${ROUTES}/members/${plain.id}/roles/work-nothing`, token),
        404,
        'ROLE_NOT_FOUND',
      ],
      [
        await call('PUT', `${ROUTES}/members/${plain.id}/roles/Work_Bad!`, token),
        400,
        'INVALID_REQUEST',
      ],
      [
        await call('GET', `${ROUTES}/roles`, token, { 'sec-fetch-site': 'same-origin' }),
        403,
        'BROWSER_REQUEST_REFUSED',
      ],
    ];
    for (const [response, status, code] of expectations) {
      expect([response.status, await response.json()]).toEqual([status, { code }]);
    }
  });

  it('never leave the organisation without an administrator (L-2)', async () => {
    await asOwner(
      `delete from identity_role_assignment
        where role_id = (select id from identity_role where key = 'work-org-admin')`,
      [],
    );
    await security.resolver.invalidateTenant(org.id);
    const admin = await person();
    await security.roles.assign({
      tenantId: org.id,
      userId: admin.id,
      roleId: 'work-org-admin',
      assignedAt: Date.now(),
    });
    const token = await tokenFor(admin.identifier);
    const removed = await call(
      'DELETE',
      `${ROUTES}/members/${admin.id}/roles/work-org-admin`,
      token,
    );
    expect([removed.status, await removed.json()]).toEqual([409, { code: 'LAST_ADMINISTRATOR' }]);
  });

  it('refuse anything a browser sends, before reading the token (I-1)', async () => {
    const admin = await person();
    await security.roles.assign({
      tenantId: org.id,
      userId: admin.id,
      roleId: 'work-org-admin',
      assignedAt: Date.now(),
    });
    const token = await tokenFor(admin.identifier);
    const member = await person();
    const ridden = await call(
      'PUT',
      `${ROUTES}/members/${member.id}/roles/work-employee`,
      undefined,
      {
        cookie: `__Host-mx_session=${token}`,
        origin: 'https://evil.example',
      },
    );
    expect([ridden.status, await ridden.json()]).toEqual([
      403,
      { code: 'BROWSER_REQUEST_REFUSED' },
    ]);
    // Even with the administrator's own bearer token beside it.
    const both = await call('PUT', `${ROUTES}/members/${member.id}/roles/work-employee`, token, {
      cookie: `__Host-mx_session=${token}`,
    });
    expect(both.status).toBe(403);
    expect(await security.roles.listAssignments(org.id, member.id)).toEqual([]);
  });
});
