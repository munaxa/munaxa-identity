import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment } from '../../config/src/index.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';
import type { AuthService as AuthServiceType } from '../../../apps/api/src/auth/auth.service.js';
import type { SecurityStack } from '../../../apps/api/src/platform/security.js';

/**
 * A product removes a customer's sign-in organisation once it deleted that customer's data (owner,
 * 20 Dec 2026: 90 days after cancelling, the data is deleted).
 *
 *     POST /api/auth/oidc/organisations/close    organisation, deletion
 *
 * Proved over real HTTP against the real database roles: only the client that serves the
 * organisation may close it; an organisation it made is erased to the last row; one it was only let
 * into is left; and a person whose password lives in the closed organisation still signs in to
 * every other organisation they belong to.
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
const SCHOOL = 'school-closing';
const SCHOOL_SECRET = randomBytes(32).toString('base64url');
/** Another creator: never closes what it does not serve. */
const OTHER = 'school-other';
const OTHER_SECRET = randomBytes(32).toString('base64url');
/** Serves many organisations but may not create, nor close, any. */
const SIGN_IN_ONLY = 'school-close-sign-in-only';
const SIGN_IN_ONLY_SECRET = randomBytes(32).toString('base64url');
const PASSWORD = `A-test-password-${randomUUID()}`;

const control = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const CONTROL_PUBLIC_KEY = control.publicKey.export({ type: 'spki', format: 'pem' }).toString();

let saved: NodeJS.ProcessEnv;
let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let auth: AuthServiceType;
let ownerPool: pg.Pool;

const basic = (id: string, secret: string): string =>
  `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;

const post = (
  path: string,
  body: Record<string, unknown>,
  credentials: [string, string] | null = [SCHOOL, SCHOOL_SECRET],
): Promise<Response> =>
  fetch(`${base}/api/auth/oidc/${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
      ...(credentials === null ? {} : { authorization: basic(...credentials) }),
    },
    body: JSON.stringify(body),
  });

const create = (key: string) => post('organisations', { key, name: `Customer ${key}` });
/** A close as a product sends it: with Control's signed deletion for this organisation. */
const close = (organisation: unknown, credentials?: [string, string] | null) => {
  const deletion = randomUUID();
  return post(
    'organisations/close',
    {
      organisation,
      deletion,
      approval: approval(String(organisation).toLowerCase(), {
        typ: 'munaxa-organisation-deletion',
        jti: deletion,
      }),
    },
    credentials,
  );
};

/** An approval as Munaxa Control signs it (ADR-0011), or its signed deletion. */
const approval = (
  org: string,
  claims: { typ?: string; jti?: string; product?: string; exp?: number } = {},
  key = control.privateKey,
): string => {
  const now = Math.floor(Date.now() / 1_000);
  const head = Buffer.from(JSON.stringify({ alg: 'ES256', kid: 'control-test' })).toString(
    'base64url',
  );
  const body = Buffer.from(
    JSON.stringify({
      typ: claims.typ ?? 'munaxa-organisation-approval',
      iss: 'munaxa-control',
      aud: 'munaxa-identity',
      product: claims.product ?? 'school',
      org,
      jti: claims.jti ?? randomUUID(),
      iat: now,
      exp: claims.exp ?? now + 3_600,
    }),
  ).toString('base64url');
  const signature = sign('sha256', Buffer.from(`${head}.${body}`), {
    key,
    dsaEncoding: 'ieee-p1363',
  }).toString('base64url');
  return `${head}.${body}.${signature}`;
};

const tenantOf = async (key: string): Promise<string | undefined> =>
  (await ownerPool.query<{ id: string }>('select id from identity_tenant where key = $1', [key]))
    .rows[0]?.id;

/** Run `work` as the owner, inside one organisation's context (row-level security still applies). */
const asOwner = async <T>(
  tenant: string,
  work: (client: pg.PoolClient) => Promise<T>,
  personScope = false,
): Promise<T> => {
  const owner = await ownerPool.connect();
  try {
    await owner.query('begin');
    await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', tenant]);
    if (personScope) {
      await owner.query("select set_config('identity.person_scope', 'on', true)");
    }
    const result = await work(owner);
    await owner.query('commit');
    return result;
  } catch (error) {
    await owner.query('rollback').catch(() => undefined);
    throw error;
  } finally {
    owner.release();
  }
};

const addMember = async (tenant: string, email: string): Promise<string> => {
  const hash = await defaultPasswordHasher.hash(PASSWORD);
  const id = randomUUID();
  const number = `E-${id.slice(0, 8)}`;
  await asOwner(tenant, (owner) =>
    owner.query(
      `insert into identity_account (id, tenant_id, identifier, identifier_normalized, password_hash,
         password_algorithm, status, identity_source, employee_number, employee_number_normalized,
         created_by, updated_by, updated_at)
       values ($1, $2, $3, $4, $5, $6, 'active', 'local', $7, $8, 'test', 'test', now())`,
      [
        id,
        tenant,
        email,
        email.toLowerCase(),
        hash,
        hash.split('$')[1] ?? 'argon2id',
        number,
        number.toLowerCase(),
      ],
    ),
  );
  return id;
};

/** A role held by the account, so that roles and assignments are there to be removed. */
const giveRole = async (tenant: string, account: string): Promise<void> => {
  await asOwner(tenant, async (owner) => {
    const role = randomUUID();
    await owner.query(
      `insert into identity_role (id, tenant_id, key, name, permissions, inherits, updated_at)
       values ($1, $2, $3, 'Admin', '{school:admin}', '{}', now())`,
      [role, tenant, `admin-${randomUUID().slice(0, 6)}`],
    );
    await owner.query(
      `insert into identity_role_assignment (tenant_id, account_id, role_id, assigned_at)
       values ($1, $2, $3, now())`,
      [tenant, account, role],
    );
  });
};

/** The person homed at `home` also belongs to `elsewhere`, through a linked membership. */
const link = async (home: string, homeAccount: string, elsewhere: string, email: string) => {
  const person = randomUUID();
  await asOwner(
    home,
    (owner) =>
      owner.query(
        `insert into identity_person (id, identifier_normalized, home_tenant_id, home_account_id,
           created_by) values ($1, $2, $3, $4, 'test')`,
        [person, email.toLowerCase(), home, homeAccount],
      ),
    true,
  );
  const linked = randomUUID();
  await asOwner(elsewhere, (owner) =>
    owner.query(
      `insert into identity_account (id, tenant_id, identifier, identifier_normalized, status,
         identity_source, linked_person_id, email_verified_at, created_by, updated_by, updated_at)
       values ($1, $2, $3, $4, 'active', 'local', $5, now(), 'test', 'test', now())`,
      [linked, elsewhere, email, email.toLowerCase(), person],
    ),
  );
  return { person, linked };
};

const signIn = (email: string, organisation: string) =>
  auth.login({
    identifier: email,
    password: PASSWORD,
    organisation,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
  });

/** Rows of every table that holds an organisation's data, as the owner sees them in its context. */
const rowsOf = async (tenant: string): Promise<Record<string, number>> =>
  asOwner(tenant, async (owner) => {
    const counts: Record<string, number> = {};
    for (const table of [
      'identity_account',
      'identity_session',
      'identity_refresh_token',
      'identity_reset_token',
      'identity_role',
      'identity_role_assignment',
      'identity_mfa_enrollment',
      'identity_mfa_recovery_code',
      'identity_passkey',
      'identity_sso_connection',
      'identity_audit_event',
      'identity_organisation_approval',
    ]) {
      const { rows } = await owner.query<{ n: string }>(
        `select count(*) as n from ${table} where tenant_id = $1`,
        [tenant],
      );
      counts[table] = Number(rows[0]?.n ?? 0);
    }
    const grants = await owner.query<{ n: string }>(
      'select count(*) as n from identity_oidc_client_organisation where tenant_id = $1',
      [tenant],
    );
    counts['identity_oidc_client_organisation'] = Number(grants.rows[0]?.n ?? 0);
    return counts;
  });

const persons = async (tenant: string): Promise<number> =>
  asOwner(
    tenant,
    async (owner) =>
      Number(
        (
          await owner.query<{ n: string }>(
            'select count(*) as n from identity_person where home_tenant_id = $1',
            [tenant],
          )
        ).rows[0]?.n ?? 0,
      ),
    true,
  );

beforeAll(async () => {
  const outbox = await mkdtemp(join(tmpdir(), 'identity-close-outbox-'));
  const variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-close-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    IDENTITY_OIDC_PROVIDER: 'enabled',
    IDENTITY_OIDC_CLIENTS: [
      `${SCHOOL}|*|${REDIRECT}`,
      `${OTHER}|*|${REDIRECT}`,
      `${SIGN_IN_ONLY}|*|${REDIRECT}`,
    ].join(';'),
    IDENTITY_OIDC_CLIENT_SECRETS: `${SCHOOL}=${SCHOOL_SECRET},${OTHER}=${OTHER_SECRET},${SIGN_IN_ONLY}=${SIGN_IN_ONLY_SECRET}`,
    IDENTITY_OIDC_ORGANISATION_CLIENTS: `${SCHOOL},${OTHER}`,
    IDENTITY_CONTROL_APPROVAL_KEY: CONTROL_PUBLIC_KEY,
    IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled',
    IDENTITY_OIDC_INVITE_CLIENTS: `${SCHOOL}`,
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
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 2 });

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
  process.env = saved;
});

/** The lasting record of closes of one organisation, as only a close's function may read it. */
const closures = async (
  organisation: string,
): Promise<{ key: string; client: string; result: string; removed: number; kept: number }[]> => {
  const owner = await ownerPool.connect();
  try {
    await owner.query('begin');
    await owner.query("select set_config('identity.closure_scope', 'on', true)");
    const { rows } = await owner.query<{
      key: string;
      client: string;
      result: string;
      removed: number;
      kept: number;
    }>(
      `select organisation_key as key, client_id as client, result,
              accounts_removed as removed, homes_kept as kept
         from identity_organisation_closure where organisation_id = $1 order by closed_at`,
      [organisation],
    );
    await owner.query('rollback');
    return rows;
  } finally {
    owner.release();
  }
};

describe('a product closes the organisation it made for a customer', () => {
  it('erases every row of it, and the organisation itself; again answers gone', async () => {
    const key = `closing-${run}`;
    expect((await create(key)).status).toBe(201);
    const tenant = (await tenantOf(key))!;
    const admin = await addMember(tenant, `admin-${run}@example.test`);
    await addMember(tenant, `teacher-${run}@example.test`);
    await giveRole(tenant, admin);
    const session = await signIn(`admin-${run}@example.test`, key);
    expect(session.ok).toBe(true);
    const before = await rowsOf(tenant);
    expect(before['identity_account']).toBe(2);
    expect(before['identity_session']).toBeGreaterThan(0);
    expect(before['identity_role_assignment']).toBe(1);
    expect(before['identity_audit_event']).toBeGreaterThan(0);

    const closed = await close(key.toUpperCase());
    expect(closed.status).toBe(200);
    expect(await closed.json()).toEqual({ result: 'erased', organisation: key });

    expect(await tenantOf(key)).toBeUndefined();
    expect(Object.values(await rowsOf(tenant)).every((n) => n === 0)).toBe(true);
    expect((await signIn(`admin-${run}@example.test`, key)).ok).toBe(false);

    // A lasting record outlives the organisation and its audit trail (review 20 Dec, L-3).
    expect(await closures(tenant)).toEqual([
      { key, client: SCHOOL, result: 'erased', removed: 2, kept: 0 },
    ]);

    const again = await close(key);
    expect(again.status).toBe(200);
    expect(await again.json()).toEqual({ result: 'gone', organisation: key });
    // The key is free for a new customer.
    expect((await create(key)).status).toBe(201);
  });

  it('closes by organisation id too, as Work keeps it', async () => {
    const key = `by-id-${run}`;
    expect((await create(key)).status).toBe(201);
    const tenant = (await tenantOf(key))!;
    await addMember(tenant, `by-id-${run}@example.test`);
    const byId = (organisationId: string, extra: Record<string, unknown> = {}) => {
      const deletion = randomUUID();
      return post('organisations/close', {
        organisationId,
        deletion,
        approval: approval(key, { typ: 'munaxa-organisation-deletion', jti: deletion }),
        ...extra,
      });
    };

    // Both, or an id that is not one: refused.
    expect((await byId(tenant, { organisation: key })).status).toBe(400);
    expect((await byId('not-an-id')).status).toBe(400);
    const closed = await byId(tenant);
    expect(closed.status).toBe(200);
    expect(await closed.json()).toEqual({ result: 'erased', organisation: key });
    expect(await tenantOf(key)).toBeUndefined();
    expect(await (await byId(tenant)).json()).toEqual({ result: 'gone', organisation: tenant });
  });

  it('closes only what the calling client serves, and never for a client that may not create', async () => {
    const key = `not-yours-${run}`;
    expect((await create(key)).status).toBe(201);
    const tenant = (await tenantOf(key))!;
    await addMember(tenant, `kept-${run}@example.test`);

    const other = await close(key, [OTHER, OTHER_SECRET]);
    expect(other.status).toBe(403);
    expect(await other.json()).toEqual({ error: 'organisation_not_served' });
    const signInOnly = await close(key, [SIGN_IN_ONLY, SIGN_IN_ONLY_SECRET]);
    expect(signInOnly.status).toBe(403);
    expect(await signInOnly.json()).toEqual({ error: 'organisations_not_allowed' });
    expect((await close(key, [SCHOOL, 'wrong-secret'])).status).toBe(401);
    expect((await close(key, null)).status).toBe(401);

    for (const bad of ['', 'x', 'Not a key!', 42]) {
      expect((await close(bad)).status, String(bad)).toBe(400);
    }
    const noDeletion = await post('organisations/close', { organisation: key });
    expect(noDeletion.status).toBe(400);

    // The client secret alone never closes anything (review 20 Dec, M-1): Control's signed
    // deletion must name this organisation, this product and this very deletion, and be current.
    const deletion = randomUUID();
    const refused = async (token: unknown): Promise<void> => {
      const response = await post('organisations/close', {
        organisation: key,
        deletion,
        ...(token === undefined ? {} : { approval: token }),
      });
      expect(response.status).toBe(403);
      expect(await response.json()).toEqual({ error: 'approval_refused' });
    };
    const deleting = { typ: 'munaxa-organisation-deletion', jti: deletion };
    await refused(undefined);
    await refused('not.a.token');
    await refused(approval(key, { jti: deletion })); // an approval to serve, not to delete
    await refused(approval(`someone-else-${run}`, deleting));
    await refused(approval(key, { ...deleting, product: 'docs' }));
    await refused(approval(key, { ...deleting, jti: randomUUID() }));
    await refused(approval(key, { ...deleting, exp: Math.floor(Date.now() / 1_000) - 3_600 }));
    const stranger = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
    await refused(approval(key, deleting, stranger));
    for (const reserved of ['munaxa-group', 'root']) {
      const response = await close(reserved);
      expect(response.status, reserved).toBe(403);
      expect(await response.json()).toEqual({ error: 'organisation_reserved' });
    }

    expect(await tenantOf(key)).toBe(tenant);
    expect((await rowsOf(tenant))['identity_account']).toBe(1);
  });

  it('leaves a customer organisation it was only let into, and its people with it', async () => {
    const customer = { key: `customer-${run}`, id: randomUUID() };
    const owner = await ownerPool.connect();
    await createOrganisation(owner, customer.key, customer.id);
    owner.release();
    await addMember(customer.id, `owner-${run}@example.test`);
    const granted = await post('organisations', {
      key: customer.key,
      name: 'Customer',
      approval: approval(customer.key),
    });
    expect(granted.status).toBe(200);

    const closed = await close(customer.key);
    expect(closed.status).toBe(200);
    expect(await closed.json()).toEqual({ result: 'left', organisation: customer.key });
    expect(await tenantOf(customer.key)).toBe(customer.id);
    const rows = await rowsOf(customer.id);
    expect(rows['identity_account']).toBe(1);
    expect(rows['identity_oidc_client_organisation']).toBe(0);
    expect((await signIn(`owner-${run}@example.test`, customer.key)).ok).toBe(true);
    expect(await closures(customer.id)).toEqual([
      { key: customer.key, client: SCHOOL, result: 'left', removed: 0, kept: 0 },
    ]);
    // No longer served: a second close is refused, never an erase.
    expect((await close(customer.key)).status).toBe(403);
  });

  it("only leaves the organisation it made while the customer's other product still serves it", async () => {
    const key = `two-products-${run}`;
    expect((await create(key)).status).toBe(201);
    const tenant = (await tenantOf(key))!;
    await addMember(tenant, `shared-${run}@example.test`);
    // The customer's second product joins with Control's approval (Docs and Work, 23 Dec 2026).
    const joined = await post('organisations', { key, name: 'Customer', approval: approval(key) }, [
      OTHER,
      OTHER_SECRET,
    ]);
    expect(joined.status).toBe(200);

    const closed = await close(key);
    expect(closed.status).toBe(200);
    expect(await closed.json()).toEqual({ result: 'left', organisation: key });
    expect(await tenantOf(key)).toBe(tenant);
    const servers = await ownerPool.query<{ client_id: string }>(
      'select client_id from identity_oidc_client_organisation where tenant_id = $1',
      [tenant],
    );
    expect(servers.rows.map((row) => row.client_id)).toEqual([OTHER]);
    expect((await rowsOf(tenant))['identity_account']).toBe(1);
    expect((await signIn(`shared-${run}@example.test`, key)).ok).toBe(true);
    expect(await closures(tenant)).toEqual([
      { key, client: SCHOOL, result: 'left', removed: 0, kept: 0 },
    ]);
  });

  it("keeps a person's password when they sign in to another organisation with it (ADR-0010)", async () => {
    const closing = `home-here-${run}`;
    const elsewhere = { key: `elsewhere-${run}`, id: randomUUID() };
    expect((await create(closing)).status).toBe(201);
    const tenant = (await tenantOf(closing))!;
    const owner = await ownerPool.connect();
    await createOrganisation(owner, elsewhere.key, elsewhere.id);
    owner.release();

    // Homed here, also a member elsewhere: the home stays, emptied of the customer's data.
    const traveller = `traveller-${run}@example.test`;
    const home = await addMember(tenant, traveller);
    await giveRole(tenant, home);
    await link(tenant, home, elsewhere.id, traveller);
    // Homed elsewhere, also a member here: the membership here goes, the home elsewhere stays.
    const visitor = `visitor-${run}@example.test`;
    const visitorHome = await addMember(elsewhere.id, visitor);
    const visiting = await link(elsewhere.id, visitorHome, tenant, visitor);
    // Only here: goes.
    await addMember(tenant, `local-${run}@example.test`);

    const closed = await close(closing);
    expect(closed.status).toBe(200);
    expect(await closed.json()).toEqual({ result: 'closed', organisation: closing });

    // The organisation can no longer be reached, and its key is free.
    expect(await tenantOf(closing)).toBeUndefined();
    const row = await ownerPool.query<{ status: string; key: string; name: string }>(
      'select status, key, name from identity_tenant where id = $1',
      [tenant],
    );
    expect(row.rows[0]).toEqual({
      status: 'closed',
      key: `closed-${tenant.replaceAll('-', '')}`,
      name: 'Closed organisation',
    });
    expect((await signIn(traveller, closing)).ok).toBe(false);

    // One account left: the traveller's home, with no role, session or employee number.
    const rows = await rowsOf(tenant);
    expect(rows['identity_account']).toBe(1);
    expect(rows['identity_role']).toBe(0);
    expect(rows['identity_role_assignment']).toBe(0);
    expect(rows['identity_session']).toBe(0);
    expect(rows['identity_audit_event']).toBe(0);
    expect(rows['identity_oidc_client_organisation']).toBe(0);
    const kept = await asOwner(tenant, (o) =>
      o.query<{ id: string; employee_number: string | null }>(
        'select id, employee_number from identity_account where tenant_id = $1',
        [tenant],
      ),
    );
    expect(kept.rows).toEqual([{ id: home, employee_number: null }]);
    expect(await closures(tenant)).toEqual([
      { key: closing, client: SCHOOL, result: 'closed', removed: 2, kept: 1 },
    ]);
    expect(await persons(tenant)).toBe(1);

    // Both people still sign in where they still belong.
    expect((await signIn(traveller, elsewhere.key)).ok).toBe(true);
    expect((await signIn(visitor, elsewhere.key)).ok).toBe(true);
    const visitorRows = await asOwner(tenant, (o) =>
      o.query('select 1 from identity_account where id = $1', [visiting.linked]),
    );
    expect(visitorRows.rowCount).toBe(0);
  });

  it('gives the runtime role no other way to remove an organisation', async () => {
    const appPool = new pg.Pool({ connectionString: APPLICATION_URL, max: 1 });
    try {
      await expect(appPool.query("delete from identity_tenant where key = 'x'")).rejects.toThrow(
        /permission denied/,
      );
      await expect(
        appPool.query('delete from identity_oidc_client_organisation where client_id = $1', [
          SCHOOL,
        ]),
      ).rejects.toThrow(/permission denied/);
      await expect(
        appPool.query("select * from identity_close_organisation('x-y-z', $1, 'bad', false)", [
          SCHOOL,
        ]),
      ).resolves.toMatchObject({ rows: [{ status: 'invalid' }] });
    } finally {
      await appPool.end();
    }
  });
});
