import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { defaultPasswordHasher } from '@munaxa/crypto';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL } from './index.js';
import { loadEnvironment } from '../../config/src/index.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';

/**
 * Munaxa Work's deployment gives a new cloud customer its first administrator (17 Dec 2026), over
 * real HTTP against the real database roles: `POST /api/auth/oidc/organisations`, then
 * `POST /api/auth/oidc/work-owner`. Proves that only Work's own organisation-creating client may
 * call it, only for an organisation it serves, that it gives the owner `work-org-admin` and an
 * invitation exactly as the operator command does, that a retry changes nothing, and that it never
 * hands a company that already has a Work administrator to another address.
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
const run = randomUUID().slice(0, 8);
const ISSUER = 'http://localhost:4001';
const WORK = 'work-cloud';
const WORK_SECRET = randomBytes(32).toString('base64url');
/** Serves many organisations but may not open any. */
const WORK_SIGN_IN = 'work-sign-in-only';
const WORK_SIGN_IN_SECRET = randomBytes(32).toString('base64url');
/** May open organisations, but is School's: never gives a Work role. */
const SCHOOL = 'school-cloud';
const SCHOOL_SECRET = randomBytes(32).toString('base64url');
const REDIRECT = 'https://work.example.test/api/auth/callback';

let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let outbox = '';
let ownerPool: pg.Pool;
let saved: NodeJS.ProcessEnv;

const basic = (id: string, secret: string): string =>
  `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;

const post = (
  path: string,
  body: Record<string, unknown>,
  credentials: [string, string] = [WORK, WORK_SECRET],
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

const asOwner = async <T extends pg.QueryResultRow>(
  tenant: string,
  sql: string,
  values: unknown[] = [],
): Promise<T[]> => {
  const owner = await ownerPool.connect();
  try {
    await owner.query('begin');
    await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', tenant]);
    const result = await owner.query<T>(sql, values);
    await owner.query('commit');
    return result.rows;
  } finally {
    owner.release();
  }
};

const rolesOf = async (tenant: string, account: string): Promise<string[]> =>
  (
    await asOwner<{ key: string }>(
      tenant,
      `select r.key from identity_role_assignment a join identity_role r on r.id = a.role_id
        where a.tenant_id = $1 and a.account_id = $2 order by r.key`,
      [tenant, account],
    )
  ).map((row) => row.key);

const mailsTo = async (address: string): Promise<{ subject: string; body: string }[]> => {
  const found: { subject: string; body: string }[] = [];
  for (const name of await readdir(outbox)) {
    const message = JSON.parse(await readFile(join(outbox, name), 'utf8')) as {
      subject: string;
      body: string;
      recipient: { email?: string };
    };
    if (message.recipient.email?.toLowerCase() === address.toLowerCase()) found.push(message);
  }
  return found;
};

const invitationsTo = async (address: string): Promise<number> => {
  let count = 0;
  for (const name of await readdir(outbox)) {
    const message = JSON.parse(await readFile(join(outbox, name), 'utf8')) as {
      recipient: { email?: string };
    };
    if (message.recipient.email?.toLowerCase() === address.toLowerCase()) count += 1;
  }
  return count;
};

beforeAll(async () => {
  outbox = await mkdtemp(join(tmpdir(), 'identity-work-owner-outbox-'));
  const variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-work-owner-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
    IDENTITY_OIDC_PROVIDER: 'enabled',
    IDENTITY_OIDC_CLIENTS: [
      `${WORK}|*|${REDIRECT}`,
      `${WORK_SIGN_IN}|*|${REDIRECT}`,
      `${SCHOOL}|*|https://school.example.test/callback`,
    ].join(';'),
    IDENTITY_OIDC_CLIENT_SECRETS: `${WORK}=${WORK_SECRET},${WORK_SIGN_IN}=${WORK_SIGN_IN_SECRET},${SCHOOL}=${SCHOOL_SECRET}`,
    IDENTITY_OIDC_ORGANISATION_CLIENTS: `${WORK},${SCHOOL}`,
    IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled',
    IDENTITY_OIDC_INVITE_CLIENTS: `${WORK},${SCHOOL}`,
    IDENTITY_EMAIL_TRANSPORT: 'outbox',
    IDENTITY_EMAIL_FROM: 'no-reply@example.test',
    IDENTITY_EMAIL_OUTBOX_DIR: outbox,
    IDENTITY_PASSWORD_RESET_URL: `${ISSUER}/api/auth/password/reset`,
    MFA_PRIVILEGED_ROLES: 'work-org-admin',
  };
  saved = { ...process.env };
  for (const key of Object.keys(process.env)) {
    if (key.endsWith('_FILE')) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, variables);
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  app = await createApplication(loadEnvironment(variables), { quiet: true });
  await app.listen(0, '127.0.0.1');
  base = `http://127.0.0.1:${String((app.getHttpServer().address() as AddressInfo).port)}`;
});

afterAll(async () => {
  await app?.close();
  await ownerPool?.end();
  process.env = saved;
});

describe('Work gives a new cloud customer its first administrator', () => {
  it('gives the owner work-org-admin and an invitation; a retry changes nothing', async () => {
    const key = `nour-${run}`;
    const email = `lina-${run}@example.test`;
    expect((await post('organisations', { key, name: 'Nour Logistics' })).status).toBe(201);

    const first = await post('work-owner', {
      organisation: key,
      email,
      name: 'Lina Haddad',
      locale: 'ar',
    });
    expect(first.status).toBe(200);
    expect(first.headers.get('cache-control')).toBe('no-store');
    const body = (await first.json()) as {
      organisationId: string;
      accountId: string;
      invitation: string;
    };
    expect(body.invitation).toBe('sent');
    expect(Object.keys(body).sort()).toEqual(['accountId', 'invitation', 'organisationId']);
    expect(await rolesOf(body.organisationId, body.accountId)).toEqual(['work-org-admin']);
    const roles = await asOwner<{ key: string }>(
      body.organisationId,
      'select key from identity_role where tenant_id = $1',
      [body.organisationId],
    );
    expect(roles.length).toBeGreaterThan(1);
    expect(roles.every((role) => role.key.startsWith('work-'))).toBe(true);
    expect(await invitationsTo(email)).toBe(1);

    const again = await post('work-owner', { organisation: key, email });
    expect(again.status).toBe(200);
    const second = (await again.json()) as typeof body;
    expect(second.accountId).toBe(body.accountId);
    expect(second.organisationId).toBe(body.organisationId);
    expect(second.invitation).toBe('already-sent');
    expect(await invitationsTo(email)).toBe(1);
    expect(await rolesOf(body.organisationId, body.accountId)).toEqual(['work-org-admin']);
  });

  it('tells an owner who already has a Munaxa account that Work was added, once', async () => {
    const key = `added-${run}`;
    const email = `rami-${run}@example.test`;
    expect((await post('organisations', { key, name: 'Added Work Co' })).status).toBe(201);
    const [tenant] = (
      await ownerPool.query<{ id: string }>('select id from identity_tenant where key = $1', [key])
    ).rows;
    const encoded = await defaultPasswordHasher.hash(`Rami-password-${randomUUID()}`);
    await asOwner(
      tenant!.id,
      `insert into identity_account
         (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
          password_updated_at, status, token_version, mfa_enrolled, must_change_password,
          identity_source, email_verified_at, created_at, updated_at, version)
       values ($1, $2, $3, $3, $4, $5, now(), 'active', 1, false, false, 'local', now(), now(),
               now(), 1)`,
      [randomUUID(), tenant!.id, email, encoded, encoded.split('$')[1] ?? 'unknown'],
    );

    const first = await post('work-owner', { organisation: key, email });
    expect(first.status).toBe(200);
    expect(((await first.json()) as { invitation: string }).invitation).toBe('not-needed');
    const mails = await mailsTo(email);
    expect(mails).toHaveLength(1);
    expect(mails[0]!.subject).toBe('You now have Munaxa Work');
    expect(mails[0]!.body).toContain(`Open Munaxa Work: ${new URL(REDIRECT).origin}/`);
    expect(mails[0]!.body).not.toMatch(/token=/);

    // A retry by Work inside the window sends nothing more.
    expect((await post('work-owner', { organisation: key, email })).status).toBe(200);
    expect(await mailsTo(email)).toHaveLength(1);
  });

  it('never hands a company that has a Work administrator to another address', async () => {
    const key = `taken-${run}`;
    expect((await post('organisations', { key, name: 'Taken Co' })).status).toBe(201);
    const first = await post('work-owner', {
      organisation: key,
      email: `first-${run}@example.test`,
    });
    expect(first.status).toBe(200);
    const { organisationId } = (await first.json()) as { organisationId: string };
    const other = `other-${run}@example.test`;
    const refused = await post('work-owner', { organisation: key, email: other });
    expect(refused.status).toBe(409);
    expect(await refused.json()).toEqual({ error: 'administrator_exists' });
    expect(await invitationsTo(other)).toBe(0);
    // Refused before anything is written (review L-5): no account was made for the other address.
    expect(
      await asOwner(
        organisationId,
        'select 1 from identity_account where tenant_id = $1 and identifier_normalized = $2',
        [organisationId, other],
      ),
    ).toEqual([]);
  });

  it('acts only in an organisation the client serves', async () => {
    const key = `school-only-${run}`;
    expect(
      (await post('organisations', { key, name: 'A School' }, [SCHOOL, SCHOOL_SECRET])).status,
    ).toBe(201);
    const refused = await post('work-owner', { organisation: key, email: `x-${run}@example.test` });
    expect(refused.status).toBe(403);
    expect(await refused.json()).toEqual({ error: 'organisation_not_served' });
    const missing = await post('work-owner', {
      organisation: `nobody-${run}`,
      email: `y-${run}@example.test`,
    });
    expect(missing.status).toBe(403);
  });

  it('refuses a client that is not Work organisation-creating client', async () => {
    const key = `school-try-${run}`;
    expect(
      (await post('organisations', { key, name: 'School Try' }, [SCHOOL, SCHOOL_SECRET])).status,
    ).toBe(201);
    const asSchool = await post(
      'work-owner',
      { organisation: key, email: `s-${run}@example.test` },
      [SCHOOL, SCHOOL_SECRET],
    );
    expect(asSchool.status).toBe(403);
    expect(await asSchool.json()).toEqual({ error: 'work_owner_not_allowed' });
    const signInOnly = await post(
      'work-owner',
      { organisation: key, email: `t-${run}@example.test` },
      [WORK_SIGN_IN, WORK_SIGN_IN_SECRET],
    );
    expect(signInOnly.status).toBe(403);
    const wrongSecret = await post(
      'work-owner',
      { organisation: key, email: `u-${run}@example.test` },
      [WORK, 'not-the-secret'],
    );
    expect(wrongSecret.status).toBe(401);
  });

  it('refuses bad input before anything is looked up', async () => {
    expect((await post('work-owner', { organisation: `a-${run}`, email: 'nope' })).status).toBe(
      400,
    );
    expect((await post('work-owner', { email: `z-${run}@example.test` })).status).toBe(400);
    expect(
      (
        await post('work-owner', {
          organisation: `a-${run}`,
          email: `z-${run}@example.test`,
          locale: 'fr',
        })
      ).status,
    ).toBe(400);
  });
});
