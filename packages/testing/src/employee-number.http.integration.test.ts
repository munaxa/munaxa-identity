import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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
 * Staff sign in with their organisation, their employee number and their password (ADR-0015,
 * owner request 2 Dec 2026: "not all workplaces have emails"), over real HTTP through the whole
 * application:
 *
 * - Munaxa Work adds a login with an employee number and an address, or with a number and no
 *   address; the number is unique in the organisation and means nothing in another;
 * - the number signs in exactly as the address would: same account, same lockout, same refusal for
 *   anything unknown; an account with no address is reachable through its number only;
 * - a member with no address chooses their own password with a setup code their administrator asks
 *   for (owner decision 2 Dec 2026): fresh confirmation, never self, never an administrator or a
 *   privileged role, never an account with an address; eight digits, five wrong answers, once;
 * - nothing is ever emailed to an account with no address.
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
const org = { key: `numbers-${run}`, id: randomUUID() as TenantId };
const other = { key: `numbers-other-${run}`, id: randomUUID() as TenantId };
const ISSUER = 'http://localhost:4001';
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const CREDENTIAL = randomBytes(32).toString('base64url');
const ROUTES = '/api/auth/organisation/products/work';
const CLIENT = 'work-mobile';
const REDIRECT = 'https://work.example.test/app/signed-in';
const UA = 'MunaxaWork/1.0 (Android 15)';
const SCHOOL = 'school-numbers';
const SCHOOL_SECRET = randomBytes(32).toString('base64url');
const ROLES: readonly (readonly [string, readonly string[]])[] = [
  ['work-org-admin', ['work:identity:membership:manage', 'work:identity:membership:read']],
  ['work-payroll-approver', ['work:payroll:approve']],
  ['work-employee', ['work:leave:read-own', 'work:leave:request-own']],
  // Work walkthrough F5: an HR role that gives employee logins and nothing more.
  ['work-hr-login', ['work:identity:membership:read', 'work:identity:employee-login:manage']],
  // A role that is neither privileged nor the employee role.
  ['work-manager', ['work:leave:read-team']],
];

let outbox = '';
let saved: NodeJS.ProcessEnv;
let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let security: SecurityStack;
let auth: AuthServiceType;
let ownerPool: pg.Pool;

const asOwner = async <T extends pg.QueryResultRow>(
  tenant: TenantId,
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
  } catch (error) {
    await owner.query('rollback');
    throw error;
  } finally {
    owner.release();
  }
};

const person = async (
  tenant: TenantId = org.id,
  email = `p-${randomUUID().slice(0, 10)}@example.test`,
): Promise<{ id: UserId; email: string }> => {
  const id = randomUUID() as UserId;
  await asOwner(
    tenant,
    `insert into identity_account
       (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
        password_updated_at, status, token_version, mfa_enrolled, must_change_password,
        identity_source, created_at, updated_at, version)
     values ($1, $2, $3, lower($3), $4, 'scrypt', now(), 'active', 1, false, false, 'local', now(), now(), 1)`,
    [id, tenant, email, await defaultPasswordHasher.hash(PASSWORD)],
  );
  return { id, email };
};

const signIn = (
  identifier: string,
  password = PASSWORD,
  organisation: string | undefined = org.key,
) =>
  auth.login({
    identifier,
    password,
    organisation,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
  });

const sidOf = (token: string): string =>
  (
    JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')) as {
      sid: string;
    }
  ).sid;
const subOf = (token: string): string =>
  (
    JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')) as {
      sub: string;
    }
  ).sub;

const tokenFor = async (identifier: string, organisation = org.key, tenant = org.id) => {
  const result = await signIn(identifier, PASSWORD, organisation);
  if (!result.ok) throw new Error('sign-in failed');
  await asOwner(tenant, 'update identity_session set mfa_satisfied = true where id = $1', [
    sidOf(result.access),
  ]);
  return result.access;
};

const holding = async (role: string, tenant = org.id, organisation = org.key) => {
  const who = await person(tenant);
  await security.roles.assign({ tenantId: tenant, userId: who.id, roleId: role, assignedAt: 0 });
  return { ...who, token: await tokenFor(who.email, organisation, tenant) };
};

const reconfirm = async (token: string, tenant = org.id): Promise<void> => {
  await new Promise((resolve) => setTimeout(resolve, 5));
  await security.reauthentication.record(tenant, sidOf(token) as never);
};

const api = async (
  method: 'POST' | 'PUT' | 'GET' | 'DELETE',
  path: string,
  token: string,
  body?: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown>; headers: Headers }> => {
  const response = await fetch(`${base}${ROUTES}${path}`, {
    method,
    headers: {
      authorization: `Bearer ${token}`,
      'x-munaxa-product-credential': CREDENTIAL,
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return {
    status: response.status,
    body: (await response.json()) as Record<string, unknown>,
    headers: response.headers,
  };
};

const native = async (
  path: string,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> => {
  const response = await fetch(`${base}/api/auth/native/${path}`, {
    method: 'POST',
    headers: { 'user-agent': UA, 'content-type': 'application/json' },
    body: JSON.stringify({ client_id: CLIENT, ...body }),
  });
  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
};

const number = (): string =>
  `EMP-2026-${String(Math.floor(Math.random() * 1e6)).padStart(6, '0')}${run.slice(0, 2)}`;

interface Mail {
  recipient: { email?: string };
  templateId?: string;
  body?: string;
}

const allMail = async (): Promise<Mail[]> =>
  Promise.all(
    (await readdir(outbox))
      .sort()
      .map(async (name) => JSON.parse(await readFile(join(outbox, name), 'utf8')) as Mail),
  );

beforeAll(async () => {
  outbox = await mkdtemp(join(tmpdir(), 'identity-numbers-outbox-'));
  const variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-numbers-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
    IDENTITY_EMAIL_TRANSPORT: 'outbox',
    IDENTITY_EMAIL_FROM: 'no-reply@example.test',
    IDENTITY_EMAIL_OUTBOX_DIR: outbox,
    IDENTITY_PASSWORD_RESET: 'enabled',
    IDENTITY_PASSWORD_RESET_URL: `${ISSUER}/api/auth/password/reset`,
    IDENTITY_PRODUCT_CREDENTIAL_WORK: CREDENTIAL,
    IDENTITY_NATIVE_SIGN_IN: 'enabled',
    IDENTITY_NATIVE_CLIENTS: `${CLIENT}|${REDIRECT}`,
    MFA_ENCRYPTION_KEYS: `mfa-test=${randomBytes(32).toString('base64url')}`,
    MFA_ENCRYPTION_PRIMARY_KID: 'mfa-test',
    MFA_PRIVILEGED_ROLES: 'work-org-admin,work-payroll-approver',
    IDENTITY_OIDC_PROVIDER: 'enabled',
    IDENTITY_OIDC_CLIENTS: `${SCHOOL}|${org.key}|https://school.example.test/callback`,
    IDENTITY_OIDC_CLIENT_SECRETS: `${SCHOOL}=${SCHOOL_SECRET}`,
    IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled',
    IDENTITY_OIDC_INVITE_CLIENTS: SCHOOL,
    // School's passkey rule (ADR-0018, POST /api/auth/oidc/sign-in-rule).
    IDENTITY_PASSKEYS: 'enabled',
    EDGE_PASSWORD_RESET_PER_IP_LIMIT: '10000',
    PASSWORD_RESET_REQUESTS_PER_IP: '10000',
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
  for (const tenant of [org.id, other.id]) {
    for (const [key, grants] of ROLES) {
      await asOwner(
        tenant,
        `insert into identity_role (id, tenant_id, key, name, description, permissions, inherits, system, created_at, updated_at)
         values ($1, $2, $3, $3, 'test', $4, '{}', true, now(), now())`,
        [randomUUID(), tenant, key, grants],
      );
    }
  }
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

/** A login with no email address, added through Work, with its first password set by setup code. */
const withoutEmail = async (admin: { token: string }, employeeNumber = number()) => {
  const added = await api('POST', '/accounts', admin.token, {
    employeeNumber,
    role: 'work-employee',
    displayName: 'No Email',
  });
  expect(added.status).toBe(201);
  expect(added.body).toMatchObject({ result: 'without-email', employeeNumber, created: true });
  return { id: added.body.accountId as string, employeeNumber };
};

const codeFor = async (admin: { token: string }, accountId: string): Promise<string> => {
  await reconfirm(admin.token);
  const issued = await api('POST', `/accounts/${accountId}/setup-code`, admin.token);
  expect(issued.status).toBe(200);
  expect(issued.headers.get('cache-control')).toBe('no-store');
  return issued.body.code as string;
};

describe('a login with an employee number and no email address (ADR-0015)', () => {
  it('is added, gets a password by setup code, and signs in with organisation and number', async () => {
    const admin = await holding('work-org-admin');
    const login = await withoutEmail(admin);

    const row = (
      await asOwner<{ identifier: string; employee_number: string }>(
        org.id,
        'select identifier, employee_number from identity_account where id = $1',
        [login.id],
      )
    )[0];
    expect(row).toEqual({
      identifier: `employee:${login.id}`,
      employee_number: login.employeeNumber,
    });

    const directory = await api('GET', `/accounts?ids=${login.id}`, admin.token);
    expect(directory.body).toMatchObject({
      accounts: [{ accountId: login.id, email: null, employeeNumber: login.employeeNumber }],
    });

    // Nobody knows its password yet: nothing signs in.
    expect((await signIn(login.employeeNumber, PASSWORD)).ok).toBe(false);

    const code = await codeFor(admin, login.id);
    expect(code).toMatch(/^\d{8}$/);

    const wrong = await native('setup-code', {
      organization: org.key,
      employee_number: login.employeeNumber,
      code: code === '00000000' ? '11111111' : '00000000',
    });
    expect(wrong).toMatchObject({ status: 400, body: { error: 'invalid_code' } });

    const redeemed = await native('setup-code', {
      organization: org.key,
      // Typed in another case, with spaces round it: the same number.
      employee_number: ` ${login.employeeNumber.toLowerCase()} `,
      code: `${code.slice(0, 4)} ${code.slice(4)}`,
    });
    expect(redeemed.status).toBe(200);
    const token = redeemed.body.reset_token as string;
    expect(redeemed.body.organization).toBe(org.key);

    // Used once.
    const again = await native('setup-code', {
      organization: org.key,
      employee_number: login.employeeNumber,
      code,
    });
    expect(again.status).toBe(400);

    const chosen = `Own-Choice-${randomUUID()}`;
    const set = await native('password-reset/new-password', {
      organization: org.key,
      reset_token: token,
      password: chosen,
    });
    expect(set.status).toBe(200);

    // Organisation + number + password, on the app's own form.
    const app = await native('password', {
      organization: org.key,
      identifier: login.employeeNumber,
      password: chosen,
    });
    expect(app.status).toBe(200);
    expect(subOf(app.body.access_token as string)).toBe(login.id);

    // No address was marked checked: there is none.
    const verified = await asOwner<{ email_verified_at: Date | null }>(
      org.id,
      'select email_verified_at from identity_account where id = $1',
      [login.id],
    );
    expect(verified[0]?.email_verified_at).toBeNull();

    // Its placeholder identifier never signs in: not with the organisation, not without one.
    expect((await signIn(`employee:${login.id}`, chosen)).ok).toBe(false);
    expect((await signIn(`employee:${login.id}`, chosen, '')).ok).toBe(false);
    // The number means nothing in another organisation, or with no organisation.
    expect((await signIn(login.employeeNumber, chosen, other.key)).ok).toBe(false);
    expect((await signIn(login.employeeNumber, chosen, '')).ok).toBe(false);

    // Nothing was ever emailed to it.
    const mail = await allMail();
    expect(mail.some((message) => message.recipient.email?.includes(login.id) === true)).toBe(
      false,
    );
  });

  it('signs in on the web page by number too, offered on Munaxa Work and School only', async () => {
    const page = await fetch(`${base}/api/auth/login?product=work&with=number`);
    const html = await page.text();
    expect(html).toContain('name="with" value="number"');
    expect(html).toContain('Employee number');
    expect(html).toContain('/api/auth/password/setup-code');
    const school = await (await fetch(`${base}/api/auth/login?product=school&with=number`)).text();
    expect(school).toContain('Employee number');
    expect(school).toContain('product=school');
    const docs = await (await fetch(`${base}/api/auth/login?product=docs&with=number`)).text();
    expect(docs).not.toContain('Employee number');
    expect(docs).toContain('type="email"');

    const admin = await holding('work-org-admin');
    const login = await withoutEmail(admin);
    const code = await codeFor(admin, login.id);
    const form = await fetch(`${base}/api/auth/password/setup-code`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ISSUER },
      body: new URLSearchParams({
        lang: 'en',
        organisation: org.key,
        employee_number: login.employeeNumber,
        code,
      }).toString(),
    });
    expect(form.status).toBe(200);
    const reset = await form.text();
    // The new-password form, with the token in a hidden field.
    const token = /name="token" value="([^"]+)"/.exec(reset)?.[1];
    expect(token).toBeDefined();
    const chosen = `Web-Choice-${randomUUID()}`;
    const done = await fetch(`${base}/api/auth/password/reset`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ISSUER },
      body: JSON.stringify({ organisation: org.key, token, password: chosen }),
    });
    expect(done.status).toBe(200);

    const web = await fetch(`${base}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ISSUER },
      body: JSON.stringify({
        identifier: login.employeeNumber,
        password: chosen,
        organisation: org.key,
        with: 'number',
      }),
    });
    expect(web.status).toBe(200);
    expect(web.headers.get('set-cookie')).toMatch(/__Host-mx_session=/);

    // A failed form attempt comes back to the number page with what was typed.
    const failed = await fetch(`${base}/api/auth/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ISSUER },
      body: new URLSearchParams({
        identifier: login.employeeNumber,
        password: 'wrong-password',
        organisation: org.key,
        with: 'number',
        product: 'work',
        returnTo: '/',
        lang: 'en',
      }).toString(),
    });
    expect(failed.status).toBe(303);
    const location = failed.headers.get('location') ?? '';
    expect(location).toContain('with=number');
    expect(location).toContain(`organisation=${org.key}`);
    expect(location).toContain('error=invalid');
  });

  it('refuses a setup code that is guessed five times, until the administrator asks again', async () => {
    const admin = await holding('work-org-admin');
    const login = await withoutEmail(admin);
    const code = await codeFor(admin, login.id);
    const wrong = code === '12345678' ? '87654321' : '12345678';
    const answers: string[] = [];
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const answer = await native('setup-code', {
        organization: org.key,
        employee_number: login.employeeNumber,
        code: wrong,
      });
      answers.push(answer.body.error as string);
    }
    expect(answers.slice(0, 4)).toEqual([
      'invalid_code',
      'invalid_code',
      'invalid_code',
      'invalid_code',
    ]);
    expect(answers[4]).toBe('expired');
    const right = await native('setup-code', {
      organization: org.key,
      employee_number: login.employeeNumber,
      code,
    });
    expect(right).toMatchObject({ status: 400, body: { error: 'expired' } });

    // A new code works, and the old one does not.
    const fresh = await codeFor(admin, login.id);
    const ok = await native('setup-code', {
      organization: org.key,
      employee_number: login.employeeNumber,
      code: fresh,
    });
    expect(ok.status).toBe(200);
  });

  it('answers a number nobody has exactly like a wrong code, five times, then locked', async () => {
    const answers: string[] = [];
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const answer = await native('setup-code', {
        organization: org.key,
        employee_number: `NOBODY-${run}`,
        code: '12345678',
      });
      answers.push(answer.body.error as string);
    }
    expect(answers).toEqual([
      'invalid_code',
      'invalid_code',
      'invalid_code',
      'invalid_code',
      'expired',
    ]);
  });
});

describe('who may get a setup code', () => {
  it('asks a session that used its second factor for nothing more (owner, 9 Dec)', async () => {
    const admin = await holding('work-org-admin');
    const login = await withoutEmail(admin);
    // Long after the sign-in, with no confirmation on record: two codes, no second sign-in.
    await asOwner(
      org.id,
      "update identity_session set created_at = now() - interval '1 day' where id = $1",
      [sidOf(admin.token)],
    );
    expect((await api('POST', `/accounts/${login.id}/setup-code`, admin.token)).status).toBe(200);
    expect((await api('POST', `/accounts/${login.id}/setup-code`, admin.token)).status).toBe(200);
  });

  it('asks a password-only session to confirm once, then not for each code (owner, 9 Dec)', async () => {
    const admin = await holding('work-org-admin');
    const login = await withoutEmail(admin);
    await asOwner(
      org.id,
      "update identity_session set created_at = now() - interval '1 day', mfa_satisfied = false where id = $1",
      [sidOf(admin.token)],
    );
    const refused = await api('POST', `/accounts/${login.id}/setup-code`, admin.token);
    expect(refused).toMatchObject({ status: 403, body: { code: 'REAUTHENTICATION_REQUIRED' } });
    await reconfirm(admin.token);
    expect((await api('POST', `/accounts/${login.id}/setup-code`, admin.token)).status).toBe(200);
    // The same confirmation also covers the next code within the window.
    expect((await api('POST', `/accounts/${login.id}/setup-code`, admin.token)).status).toBe(200);
  });

  it('is never for an account with an address, an administrator, a privileged role or oneself', async () => {
    const admin = await holding('work-org-admin');
    const withAddress = await person();
    await reconfirm(admin.token);
    expect(await api('POST', `/accounts/${withAddress.id}/setup-code`, admin.token)).toMatchObject({
      status: 409,
      body: { code: 'ACCOUNT_HAS_EMAIL' },
    });

    const approver = await withoutEmail(admin);
    await security.roles.assign({
      tenantId: org.id,
      userId: approver.id as UserId,
      roleId: 'work-payroll-approver',
      assignedAt: 0,
    });
    await reconfirm(admin.token);
    expect(await api('POST', `/accounts/${approver.id}/setup-code`, admin.token)).toMatchObject({
      status: 409,
      body: { code: 'PRIVILEGED_ACCOUNT' },
    });

    await reconfirm(admin.token);
    expect(await api('POST', `/accounts/${admin.id}/setup-code`, admin.token)).toMatchObject({
      status: 403,
      body: { code: 'SELF_ASSIGNMENT' },
    });

    // Another organisation's account is no account at all.
    const otherAdmin = await holding('work-org-admin', other.id, other.key);
    const theirs = await withoutEmailIn(otherAdmin);
    await reconfirm(admin.token);
    expect(await api('POST', `/accounts/${theirs}/setup-code`, admin.token)).toMatchObject({
      status: 404,
    });
  });

  it('is never for an employee who holds only the employee role but lost an administrator role', async () => {
    const admin = await holding('work-org-admin');
    const demoted = await withoutEmail(admin);
    await reconfirm(admin.token);
    expect(
      (await api('PUT', `/members/${demoted.id}/roles/work-payroll-approver`, admin.token)).status,
    ).toBeLessThan(300);
    await reconfirm(admin.token);
    expect(
      (
        await fetch(`${base}${ROUTES}/members/${demoted.id}/roles/work-payroll-approver`, {
          method: 'DELETE',
          headers: {
            authorization: `Bearer ${admin.token}`,
            'x-munaxa-product-credential': CREDENTIAL,
          },
        })
      ).status,
    ).toBeLessThan(300);
    await reconfirm(admin.token);
    expect(await api('POST', `/accounts/${demoted.id}/setup-code`, admin.token)).toMatchObject({
      status: 409,
      body: { code: 'PRIVILEGED_ACCOUNT' },
    });
  });
});

describe('an employee-login caller and setup codes (Work walkthrough F5, ADR-0016)', () => {
  it('gives an employee login its setup code, and every administrator is emailed (owner, 2 Dec)', async () => {
    const admin = await holding('work-org-admin');
    const hr = await holding('work-hr-login');
    const login = await withoutEmail(hr);
    const toAdmin = async (templateId: string): Promise<Mail[]> =>
      (await allMail()).filter(
        (mail) => mail.recipient.email === admin.email && mail.templateId === templateId,
      );
    // Adding the login told the administrator who gave it, and to which number.
    const added = await toAdmin('security.employee-login-given');
    expect(added).toHaveLength(1);
    expect(added[0]?.body).toContain(hr.email);
    expect(added[0]?.body).toContain(login.employeeNumber);

    const code = await codeFor(hr, login.id);
    expect(code).toMatch(/^\d{8}$/);
    const given = await toAdmin('security.setup-code-given');
    expect(given).toHaveLength(1);
    expect(given[0]?.body).toContain(hr.email);
    expect(given[0]?.body).toContain(login.employeeNumber);
    expect(given[0]?.body).not.toContain(code);
    // Nobody tells HR about themselves.
    expect((await allMail()).some((mail) => mail.recipient.email === hr.email)).toBe(false);

    // An administrator's own code tells nobody.
    const before = (await allMail()).length;
    expect(await codeFor(admin, login.id)).toMatch(/^\d{8}$/);
    expect((await allMail()).length).toBe(before);
  });

  it('gives no setup code for a login holding any role but the employee role', async () => {
    const admin = await holding('work-org-admin');
    const hr = await holding('work-hr-login');
    const manager = await withoutEmail(admin);
    await security.roles.assign({
      tenantId: org.id,
      userId: manager.id as UserId,
      roleId: 'work-manager',
      assignedAt: 0,
    });
    await reconfirm(hr.token);
    expect(await api('POST', `/accounts/${manager.id}/setup-code`, hr.token)).toMatchObject({
      status: 403,
      body: { code: 'AUTH_FORBIDDEN' },
    });
    // Nor for an HR colleague, nor without a fresh confirmation.
    const colleague = await withoutEmail(admin);
    await security.roles.assign({
      tenantId: org.id,
      userId: colleague.id as UserId,
      roleId: 'work-hr-login',
      assignedAt: 0,
    });
    await reconfirm(hr.token);
    expect((await api('POST', `/accounts/${colleague.id}/setup-code`, hr.token)).status).toBe(403);
    // A colleague long signed in with a password only, with no confirmation on record. (A session
    // signed in with two-step is not asked again: owner, 9 Dec 2026.)
    const later = await holding('work-hr-login');
    const employee = await withoutEmail(later);
    await asOwner(
      org.id,
      "update identity_session set created_at = now() - interval '1 day', mfa_satisfied = false where id = $1",
      [sidOf(later.token)],
    );
    expect(await api('POST', `/accounts/${employee.id}/setup-code`, later.token)).toMatchObject({
      status: 403,
      body: { code: 'REAUTHENTICATION_REQUIRED' },
    });
  });

  it('gives no setup code for a login the employee already signs in with (owner, 3 Dec)', async () => {
    const admin = await holding('work-org-admin');
    const hr = await holding('work-hr-login');
    const login = await withoutEmail(hr);
    // Before the employee sets a password, HR may give the first code.
    expect(await codeFor(hr, login.id)).toMatch(/^\d{8}$/);
    // The employee chose a password of their own: the login is in use.
    await asOwner(
      org.id,
      "update identity_account set password_updated_at = created_at + interval '2 minutes' where id = $1",
      [login.id],
    );
    await reconfirm(hr.token);
    expect(await api('POST', `/accounts/${login.id}/setup-code`, hr.token)).toMatchObject({
      status: 409,
      body: { code: 'ACCOUNT_IN_USE' },
    });
    // Resetting it is an administrator's.
    expect(await codeFor(admin, login.id)).toMatch(/^\d{8}$/);
  });

  it('cannot add a login with no address with any role but the employee role', async () => {
    const hr = await holding('work-hr-login');
    const answer = await api('POST', '/accounts', hr.token, {
      employeeNumber: number(),
      role: 'work-manager',
    });
    expect(answer).toMatchObject({ status: 403, body: { code: 'AUTH_FORBIDDEN' } });
  });

  it('gives no sign-in number beside an address, and changes no number (review L-3)', async () => {
    const hr = await holding('work-hr-login');
    const beside = await api('POST', '/accounts', hr.token, {
      email: `hr-number-${randomUUID().slice(0, 8)}@example.test`,
      employeeNumber: number(),
      role: 'work-employee',
    });
    expect(beside).toMatchObject({ status: 403, body: { code: 'AUTH_FORBIDDEN' } });
    const login = await withoutEmail(hr);
    const changed = await api('PUT', `/accounts/${login.id}/employee-number`, hr.token, {
      employeeNumber: number(),
    });
    expect(changed).toMatchObject({ status: 403, body: { code: 'AUTH_FORBIDDEN' } });
  });

  it('never links a login with no address that is already in use', async () => {
    const admin = await holding('work-org-admin');
    const hr = await holding('work-hr-login');
    const login = await withoutEmail(admin);
    // The person chose a password with the administrator's code: the login is in use.
    await asOwner(
      org.id,
      "update identity_account set password_updated_at = now() + interval '1 hour' where id = $1",
      [login.id],
    );
    const again = await api('POST', '/accounts', hr.token, {
      employeeNumber: login.employeeNumber,
      role: 'work-employee',
    });
    expect(again).toMatchObject({ status: 403, body: { code: 'AUTH_FORBIDDEN' } });
  });
});

const withoutEmailIn = async (admin: { token: string }): Promise<string> => {
  const added = await api('POST', '/accounts', admin.token, {
    employeeNumber: number(),
    role: 'work-employee',
  });
  expect(added.status).toBe(201);
  return added.body.accountId as string;
};

describe('an employee number beside an address', () => {
  it('signs in as the same account, sharing its lockout, and is unique in the organisation', async () => {
    const admin = await holding('work-org-admin');
    const staff = await person();
    const employeeNumber = number();
    const set = await api('PUT', `/accounts/${staff.id}/employee-number`, admin.token, {
      employeeNumber,
    });
    expect(set).toMatchObject({ status: 200, body: { employeeNumber, changed: true } });

    const byNumber = await signIn(employeeNumber);
    expect(byNumber.ok).toBe(true);
    if (byNumber.ok) expect(subOf(byNumber.access)).toBe(staff.id);

    // Another account here cannot take it; the same number elsewhere is somebody else's to have.
    const colleague = await person();
    expect(
      await api('PUT', `/accounts/${colleague.id}/employee-number`, admin.token, {
        employeeNumber,
      }),
    ).toMatchObject({ status: 409, body: { code: 'EMPLOYEE_NUMBER_TAKEN' } });
    const otherAdmin = await holding('work-org-admin', other.id, other.key);
    const elsewhere = await person(other.id);
    expect(
      (
        await api('PUT', `/accounts/${elsewhere.id}/employee-number`, otherAdmin.token, {
          employeeNumber,
        })
      ).status,
    ).toBe(200);
    const theirs = await signIn(employeeNumber, PASSWORD, other.key);
    expect(theirs.ok && subOf(theirs.access)).toBe(elsewhere.id);

    // Walking numbers cannot lock a person out of their address (review M-2): after a few wrong
    // passwords the number stops reaching the account's counter, and only the number is refused.
    for (let attempt = 0; attempt < 12; attempt += 1)
      await signIn(employeeNumber, 'wrong-password');
    expect((await signIn(staff.email)).ok).toBe(true);
    expect((await signIn(employeeNumber)).ok).toBe(false);
    // Wrong passwords by address still lock the account, whichever way it is then typed.
    for (let attempt = 0; attempt < 12; attempt += 1) await signIn(staff.email, 'wrong-password');
    const byAddress = await signIn(staff.email);
    expect(byAddress.ok).toBe(false);
    if (!byAddress.ok) expect(['locked', 'rate-limited']).toContain(byAddress.failure.kind);

    // Adding a login whose number another account has is refused before anything is made.
    const taken = await api('POST', '/accounts', admin.token, {
      email: `new-${randomUUID().slice(0, 8)}@example.test`,
      employeeNumber,
    });
    expect(taken).toMatchObject({ status: 409, body: { code: 'EMPLOYEE_NUMBER_TAKEN' } });
    const noEmail = await api('POST', '/accounts', admin.token, { employeeNumber });
    expect(noEmail).toMatchObject({ status: 409, body: { code: 'EMPLOYEE_NUMBER_TAKEN' } });
  });

  it('is removed with null, except from a login with no address; a bad number is refused', async () => {
    const admin = await holding('work-org-admin');
    const staff = await person();
    expect(
      (
        await api('PUT', `/accounts/${staff.id}/employee-number`, admin.token, {
          employeeNumber: number(),
        })
      ).status,
    ).toBe(200);
    expect(
      await api('PUT', `/accounts/${staff.id}/employee-number`, admin.token, {
        employeeNumber: null,
      }),
    ).toMatchObject({ status: 200, body: { employeeNumber: null, changed: true } });

    const login = await withoutEmail(admin);
    expect(
      await api('PUT', `/accounts/${login.id}/employee-number`, admin.token, {
        employeeNumber: null,
      }),
    ).toMatchObject({ status: 409, body: { code: 'EMPLOYEE_NUMBER_REQUIRED' } });
    for (const bad of ['has space', 'a@b', '', '-leading', 'x'.repeat(65), 42]) {
      expect(
        await api('PUT', `/accounts/${staff.id}/employee-number`, admin.token, {
          employeeNumber: bad,
        }),
      ).toMatchObject({ status: 400, body: { code: 'INVALID_EMPLOYEE_NUMBER' } });
    }
  });

  it('adds a login with an address and a number in one request', async () => {
    const admin = await holding('work-org-admin');
    const employeeNumber = number();
    const email = `both-${randomUUID().slice(0, 8)}@example.test`;
    const added = await api('POST', '/accounts', admin.token, {
      email,
      employeeNumber,
      role: 'work-employee',
    });
    expect(added.status).toBe(201);
    expect(added.body).toMatchObject({ result: 'invited', employeeNumber });
    const directory = await api(
      'GET',
      `/accounts?ids=${added.body.accountId as string}`,
      admin.token,
    );
    expect(directory.body).toMatchObject({ accounts: [{ email, employeeNumber }] });
  });

  it('never emails a login with no address, even when its placeholder is typed as an address', async () => {
    const admin = await holding('work-org-admin');
    const login = await withoutEmail(admin);
    const before = (await allMail()).length;
    const forgot = await fetch(`${base}/api/auth/password/forgot`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ISSUER },
      body: JSON.stringify({ organisation: org.key, identifier: `employee:${login.id}` }),
    });
    expect(forgot.status).toBe(202);
    await security.recovery.idle();
    expect((await allMail()).length).toBe(before);
  });
});

describe('setup code and promotion (review M-1)', () => {
  it('stops working when the person is given a privileged role after it was issued', async () => {
    const admin = await holding('work-org-admin');
    const login = await withoutEmail(admin);
    const code = await codeFor(admin, login.id);
    await security.roles.assign({
      tenantId: org.id,
      userId: login.id as UserId,
      roleId: 'work-payroll-approver',
      assignedAt: 0,
    });
    const redeemed = await native('setup-code', {
      organization: org.key,
      employee_number: login.employeeNumber,
      code,
    });
    expect(redeemed).toMatchObject({ status: 400, body: { error: 'invalid_code' } });
  });

  it('is never added with a privileged role (review L-5)', async () => {
    const admin = await holding('work-org-admin');
    const added = await api('POST', '/accounts', admin.token, {
      employeeNumber: number(),
      role: 'work-payroll-approver',
    });
    expect(added).toMatchObject({ status: 409, body: { code: 'PRIVILEGED_ACCOUNT' } });
  });
});

const school = async (
  path: string,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> => {
  const response = await fetch(`${base}/api/auth/oidc/${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Basic ${Buffer.from(`${SCHOOL}:${SCHOOL_SECRET}`).toString('base64')}`,
    },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
};

describe('Munaxa School staff with no email address (ADR-0015)', () => {
  it('are added by the school, get a setup code, and sign in with organisation and number', async () => {
    const employeeNumber = number();
    const added = await school('accounts', { employeeNumber });
    expect(added).toMatchObject({ status: 201, body: { result: 'without-email' } });
    const sub = added.body.sub as string;
    // A retry answers the same login.
    expect(await school('accounts', { employeeNumber })).toMatchObject({
      status: 200,
      body: { result: 'without-email', sub },
    });

    const issued = await school('accounts/setup-code', { sub });
    expect(issued).toMatchObject({
      status: 200,
      body: { sub, organisation: org.key, employee_number: employeeNumber },
    });
    const redeemed = await native('setup-code', {
      organization: org.key,
      employee_number: employeeNumber,
      code: issued.body.code,
    });
    expect(redeemed.status).toBe(200);
    const chosen = `Driver-${randomUUID()}`;
    expect(
      (
        await native('password-reset/new-password', {
          organization: org.key,
          reset_token: redeemed.body.reset_token,
          password: chosen,
        })
      ).status,
    ).toBe(200);
    const signed = await signIn(employeeNumber, chosen);
    expect(signed.ok && subOf(signed.access)).toBe(sub);
  });

  it('never gives a setup code for a login another product made, or one with an address', async () => {
    const admin = await holding('work-org-admin');
    const workLogin = await withoutEmail(admin);
    expect(await school('accounts/setup-code', { sub: workLogin.id })).toMatchObject({
      status: 404,
      body: { error: 'account_not_found' },
    });
    // Nor can Work's administrator reset the school's own no-email login.
    const schoolLogin = await school('accounts', { employeeNumber: number() });
    await reconfirm(admin.token);
    const fromWork = await api(
      'POST',
      `/accounts/${schoolLogin.body.sub as string}/setup-code`,
      admin.token,
    );
    expect(fromWork.status).toBe(404);
    // A number a login with an address holds is refused.
    const staff = await person();
    const taken = number();
    await api('PUT', `/accounts/${staff.id}/employee-number`, admin.token, {
      employeeNumber: taken,
    });
    expect(await school('accounts', { employeeNumber: taken })).toMatchObject({
      status: 409,
      body: { error: 'employee_number_taken' },
    });
    expect(await school('accounts/setup-code', { sub: staff.id })).toMatchObject({
      status: 404,
    });
  });
});

describe("Munaxa School sets the organisation's passkey rule (ADR-0018)", () => {
  it('reads the rule and the counts, then sets it, for its own organisation only', async () => {
    const read = await school('sign-in-rule', {});
    expect(read).toMatchObject({
      status: 200,
      body: { passkeys_available: true, password_rule: 'everyone' },
    });
    expect(read.body.stats).toMatchObject({ people: expect.any(Number), people_with_passkey: 0 });

    const set = await school('sign-in-rule', {
      password_rule: 'passkey-holders',
      requested_by: 'school-admin-1',
    });
    expect(set).toMatchObject({ status: 200, body: { password_rule: 'passkey-holders' } });
    expect(await school('sign-in-rule', {})).toMatchObject({
      body: { password_rule: 'passkey-holders' },
    });
    const audited = await asOwner(
      org.id,
      `select 1 from identity_audit_event
        where event_name = 'security.policy.changed' and event::text like '%sign-in.password-rule%'
          and event::text like $1 and event::text like '%school-admin-1%'`,
      [`%oidc-client:${SCHOOL}%`],
    );
    expect(audited.length).toBeGreaterThan(0);
    expect((await school('sign-in-rule', { password_rule: 'everyone' })).body.password_rule).toBe(
      'everyone',
    );
  });

  it('refuses another organisation, a made-up rule and a wrong secret', async () => {
    expect(await school('sign-in-rule', { organisation: other.key })).toMatchObject({
      status: 403,
      body: { error: 'organisation_not_served' },
    });
    expect(await school('sign-in-rule', { password_rule: 'nobody' })).toMatchObject({
      status: 400,
      body: { error: 'invalid_request' },
    });
    const wrong = await fetch(`${base}/api/auth/oidc/sign-in-rule`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Basic ${Buffer.from(`${SCHOOL}:wrong-secret`).toString('base64')}`,
      },
      body: JSON.stringify({ password_rule: 'passkey-holders' }),
    });
    expect(wrong.status).toBe(401);
    expect((await school('sign-in-rule', {})).body.password_rule).toBe('everyone');
  });
});

describe("blocking a leaver's sign-in (owner, 13 Dec 2026)", () => {
  /** An employee-only login with a password of their own, signed in on the app. */
  const signedInEmployee = async (by: { token: string }) => {
    const login = await withoutEmail(by);
    const code = await codeFor(by, login.id);
    const redeemed = await native('setup-code', {
      organization: org.key,
      employee_number: login.employeeNumber,
      code,
    });
    const chosen = `Own-Choice-${randomUUID()}`;
    await native('password-reset/new-password', {
      organization: org.key,
      reset_token: redeemed.body.reset_token as string,
      password: chosen,
    });
    const app = await native('password', {
      organization: org.key,
      identifier: login.employeeNumber,
      password: chosen,
    });
    expect(app.status).toBe(200);
    return { ...login, password: chosen, refresh: app.body.refresh_token as string };
  };

  it('HR ends every sign-in of an employee, who cannot sign in again until let back in', async () => {
    const hr = await holding('work-hr-login');
    const employee = await signedInEmployee(hr);
    await reconfirm(hr.token);

    const blocked = await api('POST', `/accounts/${employee.id}/sign-in-block`, hr.token);
    expect(blocked).toMatchObject({ status: 200, body: { accountId: employee.id, blocked: true } });
    expect(blocked.body.sessionsEnded).toBeGreaterThanOrEqual(1);

    // The phone's next refresh is refused, and the password no longer signs in.
    const refreshed = await native('token', {
      grant_type: 'refresh_token',
      refresh_token: employee.refresh,
      organization: org.key,
    });
    expect(refreshed.status).toBe(400);
    expect((await signIn(employee.employeeNumber, employee.password)).ok).toBe(false);
    // Blocking again answers the same.
    expect(
      (await api('POST', `/accounts/${employee.id}/sign-in-block`, hr.token)).body,
    ).toMatchObject({ blocked: true });

    const unblocked = await api('DELETE', `/accounts/${employee.id}/sign-in-block`, hr.token);
    expect(unblocked).toMatchObject({ status: 200, body: { blocked: false } });
    expect((await signIn(employee.employeeNumber, employee.password)).ok).toBe(true);
  });

  it('never blocks oneself, an administrator, or a login holding more than the employee role (for HR)', async () => {
    const admin = await holding('work-org-admin');
    const hr = await holding('work-hr-login');
    await reconfirm(hr.token);
    await reconfirm(admin.token);
    expect(await api('POST', `/accounts/${hr.id}/sign-in-block`, hr.token)).toMatchObject({
      status: 403,
    });
    expect(
      (await api('POST', `/accounts/${admin.id}/sign-in-block`, hr.token)).status,
    ).toBeGreaterThanOrEqual(400);
    const manager = await withoutEmail(admin);
    await security.roles.assign({
      tenantId: org.id,
      userId: manager.id as UserId,
      roleId: 'work-manager',
      assignedAt: 0,
    });
    expect((await api('POST', `/accounts/${manager.id}/sign-in-block`, hr.token)).status).toBe(403);
  });

  it("never lifts a block Munaxa staff made on top of the organisation's (review L-4)", async () => {
    const admin = await holding('work-org-admin');
    const employee = await signedInEmployee(admin);
    await reconfirm(admin.token);
    expect((await api('POST', `/accounts/${employee.id}/sign-in-block`, admin.token)).status).toBe(
      200,
    );
    await security.lockdown.disable(org.id, employee.id as UserId);
    expect(
      await api('DELETE', `/accounts/${employee.id}/sign-in-block`, admin.token),
    ).toMatchObject({
      status: 409,
      body: { code: 'ACCOUNT_DISABLED' },
    });
  });

  it('never lifts a block Munaxa staff made', async () => {
    const admin = await holding('work-org-admin');
    const employee = await signedInEmployee(admin);
    await security.lockdown.disable(org.id, employee.id as UserId);
    await reconfirm(admin.token);
    expect(
      await api('DELETE', `/accounts/${employee.id}/sign-in-block`, admin.token),
    ).toMatchObject({
      status: 409,
      body: { code: 'ACCOUNT_DISABLED' },
    });
  });
});
