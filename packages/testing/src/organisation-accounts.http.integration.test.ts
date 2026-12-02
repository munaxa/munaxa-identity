import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { defaultPasswordHasher, sha256Hex } from '@munaxa/crypto';
import { cacheKey, toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment } from '../../config/src/index.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';
import type { AuthService as AuthServiceType } from '../../../apps/api/src/auth/auth.service.js';
import type { SecurityStack } from '../../../apps/api/src/platform/security.js';
import { reservesAddress } from '../../../apps/api/src/account/account-invitations.js';

/**
 * An organisation's own administrator adds a sign-in for a person through Munaxa Work
 * (`POST /api/auth/organisation/products/work/accounts`, Work walkthrough C-1), over real HTTP
 * through the whole application: the invitation rules of identity#38 (nobody chooses a password,
 * the link marks the address checked, one email per window, an existing account linked), the
 * default role given in the same request, a neutral refusal for an address that signs in to
 * another organisation, the directory read, resend and withdraw, the Arabic invitation, the
 * product credential and its rotation value, and introspection's checked email for Work.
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
const { AccountSessionsService } = load<{
  AccountSessionsService: new (...args: never[]) => {
    list(token: string): Promise<{ ok: boolean; sessions?: { id: string; current: boolean }[] }>;
    revokeOthers(token: string): Promise<{ ok: boolean; revoked?: number }>;
    revoke(token: string, sessionId: string): Promise<{ ok: boolean }>;
  };
}>('account/account-sessions.service.js');

const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
}).privateKey;
const run = randomUUID().slice(0, 8);
const org = { key: `accounts-${run}`, id: randomUUID() as TenantId };
const other = { key: `accounts-other-${run}`, id: randomUUID() as TenantId };
const ISSUER = 'http://localhost:4001';
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const NEW_PASSWORD = `A-chosen-password-${randomUUID()}`;
const CREDENTIAL = randomBytes(32).toString('base64url');
const NEXT_CREDENTIAL = randomBytes(32).toString('base64url');
const COMPANY_DOMAIN = `company-${run}.example.test`;
const FOREIGN_DOMAIN = `foreign-${run}.example.test`;
const ROUTES = '/api/auth/organisation/products/work';
const ROLES: readonly (readonly [string, readonly string[]])[] = [
  ['work-org-admin', ['work:identity:membership:manage', 'work:organization:unit:read']],
  ['work-hr-officer', ['work:identity:membership:read', 'work:employee:read']],
  ['work-employee', ['work:leave:read-own', 'work:leave:request-own']],
  // An HR role that gives employee logins and nothing more (Work walkthrough F5).
  ['work-hr-login', ['work:identity:membership:read', 'work:identity:employee-login:manage']],
];

let outbox = '';
let variables: Record<string, string>;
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

const signIn = (identifier: string, password: string, organisation = org.key) =>
  auth.login({
    identifier,
    password,
    organisation,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
  });

/** A signed-in token; `secondFactor` marks the session as an MFA sign-in leaves it. */
const tokenFor = async (
  identifier: string,
  secondFactor = true,
  organisation = org.key,
  tenant = org.id,
): Promise<string> => {
  const result = await signIn(identifier, PASSWORD, organisation);
  if (!result.ok) throw new Error('sign-in failed');
  if (secondFactor) {
    const { sid } = JSON.parse(
      Buffer.from(result.access.split('.')[1] ?? '', 'base64url').toString('utf8'),
    ) as { sid: string };
    await asOwner(tenant, 'update identity_session set mfa_satisfied = true where id = $1', [sid]);
  }
  return result.access;
};

const holding = async (role: string, tenant = org.id, organisation = org.key) => {
  const who = await person(tenant);
  await security.roles.assign({ tenantId: tenant, userId: who.id, roleId: role, assignedAt: 0 });
  return { ...who, token: await tokenFor(who.email, true, organisation, tenant) };
};

const call = (
  method: string,
  path: string,
  token: string | undefined,
  body?: unknown,
  credential: string | null = CREDENTIAL,
) =>
  fetch(`${base}${path}`, {
    method,
    headers: {
      ...(token === undefined ? {} : { authorization: `Bearer ${token}` }),
      ...(credential === null ? {} : { 'x-munaxa-product-credential': credential }),
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });

interface Mail {
  subject: string;
  body: string;
  html?: string;
  templateId?: string;
  recipient: { email?: string };
}

const invitationsTo = async (address: string): Promise<Mail[]> => {
  const found: Mail[] = [];
  for (const name of (await readdir(outbox)).sort()) {
    const message = JSON.parse(await readFile(join(outbox, name), 'utf8')) as Mail;
    if (
      message.recipient.email?.toLowerCase() === address.toLowerCase() &&
      /invited|دعوة/.test(message.subject)
    ) {
      found.push(message);
    }
  }
  return found;
};

/** The notices an administrator got of logins somebody else gave (ADR-0016). */
const noticesTo = async (address: string): Promise<Mail[]> => {
  const found: Mail[] = [];
  for (const name of (await readdir(outbox)).sort()) {
    const message = JSON.parse(await readFile(join(outbox, name), 'utf8')) as Mail;
    if (
      message.recipient.email?.toLowerCase() === address.toLowerCase() &&
      message.templateId === 'security.employee-login-given'
    ) {
      found.push(message);
    }
  }
  return found;
};

const windowPassed = async (email: string, tenant: TenantId = org.id): Promise<void> => {
  await security.cache.delete(
    cacheKey('oidc', 'invite', sha256Hex(`${tenant}\n${email.trim().toLowerCase()}`)),
  );
};

const linkIn = (body: string): URL => {
  const match = /(https?:\/\/\S+\/api\/auth\/password\/reset\?\S+)/.exec(body);
  if (match === null) throw new Error('no link in the invitation');
  return new URL(match[1] ?? '');
};

const choosePassword = async (link: URL): Promise<number> =>
  (
    await fetch(`${base}/api/auth/password/reset`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', origin: ISSUER },
      body: JSON.stringify({
        organisation: link.searchParams.get('org'),
        token: link.searchParams.get('token'),
        password: NEW_PASSWORD,
      }),
    })
  ).status;

/** Join with the account the address already has (ADR-0010), from an invitation link. */
const joinWith = async (link: URL): Promise<number> =>
  (
    await fetch(`${base}/api/auth/password/join`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', origin: ISSUER },
      body: JSON.stringify({
        organisation: link.searchParams.get('org'),
        token: link.searchParams.get('token'),
      }),
    })
  ).status;

const rolesOf = async (userId: string, tenant = org.id): Promise<string[]> =>
  (await security.roles.listAssignments(tenant, userId as UserId)).map((r) => r.roleId).sort();

const accountsIn = async (tenant: TenantId, email: string): Promise<number> =>
  (
    await asOwner<{ n: number }>(
      tenant,
      'select count(*)::int as n from identity_account where identifier_normalized = $1',
      [email.toLowerCase()],
    )
  )[0]?.n ?? 0;

beforeAll(async () => {
  outbox = await mkdtemp(join(tmpdir(), 'identity-accounts-outbox-'));
  variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-accounts-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
    IDENTITY_EMAIL_TRANSPORT: 'outbox',
    IDENTITY_EMAIL_FROM: 'no-reply@example.test',
    IDENTITY_EMAIL_OUTBOX_DIR: outbox,
    IDENTITY_PASSWORD_RESET_URL: `${ISSUER}/api/auth/password/reset`,
    IDENTITY_PRODUCT_CREDENTIAL_WORK: CREDENTIAL,
    IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT: NEXT_CREDENTIAL,
    MFA_PRIVILEGED_ROLES: 'work-org-admin',
    // Every link in this file is used from one address; the edge budget is not under test here.
    EDGE_PASSWORD_RESET_PER_IP_LIMIT: '10000',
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
  for (const [tenant, domain] of [
    [org.id, COMPANY_DOMAIN],
    [other.id, FOREIGN_DOMAIN],
  ] as const) {
    const connection = randomUUID();
    await asOwner(
      tenant,
      `insert into identity_sso_connection (id, tenant_id, provider, directory_id, enabled)
       values ($1, $2, 'google', $3, true)`,
      [connection, tenant, domain],
    );
    await asOwner(
      tenant,
      `insert into identity_sso_domain (domain, connection_id, tenant_id) values ($1, $2, $3)`,
      [domain, connection, tenant],
    );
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

describe('adding a login for a new person (C-1)', () => {
  it('invites, gives the default role, and the link lets the person sign in with a checked email', async () => {
    const admin = await holding('work-org-admin');
    const email = `New.Hire-${run}@example.test`;
    const added = await call('POST', `${ROUTES}/accounts`, admin.token, {
      email,
      displayName: '  Samir   Haddad ',
      locale: 'en',
      role: 'work-employee',
    });
    expect(added.status).toBe(201);
    expect(added.headers.get('cache-control')).toBe('no-store');
    const body = (await added.json()) as { accountId: string };
    expect(body).toEqual({
      accountId: expect.any(String),
      result: 'invited',
      emailVerified: false,
      created: true,
      role: { key: 'work-employee', changed: true },
    });
    expect(await rolesOf(body.accountId)).toEqual(['work-employee']);

    // Nobody knows the password it was made with.
    expect((await signIn(email, '')).ok).toBe(false);
    expect((await signIn(email, PASSWORD)).ok).toBe(false);

    const mails = await invitationsTo(email);
    expect(mails).toHaveLength(1);
    expect(mails[0]?.subject).toBe('You have been invited to Munaxa Work');
    expect(mails[0]?.body).toMatch(/within 3 days/);
    expect(mails[0]?.html).toContain('dir="ltr"');
    const link = linkIn(mails[0]?.body ?? '');
    expect(link.searchParams.get('product')).toBe('work');
    expect(link.searchParams.get('lang')).toBe('en');

    // The directory shows a pending invitation, with the name the administrator typed.
    const before = await call('GET', `${ROUTES}/accounts?ids=${body.accountId}`, admin.token);
    expect(before.status).toBe(200);
    expect(await before.json()).toEqual({
      accounts: [
        {
          accountId: body.accountId,
          email,
          employeeNumber: null,
          displayName: 'Samir Haddad',
          status: 'active',
          emailVerified: false,
          invitationPending: true,
        },
      ],
    });

    expect(await choosePassword(link)).toBe(200);
    const signed = await signIn(email, NEW_PASSWORD);
    expect(signed.ok).toBe(true);
    if (!signed.ok) return;

    // Introspection for Work now carries the address and that it is checked.
    const introspected = await fetch(`${base}/api/auth/introspect?grants=munaxa-work`, {
      headers: { authorization: `Bearer ${signed.access}` },
    });
    expect(introspected.status).toBe(200);
    expect(await introspected.json()).toMatchObject({
      active: true,
      sub: body.accountId,
      email: email.toLowerCase(),
      email_verified: true,
      grants: expect.arrayContaining(['work:leave:read-own']),
    });

    const after = await call('GET', `${ROUTES}/accounts?ids=${body.accountId}`, admin.token);
    expect(await after.json()).toMatchObject({
      accounts: [{ emailVerified: true, invitationPending: false }],
    });

    // Adding the same address again links the account in use: no new account, no email.
    await windowPassed(email);
    const again = await call('POST', `${ROUTES}/accounts`, admin.token, {
      email: email.toUpperCase(),
      role: 'work-employee',
    });
    expect(again.status).toBe(200);
    expect(await again.json()).toEqual({
      accountId: body.accountId,
      result: 'exists',
      emailVerified: true,
      created: false,
      role: { key: 'work-employee', changed: false },
    });
    expect(await accountsIn(org.id, email)).toBe(1);
    expect(await invitationsTo(email)).toHaveLength(1);
  });

  it('writes the invitation in Arabic, right to left, with one English line', async () => {
    const admin = await holding('work-org-admin');
    const email = `arabic-${run}@example.test`;
    const added = await call('POST', `${ROUTES}/accounts`, admin.token, { email, locale: 'ar' });
    expect(added.status).toBe(201);
    const [mail] = await invitationsTo(email);
    expect(mail?.subject).toBe('دعوة للانضمام إلى Munaxa Work');
    expect(mail?.body).toContain('خلال 3 أيام');
    // The inviting organisation is named, by the name Munaxa recorded for it (review 02, S2-1).
    expect(mail?.body).toContain(`${org.key} has made a Munaxa Work account for you.`);
    expect(mail?.body).toContain(`أنشأت «${org.key}» حسابًا لك`);
    expect(mail?.html).toContain('lang="ar" dir="rtl"');
    expect(linkIn(mail?.body ?? '').searchParams.get('lang')).toBe('ar');
  });

  it('sends one email per window, then resends with a fresh link, and withdraws', async () => {
    const admin = await holding('work-org-admin');
    const email = `waiting-${run}@example.test`;
    const first = (await (
      await call('POST', `${ROUTES}/accounts`, admin.token, { email, role: 'work-employee' })
    ).json()) as { accountId: string };

    const soon = await call('POST', `${ROUTES}/accounts`, admin.token, { email });
    expect(soon.status).toBe(200);
    expect(await soon.json()).toMatchObject({ result: 'already-invited', created: false });
    const tooSoon = await call(
      'POST',
      `${ROUTES}/accounts/${first.accountId}/invitation`,
      admin.token,
    );
    expect(tooSoon.status).toBe(429);
    expect(tooSoon.headers.get('retry-after')).toBe('600');
    expect(await tooSoon.json()).toMatchObject({ code: 'INVITED_RECENTLY' });
    expect(await invitationsTo(email)).toHaveLength(1);

    await windowPassed(email);
    const resent = await call(
      'POST',
      `${ROUTES}/accounts/${first.accountId}/invitation`,
      admin.token,
    );
    expect(resent.status).toBe(200);
    expect(await resent.json()).toEqual({ accountId: first.accountId, result: 'reinvited' });
    const links = (await invitationsTo(email)).map((mail) => linkIn(mail.body));
    expect(links).toHaveLength(2);
    const states = await Promise.all(
      links.map((link) =>
        security.recovery.inspect({
          organisation: org.key,
          token: link.searchParams.get('token') ?? '',
        }),
      ),
    );
    expect(states.filter((state) => state === 'valid')).toHaveLength(1);

    const withdrawn = await call(
      'DELETE',
      `${ROUTES}/accounts/${first.accountId}/invitation`,
      admin.token,
    );
    expect(withdrawn.status).toBe(200);
    expect(await withdrawn.json()).toEqual({
      accountId: first.accountId,
      revoked: true,
      rolesRemoved: ['work-employee'],
    });
    expect(await rolesOf(first.accountId)).toEqual([]);
    for (const link of links) {
      expect(await choosePassword(link)).not.toBe(200);
    }
  });

  it('refuses to resend or withdraw for an account in use', async () => {
    const admin = await holding('work-org-admin');
    const member = await person();
    for (const method of ['POST', 'DELETE']) {
      const answer = await call(method, `${ROUTES}/accounts/${member.id}/invitation`, admin.token);
      expect(answer.status).toBe(409);
      expect(await answer.json()).toMatchObject({ code: 'ACCOUNT_IN_USE' });
    }
  });

  it('binds an address on the organisation company domain to company sign-in, with no email', async () => {
    const admin = await holding('work-org-admin');
    const email = `staff-${run}@${COMPANY_DOMAIN}`;
    const added = await call('POST', `${ROUTES}/accounts`, admin.token, { email });
    expect(added.status).toBe(201);
    expect(await added.json()).toMatchObject({
      result: 'company-sign-in',
      emailVerified: true,
      created: true,
    });
    expect(await invitationsTo(email)).toHaveLength(0);
  });
});

describe('what an administrator cannot do through it', () => {
  it('answers one neutral refusal for a foreign company domain and a disabled account', async () => {
    const admin = await holding('work-org-admin');
    const disabled = await person();
    await asOwner(org.id, `update identity_account set status = 'disabled' where id = $1`, [
      disabled.id,
    ]);
    const answers: unknown[] = [];
    for (const email of [`x-${run}@${FOREIGN_DOMAIN}`, disabled.email]) {
      const answer = await call('POST', `${ROUTES}/accounts`, admin.token, {
        email,
        role: 'work-employee',
      });
      expect(answer.status).toBe(409);
      const body = (await answer.json()) as Record<string, unknown>;
      answers.push({ ...body, correlationId: undefined });
    }
    expect(new Set(answers.map((a) => JSON.stringify(a))).size).toBe(1);
    expect(answers[0]).toMatchObject({ code: 'ACCOUNT_UNAVAILABLE' });
  });

  it('invites an address in use in another organisation to join with that account, touching nothing there (ADR-0010)', async () => {
    const admin = await holding('work-org-admin');
    const elsewhere = await person(other.id);
    const added = await call('POST', `${ROUTES}/accounts`, admin.token, {
      email: elsewhere.email,
      role: 'work-employee',
    });
    expect(added.status).toBe(201);
    const { accountId } = (await added.json()) as { accountId: string };
    expect(accountId).not.toBe(elsewhere.id);
    // The other organisation's account, roles and sessions are untouched.
    expect(await rolesOf(elsewhere.id, other.id)).toEqual([]);
    const [mail] = await invitationsTo(elsewhere.email);
    expect(mail?.subject).toMatch(/join/);
    // The link offers to join; choosing a password through it is refused, and the link survives.
    const link = linkIn(mail?.body ?? '');
    expect(await choosePassword(link)).toBe(409);
    expect(await joinWith(link)).toBe(200);
    expect(await joinWith(link)).toBe(400);
    // The person signs in here with the password they already had, and holds this role here.
    const here = await signIn(elsewhere.email, PASSWORD);
    expect(here.ok).toBe(true);
    expect(await rolesOf(accountId)).toEqual(['work-employee']);
    expect((await signIn(elsewhere.email, NEW_PASSWORD)).ok).toBe(false);
  });

  it('cannot see or touch accounts of another organisation', async () => {
    const admin = await holding('work-org-admin');
    const foreign = await holding('work-org-admin', other.id, other.key);
    const theirs = (await (
      await call('POST', `${ROUTES}/accounts`, foreign.token, {
        email: `theirs-${run}@example.test`,
      })
    ).json()) as { accountId: string };

    const listed = await call(
      'GET',
      `${ROUTES}/accounts?ids=${theirs.accountId},${admin.id}`,
      admin.token,
    );
    expect(await listed.json()).toEqual({
      accounts: [expect.objectContaining({ accountId: admin.id })],
    });
    for (const method of ['POST', 'DELETE']) {
      const answer = await call(
        method,
        `${ROUTES}/accounts/${theirs.accountId}/invitation`,
        admin.token,
      );
      expect(answer.status).toBe(404);
    }
  });

  it('refuses a malformed address, a role of another product and a second factor not used', async () => {
    const admin = await holding('work-org-admin');
    const bad = await call('POST', `${ROUTES}/accounts`, admin.token, { email: 'not an address' });
    expect(bad.status).toBe(400);
    expect(await bad.json()).toMatchObject({ code: 'INVALID_EMAIL' });

    const foreignRole = await call('POST', `${ROUTES}/accounts`, admin.token, {
      email: `role-${run}@example.test`,
      role: 'docs-editor',
    });
    expect(foreignRole.status).toBe(404);

    const noFactor = await tokenFor(admin.email, false);
    // Two-step is optional (ADR-0014); once the administrator has turned it on, it must be used.
    await asOwner(org.id, 'update identity_account set mfa_enrolled = true where id = $1', [
      admin.id,
    ]);
    const refused = await call('POST', `${ROUTES}/accounts`, noFactor, {
      email: `factor-${run}@example.test`,
    });
    expect(refused.status).toBe(403);
    expect(await accountsIn(org.id, `factor-${run}@example.test`)).toBe(0);
  });

  it('lets a member with the read grant read the directory, but not add', async () => {
    const officer = await holding('work-hr-officer');
    const employee = await holding('work-employee');
    const read = await call('GET', `${ROUTES}/accounts?ids=${employee.id}`, officer.token);
    expect(read.status).toBe(200);
    expect(await read.json()).toMatchObject({ accounts: [{ accountId: employee.id }] });
    const add = await call('POST', `${ROUTES}/accounts`, officer.token, {
      email: `officer-${run}@example.test`,
    });
    expect(add.status).toBe(403);
    const none = await call('GET', `${ROUTES}/accounts?ids=${officer.id}`, employee.token);
    expect(none.status).toBe(403);
    const empty = await call('GET', `${ROUTES}/accounts`, officer.token);
    expect(empty.status).toBe(400);
  });

  it('needs the product credential, current or next, and nothing else', async () => {
    const admin = await holding('work-org-admin');
    const path = `${ROUTES}/accounts?ids=${admin.id}`;
    expect((await call('GET', path, admin.token, undefined, null)).status).toBe(401);
    expect((await call('GET', path, admin.token, undefined, 'x'.repeat(43))).status).toBe(401);
    expect((await call('GET', path, admin.token, undefined, NEXT_CREDENTIAL)).status).toBe(200);
    expect((await call('GET', path, admin.token)).status).toBe(200);
  });
});

/** Security review 02 (staff onboarding): the negative cases, one per finding. */
describe('review 02: what adding a login can no longer be used for', () => {
  it('S2-1: an unused invitation elsewhere reserves nothing; once the address is used its link only joins', async () => {
    const foreign = await holding('work-org-admin', other.id, other.key);
    const admin = await holding('work-org-admin');
    const email = `squatted-${run}@example.test`;
    const squat = await call('POST', `${ROUTES}/accounts`, foreign.token, { email });
    expect(squat.status).toBe(201);
    const [theirs] = await invitationsTo(email);

    const real = await call('POST', `${ROUTES}/accounts`, admin.token, { email });
    expect(real.status).toBe(201);
    const mine = (await invitationsTo(email)).find(
      (mail) => mail !== theirs && mail.body !== theirs?.body,
    );
    expect(await choosePassword(linkIn(mine?.body ?? ''))).toBe(200);

    // The other organisation's link can no longer choose a password: it can only offer to join
    // with the account the person now has (ADR-0010), which the person decides.
    expect(await choosePassword(linkIn(theirs?.body ?? ''))).toBe(409);
    await windowPassed(email, other.id);
    const again = await call('POST', `${ROUTES}/accounts`, foreign.token, { email });
    expect(again.status).toBe(200);
    const latest = (await invitationsTo(email)).at(-1);
    expect(latest?.subject).toMatch(/join/);
    expect(await joinWith(linkIn(latest?.body ?? ''))).toBe(200);
  });

  it("S2-1, S2-4: at most a day's allowance of new accounts per organisation, then 429 and nothing made", async () => {
    const admin = await holding('work-org-admin', other.id, other.key);
    const day = new Date().toISOString().slice(0, 10);
    const key = cacheKey('organisation', 'new-accounts', `${other.id}:${day}`);
    const before = (await security.cache.get<number>(key)) ?? 0;
    await security.cache.increment(key, 200 - before, { ttl: 60_000 });
    const email = `over-${run}@example.test`;
    const refused = await call('POST', `${ROUTES}/accounts`, admin.token, { email });
    expect(refused.status).toBe(429);
    expect(await refused.json()).toMatchObject({ code: 'NEW_ACCOUNT_LIMIT' });
    expect(await accountsIn(other.id, email)).toBe(0);
    expect(await invitationsTo(email)).toHaveLength(0);
    await security.cache.delete(key);
  });

  it('S2-2: an administrator cannot add a login for their own account, even holding the role already', async () => {
    const admin = await holding('work-org-admin');
    await security.roles.assign({
      tenantId: org.id,
      userId: admin.id,
      roleId: 'work-employee',
      assignedAt: 0,
    });
    const own = await call('POST', `${ROUTES}/accounts`, admin.token, {
      email: admin.email.toUpperCase(),
      role: 'work-employee',
    });
    expect(own.status).toBe(403);
    expect(await own.json()).toMatchObject({ code: 'SELF_ASSIGNMENT' });
    const direct = await call(
      'PUT',
      `${ROUTES}/members/${admin.id}/roles/work-employee`,
      admin.token,
    );
    expect(direct.status).toBe(403);
    expect(await direct.json()).toMatchObject({ code: 'SELF_ASSIGNMENT' });
  });

  it('S2-5: an account is audited when it is made, even when its role is then refused', async () => {
    const admin = await holding('work-org-admin');
    const email = `refused-role-${run}@example.test`;
    const answer = await call('POST', `${ROUTES}/accounts`, admin.token, {
      email,
      role: 'work-no-such-role',
    });
    expect(answer.status).toBe(404);
    const [made] = await asOwner<{ id: string }>(
      org.id,
      'select id from identity_account where identifier_normalized = $1',
      [email],
    );
    expect(made).toBeDefined();
    const audited = await asOwner<{ n: number }>(
      org.id,
      `select count(*)::int as n from identity_audit_event
        where event_name = 'config.changed' and event::text like $1 and event::text like '%account.created%'`,
      [`%${made?.id ?? 'none'}%`],
    );
    expect(audited[0]?.n).toBe(1);
    expect(await invitationsTo(email)).toHaveLength(0);
  });

  it('S2-7, S2-8: a resend leaves one live link; withdraw after the link was used takes nothing away', async () => {
    const admin = await holding('work-org-admin');
    const email = `race-${run}@example.test`;
    const { accountId } = (await (
      await call('POST', `${ROUTES}/accounts`, admin.token, { email, role: 'work-employee' })
    ).json()) as { accountId: string };
    await windowPassed(email);
    expect(
      (await call('POST', `${ROUTES}/accounts/${accountId}/invitation`, admin.token)).status,
    ).toBe(200);
    const links = (await invitationsTo(email)).map((mail) => linkIn(mail.body));
    expect(await choosePassword(links[0] as URL)).toBe(400);
    expect(await choosePassword(links[1] as URL)).toBe(200);
    const withdrawn = await call(
      'DELETE',
      `${ROUTES}/accounts/${accountId}/invitation`,
      admin.token,
    );
    expect(withdrawn.status).toBe(409);
    expect(await rolesOf(accountId)).toEqual(['work-employee']);
  });
});

/** Review 02, Addendum 1: the follow-ups, one negative case each. */
describe('review 02 addendum 1', () => {
  it('A1-1: once the allowance is spent, an address in use elsewhere answers exactly as a free one', async () => {
    const admin = await holding('work-org-admin', other.id, other.key);
    const known = await person(org.id);
    const day = new Date().toISOString().slice(0, 10);
    const key = cacheKey('organisation', 'new-accounts', `${other.id}:${day}`);
    const before = (await security.cache.get<number>(key)) ?? 0;
    await security.cache.increment(key, 200 - before, { ttl: 60_000 });
    try {
      const answers = [];
      for (const email of [known.email, `free-${run}@example.test`]) {
        const answer = await call('POST', `${ROUTES}/accounts`, admin.token, { email });
        answers.push([answer.status, ((await answer.json()) as { code?: string }).code]);
      }
      expect(answers).toEqual([
        [429, 'NEW_ACCOUNT_LIMIT'],
        [429, 'NEW_ACCOUNT_LIMIT'],
      ]);
    } finally {
      await security.cache.delete(key);
    }
    // And an address in use elsewhere spends the allowance like any other (it is invited to join).
    const spent = (await security.cache.get<number>(key)) ?? 0;
    expect(
      (await call('POST', `${ROUTES}/accounts`, admin.token, { email: known.email })).status,
    ).toBe(201);
    expect(await security.cache.get<number>(key)).toBe(spent + 1);
  });

  it('A1-2: two organisations’ invitations for one address used at once: exactly one sets the password, the other can only join', async () => {
    const foreign = await holding('work-org-admin', other.id, other.key);
    const admin = await holding('work-org-admin');
    const email = `twice-${run}@example.test`;
    expect((await call('POST', `${ROUTES}/accounts`, foreign.token, { email })).status).toBe(201);
    expect((await call('POST', `${ROUTES}/accounts`, admin.token, { email })).status).toBe(201);
    const links = (await invitationsTo(email)).map((mail) => linkIn(mail.body));
    expect(links).toHaveLength(2);
    const outcomes = await Promise.all(links.map((link) => choosePassword(link)));
    expect([...outcomes].sort()).toEqual([200, 409]);
    // The loser's link is intact and joins the winner's account (ADR-0010).
    const joined = await Promise.all(links.map((link) => joinWith(link)));
    expect([...joined].sort()).toEqual([200, 400]);
  });

  it('A1-3: an operator-made owner reserves the address; SQL and TS agree on what reserves', async () => {
    const admin = await holding('work-org-admin');
    const hash = await defaultPasswordHasher.hash(PASSWORD);
    const cases: { email: string; row: Record<string, unknown> }[] = [];
    let n = 0;
    for (const createdBy of [
      null,
      'oidc-client:docs',
      'organisation-api:work:x',
      'operator-invite:TKT-1',
      'operator:ops',
    ]) {
      for (const status of ['active', 'disabled']) {
        for (const verified of [false, true]) {
          for (const chosen of [false, true]) {
            n += 1;
            const email = `reserve-${n}-${run}@example.test`;
            const id = randomUUID();
            const [row] = await asOwner<Record<string, unknown>>(
              other.id,
              `insert into identity_account
                 (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
                  password_updated_at, status, token_version, mfa_enrolled, must_change_password,
                  identity_source, created_by, email_verified_at, created_at, updated_at, version)
               values ($1, $2, $3, $3, $4, 'scrypt', now() + ($6 || ' hours')::interval, $5, 1,
                       false, false, 'local', $7, case when $8 then now() end, now(), now(), 1)
               returning status, identity_source as "identitySource", password_hash as "passwordHash",
                 email_verified_at as "emailVerifiedAt", created_by as "createdBy",
                 password_updated_at as "passwordUpdatedAt", created_at as "createdAt"`,
              [id, other.id, email, hash, status, chosen ? '1' : '0', createdBy, verified],
            );
            cases.push({ email, row: row ?? {} });
          }
        }
      }
    }
    for (const { email, row } of cases) {
      const [sql] = await asOwner<{ elsewhere: boolean }>(
        org.id,
        'select identity_identifier_elsewhere($1, $2) as elsewhere',
        [org.id, email],
      );
      expect({ email, elsewhere: sql?.elsewhere }).toEqual({
        email,
        elsewhere: reservesAddress({ ...row, id: 'x', displayName: null, locale: null } as never),
      });
    }
    // The new customer's owner an operator invited: another organisation invites them to join,
    // with nothing changed in the owner's own organisation (ADR-0010).
    const owner = cases.find(
      (c) => c.row.createdBy === 'operator-invite:TKT-1' && c.row.status === 'active',
    );
    const answer = await call('POST', `${ROUTES}/accounts`, admin.token, { email: owner?.email });
    expect(answer.status).toBe(201);
    expect(await accountsIn(other.id, owner?.email ?? '')).toBe(1);
  });

  it('A1-6: a resend whose email did not leave can be retried at once, and then one link lives', async () => {
    const admin = await holding('work-org-admin');
    const email = `bounce-${run}@example.test`;
    const { accountId } = (await (
      await call('POST', `${ROUTES}/accounts`, admin.token, { email })
    ).json()) as { accountId: string };
    await windowPassed(email);
    const away = `${outbox}-away`;
    await rename(outbox, away);
    await writeFile(outbox, 'not a directory');
    let failed: Response;
    try {
      failed = await call('POST', `${ROUTES}/accounts/${accountId}/invitation`, admin.token);
    } finally {
      await rm(outbox);
      await rename(away, outbox);
    }
    expect(failed.status).toBe(503);
    expect(await failed.json()).toMatchObject({ code: 'INVITATION_NOT_SENT' });
    const retried = await call('POST', `${ROUTES}/accounts/${accountId}/invitation`, admin.token);
    expect(retried.status).toBe(200);
    const links = (await invitationsTo(email)).map((mail) => linkIn(mail.body));
    const states = await Promise.all(
      links.map((link) =>
        security.recovery.inspect({
          organisation: org.key,
          token: link.searchParams.get('token') ?? '',
        }),
      ),
    );
    expect(states.filter((state) => state === 'valid')).toHaveLength(1);
  });
});

/** Review 02, Addendum 2: emailing an existing unused invitation again. */
describe('review 02 addendum 2', () => {
  const allowance = cacheKey(
    'organisation',
    'new-accounts',
    `${org.id}:${new Date().toISOString().slice(0, 10)}`,
  );
  const spent = async (): Promise<number> => (await security.cache.get<number>(allowance)) ?? 0;

  it('L-1: elsewhere is asked only when an email goes out, and that spends the allowance', async () => {
    const admin = await holding('work-org-admin');
    const email = `later-used-${run}@example.test`;
    const added = await call('POST', `${ROUTES}/accounts`, admin.token, { email });
    expect(added.status).toBe(201);
    const { accountId } = (await added.json()) as { accountId: string };
    // The person now signs in to another organisation with that address.
    await person(other.id, email);

    // Inside the window nothing is asked or spent: the same answer as before it was used.
    const before = await spent();
    const soon = await call('POST', `${ROUTES}/accounts`, admin.token, { email });
    expect(soon.status).toBe(200);
    expect(await soon.json()).toMatchObject({ result: 'already-invited', created: false });
    const tooSoon = await call('POST', `${ROUTES}/accounts/${accountId}/invitation`, admin.token);
    expect(tooSoon.status).toBe(429);
    expect(await tooSoon.json()).toMatchObject({ code: 'INVITED_RECENTLY' });
    expect(await spent()).toBe(before);

    // Once an email would go out, the allowance is spent and the email invites the person to join
    // with the account they now have (ADR-0010); the role is this organisation's to give.
    await windowPassed(email);
    const again = await call('POST', `${ROUTES}/accounts`, admin.token, {
      email,
      role: 'work-employee',
    });
    expect(again.status).toBe(200);
    expect(await spent()).toBe(before + 1);
    expect(await rolesOf(accountId)).toEqual(['work-employee']);
    expect((await invitationsTo(email)).at(-1)?.subject).toMatch(/join/);
    // Asking again at once sends nothing more.
    const resend = await call('POST', `${ROUTES}/accounts/${accountId}/invitation`, admin.token);
    expect(resend.status).toBe(429);
    expect(await spent()).toBe(before + 1);
    await windowPassed(email);
    const resent = await call('POST', `${ROUTES}/accounts/${accountId}/invitation`, admin.token);
    expect(resent.status).toBe(200);
    expect(await spent()).toBe(before + 2);
    expect(await invitationsTo(email)).toHaveLength(3);
  });

  it('L-1: the allowance spent, a re-add or resend sends nothing and asks nothing', async () => {
    const admin = await holding('work-org-admin');
    const email = `spent-${run}@example.test`;
    const { accountId } = (await (
      await call('POST', `${ROUTES}/accounts`, admin.token, { email })
    ).json()) as { accountId: string };
    await windowPassed(email);
    const used = await spent();
    await security.cache.increment(allowance, 200 - used, { ttl: 60_000 });
    try {
      const readd = await call('POST', `${ROUTES}/accounts`, admin.token, { email });
      expect(readd.status).toBe(429);
      expect(await readd.json()).toMatchObject({ code: 'NEW_ACCOUNT_LIMIT' });
      await windowPassed(email);
      const resend = await call('POST', `${ROUTES}/accounts/${accountId}/invitation`, admin.token);
      expect(resend.status).toBe(429);
      expect(await resend.json()).toMatchObject({ code: 'NEW_ACCOUNT_LIMIT' });
    } finally {
      await security.cache.delete(allowance);
    }
    expect(await invitationsTo(email)).toHaveLength(1);
  });

  it('L-1: at most five emails again per address per day, by add or resend', async () => {
    const admin = await holding('work-org-admin');
    const email = `often-${run}@example.test`;
    const { accountId } = (await (
      await call('POST', `${ROUTES}/accounts`, admin.token, { email })
    ).json()) as { accountId: string };
    const statuses: number[] = [];
    for (let n = 0; n < 5; n += 1) {
      await windowPassed(email);
      const answer =
        n % 2 === 0
          ? await call('POST', `${ROUTES}/accounts/${accountId}/invitation`, admin.token)
          : await call('POST', `${ROUTES}/accounts`, admin.token, { email });
      statuses.push(answer.status);
    }
    expect(statuses).toEqual([200, 200, 200, 200, 200]);
    for (const resend of [true, false]) {
      await windowPassed(email);
      const answer = resend
        ? await call('POST', `${ROUTES}/accounts/${accountId}/invitation`, admin.token)
        : await call('POST', `${ROUTES}/accounts`, admin.token, { email });
      expect(answer.status).toBe(429);
      expect(await answer.json()).toMatchObject({ code: 'INVITED_RECENTLY' });
    }
    expect(await invitationsTo(email)).toHaveLength(6);
  });

  it('L-1: a re-add whose role is refused gives the window back, so a retry sends', async () => {
    const admin = await holding('work-org-admin');
    const email = `retry-role-${run}@example.test`;
    await call('POST', `${ROUTES}/accounts`, admin.token, { email });
    await windowPassed(email);
    const refused = await call('POST', `${ROUTES}/accounts`, admin.token, {
      email,
      role: 'work-no-such-role',
    });
    expect(refused.status).toBe(404);
    expect(await invitationsTo(email)).toHaveLength(1);
    const retried = await call('POST', `${ROUTES}/accounts`, admin.token, {
      email,
      role: 'work-employee',
    });
    expect(retried.status).toBe(200);
    expect(await retried.json()).toMatchObject({ result: 'reinvited' });
    expect(await invitationsTo(email)).toHaveLength(2);
  });
});

/** ADR-0010: one account per person, a member of several organisations with a role in each. */
describe('one account, many organisations (ADR-0010)', () => {
  /** A person whose home is `other`, invited into `org` with a role and joined by the link. */
  const joined = async (role = 'work-employee') => {
    const home = await person(other.id);
    const admin = await holding('work-org-admin');
    const added = await call('POST', `${ROUTES}/accounts`, admin.token, {
      email: home.email,
      role,
    });
    expect(added.status).toBe(201);
    const { accountId } = (await added.json()) as { accountId: string };
    const [mail] = await invitationsTo(home.email);
    expect(await joinWith(linkIn(mail?.body ?? ''))).toBe(200);
    return { home, memberId: accountId as UserId };
  };

  const claimsOf = (access: string) =>
    JSON.parse(Buffer.from(access.split('.')[1] ?? '', 'base64url').toString('utf8')) as {
      sub: string;
      tid: string;
      sid: string;
    };

  it('signs in to each organisation with one password; each session is that organisation’s own', async () => {
    const { home, memberId } = await joined();
    const here = await signIn(home.email, PASSWORD, org.key);
    const there = await signIn(home.email, PASSWORD, other.key);
    if (!here.ok || !there.ok) throw new Error('sign-in failed');
    expect(claimsOf(here.access)).toMatchObject({ sub: memberId, tid: org.id });
    expect(claimsOf(there.access)).toMatchObject({ sub: home.id, tid: other.id });
    // Roles stay per organisation: the role given here is not held at home.
    expect(await rolesOf(memberId)).toEqual(['work-employee']);
    expect(await rolesOf(home.id, other.id)).toEqual([]);
  });

  it('asks which organisation after a sign-in that names none, and the choice is single use', async () => {
    const { home, memberId } = await joined();
    const first = await auth.login({
      identifier: home.email,
      password: PASSWORD,
      organisation: '',
      userAgent: 'test-agent',
      correlationId: toCorrelationId(`corr-${randomUUID()}`),
    });
    expect(first.ok).toBe(false);
    if (first.ok || first.failure.kind !== 'choose-organisation') throw new Error('no choice');
    expect(first.failure.organisations.map((o) => o.key).sort()).toEqual(
      [org.key, other.key].sort(),
    );
    // Another browser cannot use the ticket.
    expect(await auth.pendingChoice(first.failure.token, 'another-agent')).toBeUndefined();
    const chosen = await auth.chooseOrganisation({
      token: first.failure.token,
      organisation: org.key,
      userAgent: 'test-agent',
    });
    if (!chosen.ok) throw new Error('choice refused');
    expect(claimsOf(chosen.access)).toMatchObject({ sub: memberId, tid: org.id });
    const again = await auth.chooseOrganisation({
      token: first.failure.token,
      organisation: org.key,
      userAgent: 'test-agent',
    });
    expect(again).toEqual({ ok: false, failure: { kind: 'choice-expired' } });
  });

  it('never lets a choice name an organisation the person does not belong to', async () => {
    const { home } = await joined();
    const stranger = { key: `stranger-${run}`, id: randomUUID() as TenantId };
    const owner = await ownerPool.connect();
    await createOrganisation(owner, stranger.key, stranger.id);
    owner.release();
    const first = await auth.login({
      identifier: home.email,
      password: PASSWORD,
      organisation: '',
      userAgent: 'test-agent',
      correlationId: toCorrelationId(`corr-${randomUUID()}`),
    });
    if (first.ok || first.failure.kind !== 'choose-organisation') throw new Error('no choice');
    const chosen = await auth.chooseOrganisation({
      token: first.failure.token,
      organisation: stranger.key,
      userAgent: 'test-agent',
    });
    expect(chosen.ok).toBe(false);
  });

  it('switches organisation from a live session, ending the old one; never into a stranger', async () => {
    const { home, memberId } = await joined();
    const there = await signIn(home.email, PASSWORD, other.key);
    if (!there.ok) throw new Error('sign-in failed');
    const view = await auth.organisations(there.access);
    expect(view?.current).toBe(other.key);
    expect(view?.organisations.map((o) => o.key).sort()).toEqual([org.key, other.key].sort());

    const switched = await auth.switchOrganisation({
      accessToken: there.access,
      organisation: org.key,
    });
    if (!switched.ok) throw new Error('switch refused');
    expect(claimsOf(switched.access)).toMatchObject({ sub: memberId, tid: org.id });
    // The old session is over.
    expect(await auth.organisations(there.access)).toBeUndefined();

    const stranger = await auth.switchOrganisation({
      accessToken: switched.access,
      organisation: `nobody-${run}`,
    });
    expect(stranger.ok).toBe(false);
  });

  it('a membership disabled by its organisation stops there only', async () => {
    const { home, memberId } = await joined();
    await asOwner(org.id, `update identity_account set status = 'disabled' where id = $1`, [
      memberId,
    ]);
    expect((await signIn(home.email, PASSWORD, org.key)).ok).toBe(false);
    expect((await signIn(home.email, PASSWORD, other.key)).ok).toBe(true);
    const there = await signIn(home.email, PASSWORD, other.key);
    if (!there.ok) throw new Error('sign-in failed');
    const switched = await auth.switchOrganisation({
      accessToken: there.access,
      organisation: org.key,
    });
    expect(switched.ok).toBe(false);
  });

  it('a change to the home credential ends the sessions of every membership', async () => {
    const { home, memberId } = await joined();
    const here = await signIn(home.email, PASSWORD, org.key);
    if (!here.ok) throw new Error('sign-in failed');
    const before = await security.directory.findById(org.id, memberId);
    await security.directory.incrementTokenVersion(other.id, home.id);
    const after = await security.directory.findById(org.id, memberId);
    expect(after?.tokenVersion).toBe((before?.tokenVersion ?? 0) + 1);
    expect(await auth.organisations(here.access)).toBeUndefined();
  });

  it('my devices and "sign out every other device" cover every organisation I belong to', async () => {
    const { home } = await joined();
    const here = await signIn(home.email, PASSWORD, org.key);
    const there = await signIn(home.email, PASSWORD, other.key);
    if (!here.ok || !there.ok) throw new Error('sign-in failed');
    const devices = app.get(AccountSessionsService);

    const listed = await devices.list(here.access);
    expect(listed.ok).toBe(true);
    const ids = (listed.sessions ?? []).map((session) => session.id);
    expect(ids).toContain(claimsOf(here.access).sid);
    expect(ids).toContain(claimsOf(there.access).sid);
    expect((listed.sessions ?? []).filter((session) => session.current)).toHaveLength(1);

    // One device in the other organisation, signed out by its own row.
    const third = await signIn(home.email, PASSWORD, other.key);
    if (!third.ok) throw new Error('sign-in failed');
    expect(await devices.revoke(here.access, claimsOf(third.access).sid)).toMatchObject({
      ok: true,
    });
    expect(await auth.organisations(third.access)).toBeUndefined();

    const signedOut = await devices.revokeOthers(here.access);
    expect(signedOut).toMatchObject({ ok: true });
    expect(signedOut.revoked).toBeGreaterThanOrEqual(1);
    expect(await auth.organisations(there.access)).toBeUndefined();
    expect(await auth.organisations(here.access)).toBeDefined();
  });

  it('a linked membership has no password of its own, and names only its own person', async () => {
    const { home, memberId } = await joined();
    const [row] = await asOwner<{ password_hash: string | null; linked_person_id: string }>(
      org.id,
      'select password_hash, linked_person_id from identity_account where id = $1',
      [memberId],
    );
    expect(row?.password_hash).toBeNull();
    await expect(
      asOwner(org.id, `update identity_account set password_hash = 'x' where id = $1`, [memberId]),
    ).rejects.toThrow(/ck_identity_account_linked/);
    // Another address's account in this organisation cannot be pointed at this person.
    const stranger = await person(org.id);
    await expect(
      asOwner(
        org.id,
        `update identity_account set linked_person_id = $1, password_hash = null,
           password_algorithm = null where id = $2`,
        [row?.linked_person_id, stranger.id],
      ),
    ).rejects.toThrow();
    // The person's own home cannot become a membership of itself.
    await expect(
      asOwner(
        other.id,
        `update identity_account set linked_person_id = $1, password_hash = null,
           password_algorithm = null where id = $2`,
        [row?.linked_person_id, home.id],
      ),
    ).rejects.toThrow();
  });

  const noOrganisation = (identifier: string, password: string) =>
    auth.login({
      identifier,
      password,
      organisation: '',
      correlationId: toCorrelationId(`corr-${randomUUID()}`),
    });

  it('R-1: with no organisation named, a known and an unknown address lock out alike', async () => {
    const known = await person(other.id);
    const unknown = `nobody-${randomUUID().slice(0, 8)}@example.test`;
    for (const address of [known.email, unknown]) {
      const kinds: string[] = [];
      for (let attempt = 0; attempt < 11; attempt += 1) {
        const result = await noOrganisation(address, 'wrong-password');
        kinds.push(result.ok ? 'ok' : result.failure.kind);
      }
      expect({ address: address === unknown, kinds }).toEqual({
        address: address === unknown,
        kinds: [...Array<string>(10).fill('invalid-credentials'), 'rate-limited'],
      });
    }
  });

  it('R-2: a person locked at home is not told apart, in an organisation they joined, from a stranger', async () => {
    const { home } = await joined();
    // Lock the home through its own organisation.
    for (let attempt = 0; attempt < 10; attempt += 1) {
      await signIn(home.email, 'wrong-password', other.key);
    }
    const atHome = await signIn(home.email, PASSWORD, other.key);
    expect(atHome.ok || atHome.failure.kind).toBe('rate-limited');
    // In the organisation they joined, the first answers are a wrong password, as for an address
    // with no account there, until that organisation's own count is spent.
    const kinds: string[] = [];
    for (let attempt = 0; attempt < 11; attempt += 1) {
      const result = await signIn(home.email, 'wrong-password', org.key);
      kinds.push(result.ok ? 'ok' : result.failure.kind);
    }
    const stranger: string[] = [];
    const absent = `absent-${randomUUID().slice(0, 8)}@example.test`;
    for (let attempt = 0; attempt < 11; attempt += 1) {
      const result = await signIn(absent, 'wrong-password', org.key);
      stranger.push(result.ok ? 'ok' : result.failure.kind);
    }
    expect(kinds).toEqual(stranger);
  });

  it("R-3: an operator's unused invitation is never a person's home", async () => {
    const email = `owner-${randomUUID().slice(0, 8)}@example.test`;
    const pending = randomUUID();
    await asOwner(
      other.id,
      `insert into identity_account
         (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
          password_updated_at, status, token_version, mfa_enrolled, must_change_password,
          identity_source, created_by, created_at, updated_at, version)
       values ($1, $2, $3, $3, $4, 'scrypt', null, 'active', 1, false, false, 'local',
               'operator-invite:TKT-R3', now(), now(), 1)`,
      [pending, other.id, email, await defaultPasswordHasher.hash(randomUUID())],
    );
    // This organisation's invitation is an ordinary one: its link sets the password.
    const admin = await holding('work-org-admin');
    expect(
      (await call('POST', `${ROUTES}/accounts`, admin.token, { email, role: 'work-employee' }))
        .status,
    ).toBe(201);
    const [mail] = await invitationsTo(email);
    expect(mail?.subject).not.toMatch(/join/);
    expect(await choosePassword(linkIn(mail?.body ?? ''))).toBe(200);
    // The operator's invitation then joins the account now in use.
    const [joinedThere] = await asOwner<{ result: string }>(
      other.id,
      `select identity_join_organisation($1, $2, 'test') as result`,
      [other.id, pending],
    );
    expect(joinedThere?.result).toBe('joined');
    expect((await signIn(email, NEW_PASSWORD, other.key)).ok).toBe(true);
  });

  it('the runtime role reads no person row and cannot merge accounts', async () => {
    const appPool = new pg.Pool({ connectionString: APPLICATION_URL, max: 1 });
    try {
      await expect(appPool.query('select * from identity_person')).rejects.toThrow(
        /permission denied/i,
      );
      await expect(
        appPool.query("select identity_person_merge('a', 'b', 'c', 'd', 'e')"),
      ).rejects.toThrow(/permission denied/i);
    } finally {
      await appPool.end();
    }
  });
});

/**
 * Work walkthrough F5 (2 Dec 2026): an HR officer gives a new hire a login with the narrower
 * employee-login grant, never with the administration grant. They may give `work-employee` only,
 * and act only on accounts that hold nothing else here; the role routes stay the administrator's.
 */
describe('an employee-login caller (F5)', () => {
  it('adds, resends and withdraws an employee login', async () => {
    const admin = await holding('work-org-admin');
    const hr = await holding('work-hr-login');
    const email = `hr-hire-${run}@example.test`;
    const added = await call('POST', `${ROUTES}/accounts`, hr.token, {
      email,
      role: 'work-employee',
      displayName: 'Omar Nour',
      job: 'E-0042',
    });
    expect(added.status).toBe(201);
    const body = (await added.json()) as { accountId: string };
    expect(body).toMatchObject({
      result: 'invited',
      role: { key: 'work-employee', changed: true },
    });
    expect(await rolesOf(body.accountId)).toEqual(['work-employee']);
    expect(await invitationsTo(email)).toHaveLength(1);
    // Owner decision of 2 Dec 2026: the administrators are told who gave it, to whom, for which job.
    const notices = (await noticesTo(admin.email)).filter((mail) => mail.body.includes(email));
    expect(notices).toHaveLength(1);
    expect(notices[0]?.body).toContain(hr.email);
    expect(notices[0]?.body).toContain('Omar Nour');
    expect(notices[0]?.body).toContain('E-0042');
    expect(notices[0]?.body).not.toMatch(/https?:\/\//);

    await windowPassed(email);
    const resent = await call('POST', `${ROUTES}/accounts/${body.accountId}/invitation`, hr.token);
    expect(resent.status).toBe(200);

    const withdrawn = await call(
      'DELETE',
      `${ROUTES}/accounts/${body.accountId}/invitation`,
      hr.token,
    );
    expect(withdrawn.status).toBe(200);
    expect(await withdrawn.json()).toMatchObject({ rolesRemoved: ['work-employee'] });
    expect(await rolesOf(body.accountId)).toEqual([]);
  });

  it('gives no role but work-employee, and a login with no role is refused too', async () => {
    const hr = await holding('work-hr-login');
    for (const role of ['work-org-admin', 'work-hr-officer', 'work-hr-login', undefined]) {
      const email = `hr-role-${String(role)}-${run}@example.test`;
      const answer = await call('POST', `${ROUTES}/accounts`, hr.token, {
        email,
        ...(role === undefined ? {} : { role }),
      });
      expect(answer.status).toBe(403);
      expect(await answer.json()).toMatchObject({ code: 'AUTH_FORBIDDEN' });
      expect(await accountsIn(org.id, email)).toBe(0);
      expect(await invitationsTo(email)).toHaveLength(0);
    }
  });

  it('never touches an account holding another role: link, resend, withdraw, number', async () => {
    const admin = await holding('work-org-admin');
    const hr = await holding('work-hr-login');
    const email = `hr-pending-officer-${run}@example.test`;
    // An unused invitation the administrator sent for an HR officer.
    const pending = (await (
      await call('POST', `${ROUTES}/accounts`, admin.token, { email, role: 'work-hr-officer' })
    ).json()) as { accountId: string };
    await windowPassed(email);

    const link = await call('POST', `${ROUTES}/accounts`, hr.token, {
      email,
      role: 'work-employee',
    });
    expect(link.status).toBe(403);
    for (const method of ['POST', 'DELETE']) {
      const answer = await call(
        method,
        `${ROUTES}/accounts/${pending.accountId}/invitation`,
        hr.token,
      );
      expect(answer.status).toBe(403);
    }
    const number = await call(
      'PUT',
      `${ROUTES}/accounts/${pending.accountId}/employee-number`,
      hr.token,
      { employeeNumber: `HR-${run}` },
    );
    expect(number.status).toBe(403);
    expect(await rolesOf(pending.accountId)).toEqual(['work-hr-officer']);
    expect(await invitationsTo(email)).toHaveLength(1);

    // Nor the administrator's own sign-in, nor another HR caller's.
    const other = await holding('work-hr-login');
    for (const target of [admin, other]) {
      const answer = await call('DELETE', `${ROUTES}/accounts/${target.id}/invitation`, hr.token);
      expect(answer.status).toBe(403);
      expect(
        (
          await call('POST', `${ROUTES}/accounts`, hr.token, {
            email: target.email,
            role: 'work-employee',
          })
        ).status,
      ).toBe(403);
    }
    expect(await rolesOf(admin.id)).toEqual(['work-org-admin']);
  });

  it('resends or withdraws only a login holding the employee role (review L-2)', async () => {
    const admin = await holding('work-org-admin');
    const hr = await holding('work-hr-login');
    const email = `hr-no-role-${run}@example.test`;
    const bare = (await (
      await call('POST', `${ROUTES}/accounts`, admin.token, { email })
    ).json()) as { accountId: string };
    await windowPassed(email);
    for (const method of ['POST', 'DELETE']) {
      const answer = await call(
        method,
        `${ROUTES}/accounts/${bare.accountId}/invitation`,
        hr.token,
      );
      expect(answer.status).toBe(403);
    }
    expect(await invitationsTo(email)).toHaveLength(1);
  });

  it('never links an account somebody already uses, even one holding only the employee role', async () => {
    const hr = await holding('work-hr-login');
    const employee = await holding('work-employee');
    const answer = await call('POST', `${ROUTES}/accounts`, hr.token, {
      email: employee.email,
      role: 'work-employee',
    });
    expect(answer.status).toBe(403);
  });

  it('may not use the role routes or read the role catalogue', async () => {
    const hr = await holding('work-hr-login');
    const employee = await holding('work-employee');
    const routes: readonly (readonly [string, string])[] = [
      ['GET', `${ROUTES}/roles`],
      ['GET', `${ROUTES}/members/${employee.id}/roles`],
      ['PUT', `${ROUTES}/members/${employee.id}/roles/work-employee`],
      ['DELETE', `${ROUTES}/members/${employee.id}/roles/work-employee`],
      ['POST', `${ROUTES}/accounts/${employee.id}/two-step-reset`],
    ];
    for (const [method, path] of routes) {
      expect((await call(method, path, hr.token)).status).toBe(403);
    }
    expect(await rolesOf(employee.id)).toEqual(['work-employee']);
  });

  it('loses the scope the moment the grant goes: nothing is added', async () => {
    const hr = await holding('work-hr-login');
    await security.roles.revoke(org.id, hr.id, 'work-hr-login');
    const email = `hr-revoked-${run}@example.test`;
    const answer = await call('POST', `${ROUTES}/accounts`, hr.token, {
      email,
      role: 'work-employee',
    });
    expect(answer.status).toBe(403);
    expect(await accountsIn(org.id, email)).toBe(0);
  });
});
