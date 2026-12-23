import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { totpCode } from '@munaxa/auth';
import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment } from '../../config/src/index.js';
import { CODE_PAGE_CSP } from '../../../apps/api/src/ui/code-field.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';
import type { AuthService as AuthServiceType } from '../../../apps/api/src/auth/auth.service.js';
import type { resolvePrincipal as ResolvePrincipal } from '../../../apps/api/src/auth/principal.js';
import type { MfaFlowService as MfaFlowServiceType } from '../../../apps/api/src/mfa/mfa-flow.service.js';
import type { SecurityStack } from '../../../apps/api/src/platform/security.js';

/**
 * Lost two-step devices (owner request, 1 Dec 2026), over real HTTP through the whole application:
 *
 * - an organisation's administrator resets a member's two-step sign-in through Munaxa Work
 *   (`POST /api/auth/organisation/products/work/accounts/:id/two-step-reset`): the factor and its
 *   codes go, every session ends, the person is emailed, the audit names the administrator; only
 *   with a fresh confirmation, never for themselves, never across organisations or for a person
 *   another organisation shares, and for another administrator only with a second administrator;
 * - a signed-in person's "Recovery codes" page (`GET /api/auth/mfa/recovery-codes`) and its form,
 *   which needs the password and a code in the same request and shows the new set once.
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
const { MfaFlowService } = load<{ MfaFlowService: new (...args: never[]) => MfaFlowServiceType }>(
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
const org = { key: `two-step-${run}`, id: randomUUID() as TenantId };
const other = { key: `two-step-other-${run}`, id: randomUUID() as TenantId };
const ISSUER = 'http://localhost:4001';
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const CREDENTIAL = randomBytes(32).toString('base64url');
const MFA_KEY = randomBytes(32).toString('base64url');
const ROUTES = '/api/auth/organisation/products/work';
const ROLES: readonly (readonly [string, readonly string[]])[] = [
  ['work-org-admin', ['work:identity:membership:manage', 'work:organization:unit:read']],
  ['work-hr-officer', ['work:identity:membership:read', 'work:employee:read']],
  ['work-payroll-approver', ['work:payroll:approve']],
  ['work-employee', ['work:leave:read-own', 'work:leave:request-own']],
];

let outbox = '';
let saved: NodeJS.ProcessEnv;
let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let security: SecurityStack;
let auth: AuthServiceType;
let flow: MfaFlowServiceType;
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

const signIn = (identifier: string, organisation = org.key) =>
  auth.login({
    identifier,
    password: PASSWORD,
    organisation,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
  });

const sidOf = (token: string): string =>
  (
    JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')) as {
      sid: string;
    }
  ).sid;

/** A signed-in token whose session passed a second factor, as an MFA sign-in leaves it. */
const tokenFor = async (identifier: string, organisation = org.key, tenant = org.id) => {
  const result = await signIn(identifier, organisation);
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

/** Wait until the TOTP step has room either side, so a code is not about to roll over. */
const steadyNow = async (): Promise<number> => {
  for (;;) {
    const into = (Date.now() / 1_000) % 30;
    if (into > 1 && into < 27) return Date.now();
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
};

/**
 * A member with two-step set up through their session. Returns the secret, the codes and the
 * session token that enrolled (it survives the enrollment; every other session ends).
 */
const enrolled = async (
  role = 'work-employee',
): Promise<{
  id: UserId;
  email: string;
  secret: string;
  codes: readonly string[];
  token: string;
}> => {
  const who = await person();
  await security.roles.assign({ tenantId: org.id, userId: who.id, roleId: role, assignedAt: 0 });
  const signedIn = await signIn(who.email);
  if (!signedIn.ok) throw new Error('expected a password-only sign-in');
  const resolved = await resolvePrincipal(security, signedIn.access);
  if (!resolved.ok) throw new Error('expected a principal');
  const actor = { via: 'session' as const, principal: resolved.principal };
  const context = { correlationId: `corr-${randomUUID()}` };
  const started = await flow.startEnrollment(actor, context);
  if (!started.ok) throw new Error(started.refusal);
  const confirmed = await flow.confirmEnrollment(
    actor,
    totpCode(started.value.secret, await steadyNow()),
    context,
  );
  if (!confirmed.ok) throw new Error(confirmed.refusal);
  return {
    ...who,
    secret: started.value.secret,
    codes: confirmed.value.recoveryCodes,
    token: signedIn.access,
  };
};

const reset = (
  accountId: string,
  token: string | undefined,
  credential: string | null = CREDENTIAL,
) =>
  fetch(`${base}${ROUTES}/accounts/${encodeURIComponent(accountId)}/two-step-reset`, {
    method: 'POST',
    headers: {
      ...(token === undefined ? {} : { authorization: `Bearer ${token}` }),
      ...(credential === null ? {} : { 'x-munaxa-product-credential': credential }),
    },
  });

/** The administrator confirms it is them again on this session (`POST /api/auth/reauthenticate`). */
const reconfirm = async (token: string, tenant = org.id): Promise<void> => {
  // A new confirmation is a new instant: let the clock move past the previous one.
  await new Promise((resolve) => setTimeout(resolve, 5));
  await security.reauthentication.record(tenant, sidOf(token) as never);
};

const roleChange = (method: 'PUT' | 'DELETE', accountId: string, role: string, token: string) =>
  fetch(`${base}${ROUTES}/members/${encodeURIComponent(accountId)}/roles/${role}`, {
    method,
    headers: { authorization: `Bearer ${token}`, 'x-munaxa-product-credential': CREDENTIAL },
  });

const accountRow = async (id: UserId, tenant = org.id) =>
  (
    await asOwner<{ mfa_enrolled: boolean; token_version: number }>(
      tenant,
      'select mfa_enrolled, token_version from identity_account where id = $1',
      [id],
    )
  )[0];

const liveSessions = async (id: UserId, tenant = org.id): Promise<number> =>
  (
    await asOwner<{ n: number }>(
      tenant,
      'select count(*)::int as n from identity_session where account_id = $1 and revoked_at is null',
      [id],
    )
  )[0]?.n ?? 0;

const auditOf = async (name: string, target: string, tenant = org.id) =>
  asOwner<{ event: { actor?: { id: string }; payload?: Record<string, unknown> } }>(
    tenant,
    `select event from identity_audit_event
      where event_name = $1 and event->'target'->>'id' = $2 order by sequence`,
    [name, target],
  );

interface Mail {
  subject: string;
  body: string;
  recipient: { email?: string };
}

const mailTo = async (address: string, subject: RegExp): Promise<Mail[]> => {
  const found: Mail[] = [];
  for (const name of (await readdir(outbox)).sort()) {
    const message = JSON.parse(await readFile(join(outbox, name), 'utf8')) as Mail;
    if (
      message.recipient.email?.toLowerCase() === address.toLowerCase() &&
      subject.test(message.subject)
    ) {
      found.push(message);
    }
  }
  return found;
};

beforeAll(async () => {
  outbox = await mkdtemp(join(tmpdir(), 'identity-two-step-outbox-'));
  const variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-two-step-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
    IDENTITY_EMAIL_TRANSPORT: 'outbox',
    IDENTITY_EMAIL_FROM: 'no-reply@example.test',
    IDENTITY_EMAIL_OUTBOX_DIR: outbox,
    IDENTITY_PASSWORD_RESET_URL: `${ISSUER}/api/auth/password/reset`,
    IDENTITY_PRODUCT_CREDENTIAL_WORK: CREDENTIAL,
    MFA_ENCRYPTION_KEYS: `mfa-test=${MFA_KEY}`,
    MFA_ENCRYPTION_PRIMARY_KID: 'mfa-test',
    MFA_PRIVILEGED_ROLES: 'work-org-admin,work-payroll-approver',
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

describe("an administrator resets a member's two-step sign-in", () => {
  it('removes the factor and codes, ends every session, emails the person and audits the administrator', async () => {
    const admin = await holding('work-org-admin');
    const member = await enrolled();
    const before = await accountRow(member.id);
    expect(before?.mfa_enrolled).toBe(true);
    expect(await liveSessions(member.id)).toBeGreaterThan(0);

    const answer = await reset(member.id, admin.token);
    expect(answer.status).toBe(200);
    expect(answer.headers.get('cache-control')).toBe('no-store');
    expect(await answer.json()).toEqual({
      accountId: member.id,
      result: 'reset',
      notified: true,
      sessionsEnded: expect.any(Number),
    });

    const after = await accountRow(member.id);
    expect(after).toEqual({ mfa_enrolled: false, token_version: (before?.token_version ?? 0) + 1 });
    expect(await liveSessions(member.id)).toBe(0);
    expect(
      await asOwner(org.id, 'select 1 from identity_mfa_recovery_code where account_id = $1', [
        member.id,
      ]),
    ).toEqual([]);
    // The old session token no longer works anywhere.
    expect((await resolvePrincipal(security, member.token)).ok).toBe(false);

    const [mail] = await mailTo(member.email, /Two-step sign-in was reset/);
    expect(mail?.body).toContain('/api/auth/password/forgot');
    expect(mail?.body).not.toMatch(new RegExp(admin.email, 'i'));

    const [record] = await auditOf('auth.mfa.removed', member.id);
    expect(record?.event.actor?.id).toBe(admin.id);
    expect(record?.event.payload).toMatchObject({ reason: 'organisation-admin-recovery' });

    // The person signs in with their password alone and can set two-step up again.
    expect((await signIn(member.email)).ok).toBe(true);
  });

  it('answers "not set up" for a member with no factor, and changes nothing', async () => {
    const admin = await holding('work-org-admin');
    const member = await person();
    const before = await accountRow(member.id);
    const answer = await reset(member.id, admin.token);
    expect(answer.status).toBe(409);
    expect(await answer.json()).toEqual({ code: 'MFA_NOT_ENROLLED' });
    expect(await accountRow(member.id)).toEqual(before);
  });

  it('refuses the administrator their own account', async () => {
    const admin = await holding('work-org-admin');
    const answer = await reset(admin.id, admin.token);
    expect(answer.status).toBe(403);
    expect(await answer.json()).toEqual({ code: 'SELF_RESET' });
  });

  it('needs a fresh confirmation: a sign-in older than the step-up window is refused', async () => {
    const admin = await holding('work-org-admin');
    const member = await enrolled();
    await asOwner(
      org.id,
      `update identity_session set created_at = now() - interval '1 hour' where id = $1`,
      [sidOf(admin.token)],
    );
    const answer = await reset(member.id, admin.token);
    expect(answer.status).toBe(403);
    expect(await answer.json()).toEqual({ code: 'REAUTHENTICATION_REQUIRED' });
    expect((await accountRow(member.id))?.mfa_enrolled).toBe(true);
  });

  it('needs the administration grant, a second factor and the product credential', async () => {
    const reader = await holding('work-hr-officer');
    const admin = await holding('work-org-admin');
    const member = await enrolled();

    expect((await reset(member.id, reader.token)).status).toBe(403);
    expect((await reset(member.id, admin.token, null)).status).toBe(401);
    expect((await reset(member.id, undefined)).status).toBe(401);

    const passwordOnly = await signIn(admin.email);
    if (!passwordOnly.ok) throw new Error('sign-in failed');
    // Two-step is optional (ADR-0014); once the administrator has turned it on, it must be used.
    await asOwner(org.id, 'update identity_account set mfa_enrolled = true where id = $1', [
      admin.id,
    ]);
    const answer = await reset(member.id, passwordOnly.access);
    expect(answer.status).toBe(403);
    expect(await answer.json()).toEqual({ code: 'AUTH_MFA_REQUIRED' });

    expect((await accountRow(member.id))?.mfa_enrolled).toBe(true);
  });

  it('cannot reach an account of another organisation', async () => {
    const foreign = await holding('work-org-admin', other.id, other.key);
    const member = await enrolled();
    const answer = await reset(member.id, foreign.token);
    expect(answer.status).toBe(404);
    expect(await answer.json()).toEqual({ code: 'ACCOUNT_NOT_FOUND' });
    expect((await accountRow(member.id))?.mfa_enrolled).toBe(true);
  });

  it("refuses a person another organisation shares: their factor is not this organisation's alone", async () => {
    const admin = await holding('work-org-admin');
    const foreignAdmin = await holding('work-org-admin', other.id, other.key);
    const home = await person(other.id);
    // Invited here with the address they already use there, and joined (ADR-0010).
    const added = await fetch(`${base}${ROUTES}/accounts`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${admin.token}`,
        'x-munaxa-product-credential': CREDENTIAL,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ email: home.email, role: 'work-employee' }),
    });
    const { accountId } = (await added.json()) as { accountId: string };
    const [mail] = await mailTo(home.email, /join/);
    const link = new URL(
      /(https?:\/\/\S+\/api\/auth\/password\/reset\?\S+)/.exec(mail?.body ?? '')?.[1] ?? '',
    );
    const joined = await fetch(`${base}/api/auth/password/join`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', origin: ISSUER },
      body: JSON.stringify({
        organisation: link.searchParams.get('org'),
        token: link.searchParams.get('token'),
      }),
    });
    expect(joined.status).toBe(200);

    const here = await reset(accountId, admin.token);
    expect(here.status).toBe(409);
    expect(await here.json()).toEqual({ code: 'ACCOUNT_ELSEWHERE' });
    const there = await reset(home.id, foreignAdmin.token);
    expect(there.status).toBe(409);
    expect(await there.json()).toEqual({ code: 'ACCOUNT_ELSEWHERE' });
  });

  it('resets another administrator only when a second administrator makes the same request', async () => {
    const first = await holding('work-org-admin');
    const second = await holding('work-org-admin');
    const target = await enrolled('work-org-admin');

    const asked = await reset(target.id, first.token);
    expect(asked.status).toBe(202);
    expect(await asked.json()).toMatchObject({ accountId: target.id, result: 'approval-needed' });
    expect((await accountRow(target.id))?.mfa_enrolled).toBe(true);

    // The person hears of it at once.
    expect(await mailTo(target.email, /Reset of two-step sign-in requested/)).toHaveLength(1);

    // Asking again alone changes nothing, and does not email the person again.
    await reconfirm(first.token);
    expect((await reset(target.id, first.token)).status).toBe(202);
    expect((await accountRow(target.id))?.mfa_enrolled).toBe(true);
    expect(await mailTo(target.email, /Reset of two-step sign-in requested/)).toHaveLength(1);

    const approved = await reset(target.id, second.token);
    expect(approved.status).toBe(200);
    expect(await approved.json()).toMatchObject({
      result: 'reset',
      requestedBy: first.id,
      notified: true,
    });
    expect((await accountRow(target.id))?.mfa_enrolled).toBe(false);
    const [record] = await auditOf('auth.mfa.removed', target.id);
    expect(record?.event.payload).toMatchObject({ requestedBy: first.id, approvedBy: second.id });
  });

  it('treats a holder of a privileged role like an administrator', async () => {
    const admin = await holding('work-org-admin');
    const approver = await enrolled('work-payroll-approver');
    expect((await reset(approver.id, admin.token)).status).toBe(202);
    expect((await accountRow(approver.id))?.mfa_enrolled).toBe(true);
  });

  it('voids a first request whose administrator no longer administers', async () => {
    const first = await holding('work-org-admin');
    const second = await holding('work-org-admin');
    const target = await enrolled('work-org-admin');
    expect((await reset(target.id, first.token)).status).toBe(202);
    await security.roles.revoke(org.id, first.id, 'work-org-admin');
    // The second administrator's request is now a first request of its own.
    expect((await reset(target.id, second.token)).status).toBe(202);
    expect((await accountRow(target.id))?.mfa_enrolled).toBe(true);
  });

  it('spends one confirmation on one request, even when two arrive at once', async () => {
    const admin = await holding('work-org-admin');
    const [one, two] = [await enrolled(), await enrolled()];
    const answers = await Promise.all([reset(one.id, admin.token), reset(two.id, admin.token)]);
    expect(answers.map((answer) => answer.status).sort()).toEqual([200, 403]);
    const refused = answers.find((answer) => answer.status === 403);
    expect(await refused?.json()).toEqual({ code: 'REAUTHENTICATION_REQUIRED' });

    const left = (await accountRow(one.id))?.mfa_enrolled === true ? one : two;
    expect((await reset(left.id, admin.token)).status).toBe(403);
    await reconfirm(admin.token);
    expect((await reset(left.id, admin.token)).status).toBe(200);
  });

  it('still needs a second administrator for a person demoted in the last 30 days', async () => {
    const admin = await holding('work-org-admin');
    await holding('work-org-admin'); // so the target is not the last administrator
    const target = await enrolled('work-org-admin');
    await security.roles.assign({
      tenantId: org.id,
      userId: target.id,
      roleId: 'work-employee',
      assignedAt: 0,
    });
    expect((await roleChange('DELETE', target.id, 'work-org-admin', admin.token)).status).toBe(200);

    const answer = await reset(target.id, admin.token);
    expect(answer.status).toBe(202);
    expect(await answer.json()).toMatchObject({ result: 'approval-needed' });
    expect((await accountRow(target.id))?.mfa_enrolled).toBe(true);
  });

  it('does not take the approval of an administrator the first one made', async () => {
    const first = await holding('work-org-admin');
    const target = await enrolled('work-org-admin');
    // Appointed long ago, so only "the first one made it" can refuse it.
    const alias = await person();
    await security.roles.assign({
      tenantId: org.id,
      userId: alias.id,
      roleId: 'work-org-admin',
      assignedAt: 0,
      assignedBy: first.id,
    });
    const aliasToken = await tokenFor(alias.email);

    expect((await reset(target.id, first.token)).status).toBe(202);
    const approved = await reset(target.id, aliasToken);
    expect(approved.status).toBe(403);
    expect(await approved.json()).toEqual({ code: 'SECOND_ADMINISTRATOR_REQUIRED' });
    expect((await accountRow(target.id))?.mfa_enrolled).toBe(true);
  });

  it('follows appointments back: an account made through another one is not independent either', async () => {
    const first = await holding('work-org-admin');
    const target = await enrolled('work-org-admin');
    const [middle, end] = [await person(), await person()];
    for (const [who, by] of [
      [middle, first],
      [end, middle],
    ] as const) {
      await security.roles.assign({
        tenantId: org.id,
        userId: who.id,
        roleId: 'work-org-admin',
        assignedAt: 0,
        assignedBy: by.id,
      });
    }
    expect((await reset(target.id, first.token)).status).toBe(202);
    const approved = await reset(target.id, await tokenFor(end.email));
    expect(approved.status).toBe(403);
    expect(await approved.json()).toEqual({ code: 'SECOND_ADMINISTRATOR_REQUIRED' });
  });

  it('does not count an administrator appointed within the last 7 days', async () => {
    const first = await holding('work-org-admin');
    const target = await enrolled('work-org-admin');
    const fresh = await person();
    await security.roles.assign({
      tenantId: org.id,
      userId: fresh.id,
      roleId: 'work-org-admin',
      assignedAt: Date.now(),
    });
    expect((await reset(target.id, first.token)).status).toBe(202);
    expect((await reset(target.id, await tokenFor(fresh.email))).status).toBe(403);
  });

  it('does not let an administrator approve a request made by an account they made', async () => {
    const real = await holding('work-org-admin');
    const target = await enrolled('work-org-admin');
    const alias = await person();
    await security.roles.assign({
      tenantId: org.id,
      userId: alias.id,
      roleId: 'work-org-admin',
      assignedAt: 0,
      assignedBy: real.id,
    });
    const aliasToken = await tokenFor(alias.email);

    expect((await reset(target.id, aliasToken)).status).toBe(202);
    const approved = await reset(target.id, real.token);
    expect(approved.status).toBe(403);
    expect(await approved.json()).toEqual({ code: 'SECOND_ADMINISTRATOR_REQUIRED' });
    expect((await accountRow(target.id))?.mfa_enrolled).toBe(true);
  });
});

describe('the "Recovery codes" page', () => {
  const page = (token: string | undefined, query = '') =>
    fetch(`${base}/api/auth/mfa/recovery-codes${query}`, {
      headers: token === undefined ? {} : { cookie: `__Host-mx_session=${token}` },
      redirect: 'manual',
    });

  const submit = (token: string, fields: Record<string, string>) =>
    fetch(`${base}/api/auth/mfa/recovery-codes/new`, {
      method: 'POST',
      headers: {
        cookie: `__Host-mx_session=${token}`,
        'content-type': 'application/x-www-form-urlencoded',
        origin: ISSUER,
      },
      body: new URLSearchParams(fields).toString(),
      redirect: 'manual',
    });

  it('sends a person who is not signed in to sign-in, and back here afterwards', async () => {
    const answer = await page(undefined, '?lang=ar&product=work&returnTo=%2F');
    expect(answer.status).toBe(303);
    const location = answer.headers.get('location') ?? '';
    expect(location).toMatch(/^\/api\/auth\/login\?lang=ar&product=work&returnTo=/);
    expect(decodeURIComponent(location)).toContain(
      '/api/auth/mfa/recovery-codes?lang=ar&product=work&returnTo=',
    );
  });

  it('shows how many codes are left, in the product colours, and makes a new set with the password and a code', async () => {
    const member = await enrolled();
    const shown = await page(member.token, '?lang=en&product=work&returnTo=%2F');
    expect(shown.status).toBe(200);
    expect(shown.headers.get('cache-control')).toBe('no-store');
    const html = await shown.text();
    expect(html).toContain('data-product="work"');
    expect(html).toContain('You have 10 of 10 recovery codes left.');
    expect(html).toContain('action="/api/auth/mfa/recovery-codes/new"');
    // The only scripts are the code boxes' own and the password box's eye button, and the policy
    // allows exactly them.
    expect(html.match(/<script/g)).toHaveLength(2);
    expect(shown.headers.get('content-security-policy')).toBe(CODE_PAGE_CSP);

    // A wrong code is refused and changes nothing.
    const wrong = await submit(member.token, {
      password: PASSWORD,
      code: '000000',
      lang: 'en',
      returnTo: '/',
    });
    expect(wrong.status).toBe(303);
    expect(wrong.headers.get('location')).toContain('error=invalid');

    const made = await submit(member.token, {
      password: PASSWORD,
      code: totpCode(member.secret, (await steadyNow()) + 30_000),
      lang: 'en',
      product: 'work',
      returnTo: '/',
    });
    expect(made.status).toBe(200);
    expect(made.headers.get('cache-control')).toBe('no-store');
    const codesPage = await made.text();
    const codes = [...codesPage.matchAll(/<li><code>([A-Z0-9-]+)<\/code><\/li>/g)].map((m) => m[1]);
    expect(codes).toHaveLength(10);
    expect(codes.some((code) => member.codes.includes(code ?? ''))).toBe(false);

    // The old codes stopped working; a new one works once.
    const resolved = await resolvePrincipal(security, member.token);
    if (!resolved.ok) throw new Error('expected the session to survive');
    const context = { correlationId: `corr-${randomUUID()}` };
    expect(
      (
        await flow.reauthenticate(
          resolved.principal,
          { password: PASSWORD, recoveryCode: member.codes[0] },
          context,
        )
      ).ok,
    ).toBe(false);
    expect(
      (
        await flow.reauthenticate(
          resolved.principal,
          { password: PASSWORD, recoveryCode: codes[0] },
          context,
        )
      ).ok,
    ).toBe(true);

    // Without the password, no new set.
    const again = await submit(member.token, { password: 'wrong', lang: 'en', returnTo: '/' });
    expect(again.status).toBe(303);
    expect(again.headers.get('location')).toContain('error=invalid');
  });

  it('refuses a form from another site', async () => {
    const member = await enrolled();
    const answer = await fetch(`${base}/api/auth/mfa/recovery-codes/new`, {
      method: 'POST',
      headers: {
        cookie: `__Host-mx_session=${member.token}`,
        'content-type': 'application/x-www-form-urlencoded',
        origin: 'https://evil.example.test',
      },
      body: new URLSearchParams({ password: PASSWORD, code: '123456' }).toString(),
      redirect: 'manual',
    });
    expect(answer.status).toBe(403);
  });

  it('offers to turn two-step on when it is off', async () => {
    const who = await person();
    const token = await tokenFor(who.email);
    const html = await (await page(token, '?lang=en')).text();
    expect(html).toContain('Two-step sign-in is off.');
    expect(html).toContain('action="/api/auth/mfa/recovery-codes/turn-on"');
    expect(html).not.toContain('recovery-codes/new');
  });

  const form = (path: string, token: string, fields: Record<string, string>, origin = ISSUER) =>
    fetch(`${base}/api/auth/mfa/${path}`, {
      method: 'POST',
      headers: {
        cookie: `__Host-mx_session=${token}`,
        'content-type': 'application/x-www-form-urlencoded',
        origin,
      },
      body: new URLSearchParams(fields).toString(),
      redirect: 'manual',
    });

  it('turns two-step on and off from the page, by the person themselves (ADR-0014)', async () => {
    const who = await person();
    const token = await tokenFor(who.email);

    const wrong = await form('recovery-codes/turn-on', token, {
      password: `${PASSWORD}-not`,
      lang: 'en',
      returnTo: '/',
    });
    expect(wrong.headers.get('location')).toContain('error=invalid');

    const on = await form('recovery-codes/turn-on', token, {
      password: PASSWORD,
      lang: 'en',
      returnTo: '/',
    });
    expect(on.status).toBe(200);
    const setup = await on.text();
    expect(setup).toContain('action="/api/auth/mfa/enrollment/confirm"');
    const secret = /otpauth:\/\/totp\/[^"]*secret=([A-Z2-7]+)/.exec(setup)?.[1];
    expect(secret).toBeDefined();

    const confirmed = await form('enrollment/confirm', token, {
      code: totpCode(secret!, await steadyNow()),
      lang: 'en',
      returnTo: '/',
    });
    expect(confirmed.status).toBe(200);
    expect(await confirmed.text()).toContain('class="codes"');
    expect((await accountRow(who.id))?.mfa_enrolled).toBe(true);

    // Off needs the password and a code in the same request.
    const noCode = await form('recovery-codes/turn-off', token, {
      password: PASSWORD,
      lang: 'en',
      returnTo: '/',
    });
    expect(noCode.headers.get('location')).toContain('error=invalid');
    expect((await accountRow(who.id))?.mfa_enrolled).toBe(true);

    const crossSite = await form(
      'recovery-codes/turn-off',
      token,
      { password: PASSWORD, code: '123456' },
      'https://evil.example.test',
    );
    expect(crossSite.status).toBe(403);

    // The next step's code: the one that turned it on was claimed.
    const off = await form('recovery-codes/turn-off', token, {
      password: PASSWORD,
      code: totpCode(secret!, (await steadyNow()) + 30_000),
      lang: 'en',
      returnTo: '/',
    });
    expect(off.status).toBe(303);
    expect(off.headers.get('location')).toContain('notice=off');
    expect((await accountRow(who.id))?.mfa_enrolled).toBe(false);
  });
});
