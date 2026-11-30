import { generateKeyPairSync, randomUUID } from 'node:crypto';

import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment, type IdentityEnvironment } from '../../config/src/index.js';
import { AuthService } from '../../../apps/api/src/auth/auth.service.js';
import {
  OrganisationRolesService,
  type Administrator,
} from '../../../apps/api/src/organisation/organisation-roles.service.js';
import { breaksSegregationOfDuties } from '../../../apps/api/src/organisation/role-administration-policy.js';
import { PrismaService } from '../../../apps/api/src/persistence/prisma.service.js';
import { buildSecurityStack, type SecurityStack } from '../../../apps/api/src/platform/security.js';

/**
 * The organisation role API's answers to the Work security review of 29 Nov 2026, against the real
 * stores, resolver, signer and audit chain:
 *
 * - M-3: no self-assignment, no preparer-with-approver, a step-up for a privileged role;
 * - M-5: a change and its audit record commit together or not at all, and refusals are recorded;
 * - L-2: no removal, concurrent or not, by anybody, leaves the organisation without an
 *   administrator;
 * - I-9: a token issued for another product's audience administers nothing for Work.
 */

const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const ADMINISTER = 'work:identity:membership:manage';
const ROLES: readonly (readonly [string, readonly string[]])[] = [
  ['work-org-admin', [ADMINISTER, 'work:organization:unit:read']],
  ['work-employee', ['work:leave:read-own']],
  [
    'work-payroll-admin',
    ['work:payroll:calculate', 'work:payroll:read', 'work:compensation:manage'],
  ],
  ['work-payroll-approver', ['work:payroll:approve', 'work:payroll:finalize', 'work:payroll:read']],
];

const environment: IdentityEnvironment = loadEnvironment({
  NODE_ENV: 'test',
  IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
  DATABASE_URL: APPLICATION_URL,
  IDENTITY_BASE_URL: 'http://localhost:4001',
  IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
  IDENTITY_SIGNING_KID: 'identity-roles-review-test',
  IDENTITY_SIGNING_PRIVATE_KEY: signingKey.privateKey,
  CSRF_TRUSTED_ORIGINS: 'http://localhost:3001',
  REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
  MFA_PRIVILEGED_ROLES: 'work-org-admin,work-payroll-admin,work-payroll-approver',
});

let prisma: PrismaService;
let ownerPool: pg.Pool;
let security: SecurityStack;
let auth: AuthService;
const org = { key: `roles-review-${randomUUID().slice(0, 8)}`, id: randomUUID() as TenantId };

const asOwner = async <T extends pg.QueryResultRow>(
  sql: string,
  values: unknown[] = [],
): Promise<T[]> => {
  const owner = await ownerPool.connect();
  try {
    await owner.query('begin');
    await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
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

const person = async (): Promise<{ id: UserId; email: string }> => {
  const id = randomUUID() as UserId;
  const email = `rv-${randomUUID().slice(0, 10)}@example.test`;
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

const give = (userId: UserId, roleId: string): Promise<void> =>
  security.roles.assign({ tenantId: org.id, userId, roleId, assignedAt: Date.now() });

const held = async (userId: UserId): Promise<string[]> =>
  (await security.roles.listAssignments(org.id, userId)).map((entry) => entry.roleId).sort();

/**
 * An administrator whose session passed a second factor, as an MFA sign-in leaves it, and began
 * `minutesAgo` minutes ago: older than the step-up window, it no longer counts as a recent sign-in.
 */
const administrator = async (minutesAgo = 0): Promise<{ id: UserId; admin: Administrator }> => {
  const who = await person();
  await give(who.id, 'work-org-admin');
  const signed = await auth.login({
    identifier: who.email,
    password: PASSWORD,
    organisation: org.key,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
  });
  if (!signed.ok) throw new Error('sign-in refused');
  const { sid } = JSON.parse(
    Buffer.from(signed.access.split('.')[1] ?? '', 'base64url').toString('utf8'),
  ) as { sid: string };
  await asOwner(
    `update identity_session set mfa_satisfied = true,
       created_at = now() - make_interval(mins => $2::int) where id = $1`,
    [sid, minutesAgo],
  );
  const resolved = await roles().administrator(signed.access, 'work', `corr-${randomUUID()}`);
  if (!resolved.ok) throw new Error(resolved.refusal);
  return { id: who.id, admin: resolved.value };
};

const roles = (stack: SecurityStack = security): OrganisationRolesService =>
  new OrganisationRolesService(stack, environment, prisma);

const auditCount = async (name: string, correlationId: string): Promise<number> =>
  (
    await asOwner<{ n: number }>(
      `select count(*)::int as n from identity_audit_event
        where event_name = $1 and event->>'correlationId' = $2`,
      [name, correlationId],
    )
  )[0]?.n ?? 0;

beforeAll(async () => {
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 2 });
  const owner = await ownerPool.connect();
  await createOrganisation(owner, org.key, org.id);
  owner.release();
  for (const [key, grants] of ROLES) {
    await asOwner(
      `insert into identity_role (id, tenant_id, key, name, description, permissions, inherits, system, created_at, updated_at)
       values ($1, $2, $3, $3, 'test', $4, '{}', true, now(), now())`,
      [randomUUID(), org.id, key, grants],
    );
  }
  prisma = new PrismaService(environment);
  await prisma.$connect();
  security = await buildSecurityStack(environment, prisma);
  auth = new AuthService(security, environment, prisma);
});

afterAll(async () => {
  await security?.close();
  await prisma?.$disconnect();
  await ownerPool?.end();
});

describe('what no administrator may give (M-3)', () => {
  it('refuses a role to themselves, and records the refusal', async () => {
    const { id, admin } = await administrator();
    expect(await roles().assign(admin, id, 'work-payroll-approver')).toEqual({
      ok: false,
      refusal: 'self-assignment',
    });
    expect(await held(id)).toEqual(['work-org-admin']);
    expect(await auditCount('authz.policy.denied', admin.correlationId)).toBe(1);
  });

  it('refuses one person both preparing and approving pay', async () => {
    const { admin } = await administrator();
    const member = await person();
    expect(await roles().assign(admin, member.id, 'work-payroll-admin')).toMatchObject({
      ok: true,
    });
    expect(await roles().assign(admin, member.id, 'work-payroll-approver')).toEqual({
      ok: false,
      refusal: 'segregation-of-duties',
    });
    expect(await held(member.id)).toEqual(['work-payroll-admin']);
  });

  it('asks for a step-up before a privileged role on an old sign-in, and accepts one', async () => {
    const { admin } = await administrator(30);
    const member = await person();
    expect(await roles().assign(admin, member.id, 'work-payroll-approver')).toEqual({
      ok: false,
      refusal: 'reauthentication-required',
    });
    // A role that is not privileged needs no step-up.
    expect(await roles().assign(admin, member.id, 'work-employee')).toMatchObject({ ok: true });
    await security.reauthentication.record(admin.tenantId, admin.sessionId);
    expect(await roles().assign(admin, member.id, 'work-payroll-approver')).toMatchObject({
      ok: true,
      value: { changed: true },
    });
  });

  it('states the rule over grants, so a renamed role cannot slip past it', () => {
    expect(breaksSegregationOfDuties(['work:payroll:calculate', 'work:payroll:approve'])).toBe(
      true,
    );
    expect(breaksSegregationOfDuties(['work:compensation:manage', 'work:payroll:finalize'])).toBe(
      true,
    );
    expect(breaksSegregationOfDuties(['work:payroll:read', 'work:payroll:approve'])).toBe(false);
    expect(breaksSegregationOfDuties(['work:payroll:read-own', 'work:payroll:approve'])).toBe(
      false,
    );
    expect(breaksSegregationOfDuties(['work:payroll:calculate', 'work:leave:approve'])).toBe(false);
  });
});

describe('a change and its record (M-5)', () => {
  it('is not made when its audit record cannot be written', async () => {
    const { admin } = await administrator();
    const member = await person();
    const failingAudit = {
      ...security,
      audit: { write: () => Promise.reject(new Error('audit store down')) },
    } as unknown as SecurityStack;
    await expect(roles(failingAudit).assign(admin, member.id, 'work-employee')).rejects.toThrow(
      'audit store down',
    );
    expect(await held(member.id)).toEqual([]);
  });

  it('is not made when the session measurement fails after the write', async () => {
    const { admin } = await administrator();
    const member = await person();
    let calls = 0;
    const flaky = {
      ...security,
      productGrants: {
        current: (...args: Parameters<SecurityStack['productGrants']['current']>) => {
          calls += 1;
          // The first call is the caller's own grant, re-read under the lock; the second is the
          // member's, measuring their next session after the write.
          return calls === 2
            ? Promise.reject(new Error('database hiccup'))
            : security.productGrants.current(...args);
        },
      },
    } as unknown as SecurityStack;
    await expect(roles(flaky).assign(admin, member.id, 'work-employee')).rejects.toThrow(
      'database hiccup',
    );
    expect(await held(member.id)).toEqual([]);
    // A retry is a fresh change, audited as one: no "changed: false" for a write that never was.
    expect(await roles().assign(admin, member.id, 'work-employee')).toMatchObject({
      ok: true,
      value: { changed: true },
    });
    expect(await auditCount('authz.role.assigned', admin.correlationId)).toBe(1);
  });
});

/** Earlier tests leave administrators behind; these start the organisation from none. */
const noAdministrators = async (): Promise<void> => {
  await asOwner(
    `delete from identity_role_assignment
      where role_id = (select id from identity_role where key = 'work-org-admin')`,
  );
  await security.resolver.invalidateTenant(org.id);
};

describe('the last administrator (L-2)', () => {
  it('cannot be removed by another administrator either', async () => {
    await noAdministrators();
    const first = await administrator();
    const second = await administrator();
    expect(await roles().remove(first.admin, second.id, 'work-org-admin')).toMatchObject({
      ok: true,
      value: { changed: true },
    });
    expect(await roles().remove(first.admin, first.id, 'work-org-admin')).toEqual({
      ok: false,
      refusal: 'last-administrator',
    });
  });

  it('survives two administrators removing each other at the same moment', async () => {
    await noAdministrators();
    const a = await administrator();
    const b = await administrator();
    const outcomes = await Promise.all([
      roles().remove(a.admin, b.id, 'work-org-admin'),
      roles().remove(b.admin, a.id, 'work-org-admin'),
    ]);
    // Serialised by the organisation's lock: one removal wins, and the other then finds its caller
    // no longer an administrator (or, had it run first, the last one). Never both.
    expect(outcomes.filter((outcome) => outcome.ok)).toHaveLength(1);
    const refused = outcomes.find((outcome) => !outcome.ok);
    expect(['forbidden', 'last-administrator']).toContain(
      refused !== undefined && !refused.ok ? refused.refusal : 'none',
    );
    const remaining = [...(await held(a.id)), ...(await held(b.id))];
    expect(remaining).toEqual(['work-org-admin']);
  });
});

describe('a token for another product (I-9)', () => {
  it('administers nothing for Work, in a deployment whose tokens carry another audience', async () => {
    const elsewhere = loadEnvironment({
      NODE_ENV: 'test',
      IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
      DATABASE_URL: APPLICATION_URL,
      IDENTITY_BASE_URL: 'http://localhost:4001',
      IDENTITY_AUTH_AUDIENCE: 'munaxa-control',
      IDENTITY_SIGNING_KID: 'identity-roles-review-control',
      IDENTITY_SIGNING_PRIVATE_KEY: signingKey.privateKey,
      CSRF_TRUSTED_ORIGINS: 'http://localhost:3001',
      REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
    });
    const stack = await buildSecurityStack(elsewhere, prisma);
    try {
      const who = await person();
      await give(who.id, 'work-org-admin');
      const signed = await new AuthService(stack, elsewhere, prisma).login({
        identifier: who.email,
        password: PASSWORD,
        organisation: org.key,
        correlationId: toCorrelationId(`corr-${randomUUID()}`),
      });
      if (!signed.ok) throw new Error('sign-in refused');
      await asOwner(`update identity_session set mfa_satisfied = true where account_id = $1`, [
        who.id,
      ]);
      const answer = await new OrganisationRolesService(stack, elsewhere, prisma).administrator(
        signed.access,
        'work',
        `corr-${randomUUID()}`,
      );
      expect(answer).toEqual({ ok: false, refusal: 'forbidden' });
    } finally {
      await stack.close();
    }
  });
});
