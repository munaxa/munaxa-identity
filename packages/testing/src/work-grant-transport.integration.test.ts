import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import {
  WORK_PRIVILEGED_ROLES,
  loadEnvironment,
  type IdentityEnvironment,
} from '../../config/src/index.js';
import { AuthService } from '../../../apps/api/src/auth/auth.service.js';
import { introspectAccessToken } from '../../../apps/api/src/auth/token-introspection.js';
import { introspectedProduct, tokenGrants } from '../../../apps/api/src/auth/product-grants.js';
import {
  SESSION_COOKIE_LIMIT_BYTES,
  sessionCookieBytes,
} from '../../../apps/api/src/auth/session-size.js';
import { OperatorError, roleAssign } from '../../../apps/api/src/ops/operator.js';
import { roleRemove } from '../../../apps/api/src/ops/role-operator.js';
import { OrganisationRolesService } from '../../../apps/api/src/organisation/organisation-roles.service.js';
import { PrismaService } from '../../../apps/api/src/persistence/prisma.service.js';
import { buildSecurityStack, type SecurityStack } from '../../../apps/api/src/platform/security.js';

/**
 * Munaxa Work's grants travel by introspection, not in the cookie (ADR-0009, MW-012, C-3, H-2,
 * L-2), measured against the real stores, resolver and signer.
 *
 * - the production roles are what the walkthrough needed and nothing it did not;
 * - in `omit` mode a token carries no `work:` grant, whatever the person holds, so the cookie fits;
 * - introspection answers the session's *current* Work grants, so a role given, taken away or
 *   redefined (even by a script that bypasses the service) is seen on the next question, with no
 *   restart;
 * - in `embed` mode an oversized token is refused at sign-in, and its session revoked, rather than
 *   handed to a browser that would drop it;
 * - the organisation administrator API and the operator commands give and take roles in one
 *   organisation only.
 */

const REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://localhost:6379';
const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});
const PASSWORD = `Correct-Horse-${randomUUID()}`;

interface SeededRole {
  readonly key: string;
  readonly name: string;
  readonly description: string;
  readonly grants: readonly string[];
}

const ROLES: readonly SeededRole[] = JSON.parse(
  execFileSync(
    process.execPath,
    [fileURLToPath(new URL('../../../apps/api/scripts/work-roles.mjs', import.meta.url))],
    { encoding: 'utf8' },
  ),
) as readonly SeededRole[];
const role = (key: string): SeededRole => {
  const found = ROLES.find((candidate) => candidate.key === key);
  if (found === undefined) throw new Error(`no role ${key}`);
  return found;
};
const PRODUCTION = [
  'work-org-admin',
  'work-hr-admin',
  'work-hr-officer',
  'work-payroll-admin',
  'work-payroll-approver',
  'work-salary-viewer',
  'work-manager',
  'work-company-doctor',
  'work-employee',
] as const;

const environmentFor = (overrides: Record<string, string> = {}): IdentityEnvironment =>
  loadEnvironment({
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: 'http://localhost:4001',
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work,munaxa-control',
    IDENTITY_SIGNING_KID: 'identity-transport-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey.privateKey,
    CSRF_TRUSTED_ORIGINS: 'http://localhost:3001',
    REDIS_URL,
    ...overrides,
  });

let prisma: PrismaService;
let ownerPool: pg.Pool;
let omit: { security: SecurityStack; auth: AuthService; environment: IdentityEnvironment };
let embed: { security: SecurityStack; auth: AuthService; environment: IdentityEnvironment };
const org = { key: `transport-${randomUUID().slice(0, 8)}`, id: randomUUID() as TenantId };
const other = { key: `transport-b-${randomUUID().slice(0, 8)}`, id: randomUUID() as TenantId };

const asOwner = async (tenantId: string, sql: string, values: unknown[] = []): Promise<void> => {
  const owner = await ownerPool.connect();
  try {
    await owner.query('begin');
    await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', tenantId]);
    await owner.query(sql, values);
    await owner.query('commit');
  } catch (error) {
    await owner.query('rollback');
    throw error;
  } finally {
    owner.release();
  }
};

const seedRoles = async (tenantId: string): Promise<void> => {
  for (const definition of ROLES) {
    await asOwner(
      tenantId,
      `insert into identity_role (id, tenant_id, key, name, description, permissions, inherits, system, created_at, updated_at)
       values ($1, $2, $3, $4, $5, $6, '{}', true, now(), now())`,
      [
        randomUUID(),
        tenantId,
        definition.key,
        definition.name,
        definition.description,
        definition.grants,
      ],
    );
  }
};

const person = async (tenantId: string = org.id): Promise<{ id: UserId; email: string }> => {
  const id = randomUUID() as UserId;
  const email = `t-${randomUUID().slice(0, 10)}@example.test`;
  const encoded = await defaultPasswordHasher.hash(PASSWORD);
  await asOwner(
    tenantId,
    `insert into identity_account
       (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
        password_updated_at, status, token_version, mfa_enrolled, must_change_password,
        identity_source, created_at, updated_at, version)
     values ($1, $2, $3, $3, $4, 'scrypt', now(), 'active', 1, false, false, 'local', now(), now(), 1)`,
    [id, tenantId, email, encoded],
  );
  return { id, email };
};

const give = async (
  stack: SecurityStack,
  userId: UserId,
  roleKey: string,
  tenantId: TenantId = org.id,
): Promise<void> => {
  await stack.roles.assign({ tenantId, userId, roleId: roleKey, assignedAt: Date.now() });
};

const signIn = (service: AuthService, email: string, organisation = org.key) =>
  service.login({
    identifier: email,
    password: PASSWORD,
    organisation,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
  });

const workGrantsOf = async (stack: SecurityStack, token: string) => {
  const outcome = await introspectAccessToken(
    stack,
    token,
    undefined,
    introspectedProduct('munaxa-work'),
  );
  if (outcome.kind !== 'answered' || !outcome.answer.active) throw new Error('not active');
  return outcome.answer.grants;
};

const quietOut = { lines: [] as string[] };
const deps = (stack: SecurityStack, environment: IdentityEnvironment) => ({
  security: stack,
  prisma,
  environment,
  out: (line: string) => quietOut.lines.push(line),
});

beforeAll(async () => {
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  const owner = await ownerPool.connect();
  await createOrganisation(owner, org.key, org.id);
  await createOrganisation(owner, other.key, other.id);
  owner.release();
  await seedRoles(org.id);
  await seedRoles(other.id);

  const omitEnv = environmentFor();
  prisma = new PrismaService(omitEnv);
  await prisma.$connect();
  const omitStack = await buildSecurityStack(omitEnv, prisma);
  omit = {
    security: omitStack,
    environment: omitEnv,
    auth: new AuthService(omitStack, omitEnv, prisma),
  };
  const embedEnv = environmentFor({ IDENTITY_TOKEN_PRODUCT_GRANTS: 'embed' });
  const embedStack = await buildSecurityStack(embedEnv, prisma);
  embed = {
    security: embedStack,
    environment: embedEnv,
    auth: new AuthService(embedStack, embedEnv, prisma),
  };
});

afterAll(async () => {
  await omit?.security.close();
  await embed?.security.close();
  await prisma?.$disconnect();
  await ownerPool?.end();
});

describe('the production Work roles (C-3)', () => {
  it('exist under fixed keys, name every grant, and carry no Testing marker', () => {
    for (const key of PRODUCTION) {
      const definition = role(key);
      expect(definition.grants.length).toBeGreaterThan(0);
      expect(definition.name).not.toContain('Testing');
      for (const grant of definition.grants) {
        expect([grant, grant.includes('*'), grant.startsWith('work:')]).toEqual([
          grant,
          false,
          true,
        ]);
      }
    }
  });

  it('let an HR officer read the organisation units they place staff in', () => {
    expect(role('work-hr-officer').grants).toEqual(
      expect.arrayContaining([
        'work:organization:unit:read',
        'work:organization:position:read',
        'work:employment:assignment:manage',
        'work:people:identifier:manage',
      ]),
    );
    // Owner decisions: 2 Dec 2026 the HR officer approves leave (the HR step); 10 Dec 2026 also
    // employees' punch fix requests. Nothing else.
    expect(
      role('work-hr-officer')
        .grants.filter((grant) => /:(approve|export|import)$/.test(grant))
        .sort(),
    ).toEqual(['work:attendance:correct:approve', 'work:leave:approve']);
  });

  it('give the company doctor their own leave step and nothing else', () => {
    expect(role('work-company-doctor').grants).toEqual(['work:leave:approve-medical']);
    for (const key of ['work-hr-admin', 'work-hr-officer', 'work-manager', 'work-employee']) {
      expect([key, role(key).grants.includes('work:leave:approve-medical')]).toEqual([key, false]);
    }
  });

  it('let only the salary viewer role carry the salary grant (ADR-0017)', () => {
    const salary = 'work:compensation:salary:read';
    expect(role('work-salary-viewer').grants).toEqual([salary]);
    for (const key of PRODUCTION.filter((entry) => entry !== 'work-salary-viewer')) {
      expect([key, role(key).grants.includes(salary)]).toEqual([key, false]);
    }
    // Testing: the two pay personas carry it so pay screens stay reachable; nobody else does.
    expect(
      ROLES.filter((entry) => entry.grants.includes(salary))
        .map((entry) => entry.key)
        .sort(),
    ).toEqual([
      'work-salary-viewer',
      'work-testing-payroll-approver',
      'work-testing-payroll-preparer',
    ]);
  });

  it('scope a manager to their team: no organisation-wide leave read or approval (H-4)', () => {
    const manager = role('work-manager').grants;
    expect(manager).toEqual(
      expect.arrayContaining(['work:leave:read-team', 'work:leave:approve-team']),
    );
    expect(manager).not.toContain('work:leave:read');
    expect(manager).not.toContain('work:leave:approve');
    expect(manager.some((grant) => grant.startsWith('work:people:'))).toBe(false);
    expect(role('work-testing-manager').grants).not.toContain('work:leave:approve');
    expect(role('work-testing-manager').grants).not.toContain('work:leave:read');
  });

  it('keep the employee to their own records', () => {
    for (const grant of role('work-employee').grants) {
      expect([
        grant,
        /-own$|read-about-self$|:invitation:accept$|:profile:read$|:preference:|correct:request$|feedback:give$/.test(
          grant,
        ),
      ]).toEqual([grant, true]);
    }
    expect(role('work-employee').grants).toEqual(
      expect.arrayContaining([
        'work:leave:read-own',
        'work:leave:request-own',
        'work:payroll:read-own',
      ]),
    );
  });

  it('keep payroll and compensation decisions apart from their preparation', () => {
    const decisions = [
      'work:payroll:approve',
      'work:payroll:finalize',
      'work:payroll:payment',
      'work:payroll:reverse',
      'work:compensation:approve',
    ];
    const preparation = [
      'work:payroll:calculate',
      'work:payroll:adjust',
      'work:payroll:manage',
      'work:compensation:manage',
      'work:compensation:adjust',
    ];
    for (const key of PRODUCTION) {
      const grants = role(key).grants;
      const decides = grants.some((grant) => decisions.includes(grant));
      const prepares = grants.some((grant) => preparation.includes(grant));
      expect([key, decides && prepares]).toEqual([key, false]);
    }
    expect(role('work-payroll-approver').grants).toEqual(expect.arrayContaining(decisions));
  });

  it('are privileged for MFA exactly where they reach sensitive Work data (H-5, review M-1, M-2)', () => {
    // Work's own list, emitted by Work (`emit-permission-catalogue.mjs --mfa-sensitive`) and copied
    // in: Work withholds these from a session without a second factor, so every role that holds one
    // must be privileged here, or its holder signs in to a session Work will not honour. And no
    // other role is. Every role the seed can write is checked: production, staging and personas.
    const sensitive = new Set<string>(
      JSON.parse(
        readFileSync(
          fileURLToPath(
            new URL('../../../artifacts/work-mfa-sensitive-permissions.json', import.meta.url),
          ),
          'utf8',
        ),
      ) as string[],
    );
    expect(sensitive.size).toBeGreaterThan(0);
    const privileged = new Set<string>(WORK_PRIVILEGED_ROLES);
    for (const { key, grants } of ROLES) {
      expect([key, privileged.has(key)]).toEqual([
        key,
        grants.some((grant) => sensitive.has(grant)),
      ]);
    }
    expect(ROLES.map((entry) => entry.key)).toEqual(
      expect.arrayContaining(['work-staging-operator', ...PRODUCTION]),
    );
    expect(privileged.has('work-manager')).toBe(false);
    expect(privileged.has('work-employee')).toBe(false);
    for (const key of privileged) expect(ROLES.some((entry) => entry.key === key)).toBe(true);
  });

  it('cover every export, import and payroll grant Work declares, in its sensitive list', () => {
    const sensitive = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL('../../../artifacts/work-mfa-sensitive-permissions.json', import.meta.url),
        ),
        'utf8',
      ),
    ) as string[];
    const catalogue = JSON.parse(
      readFileSync(
        fileURLToPath(new URL('../../../artifacts/work-permissions.json', import.meta.url)),
        'utf8',
      ),
    ) as string[];
    for (const grant of catalogue.filter((entry) => /:(export|import)$/.test(entry))) {
      expect([grant, sensitive.includes(grant)]).toEqual([grant, true]);
    }
    expect(sensitive).toEqual(
      expect.arrayContaining([
        'work:letter:include-salary',
        'work:leave:read',
        'work:relations:investigation:read-findings',
        'work:workflow:definition:manage',
      ]),
    );
  });
});

describe('Work grants by introspection, not in the cookie (MW-012)', () => {
  it('signs in a person holding org admin and HR admin with a small cookie and no work: grant', async () => {
    const lina = await person();
    await give(omit.security, lina.id, 'work-org-admin');
    await give(omit.security, lina.id, 'work-hr-admin');
    const result = await signIn(omit.auth, lina.email);
    if (!result.ok) throw new Error(`refused: ${result.failure.kind}`);

    expect((result.claims.perms ?? []).filter((grant) => grant.startsWith('work:'))).toEqual([]);
    expect(sessionCookieBytes(result.access, omit.environment.SESSION_COOKIE_MAX_AGE)).toBeLessThan(
      SESSION_COOKIE_LIMIT_BYTES / 2,
    );
    const grants = await workGrantsOf(omit.security, result.access);
    expect(grants).toEqual(
      [...new Set([...role('work-org-admin').grants, ...role('work-hr-admin').grants])].sort(),
    );
  });

  it('answers a role given, taken away or redefined on the very next question, with no restart', async () => {
    const someone = await person();
    await give(omit.security, someone.id, 'work-employee');
    const result = await signIn(omit.auth, someone.email);
    if (!result.ok) throw new Error('refused');
    expect(await workGrantsOf(omit.security, result.access)).not.toContain('work:leave:read-team');

    await give(omit.security, someone.id, 'work-manager');
    expect(await workGrantsOf(omit.security, result.access)).toContain('work:leave:read-team');

    await omit.security.roles.revoke(org.id, someone.id, 'work-manager');
    expect(await workGrantsOf(omit.security, result.access)).not.toContain('work:leave:read-team');

    // A role redefined straight in the database, as the seed script does: the token path's
    // in-process role graph would keep the old definition until a restart; introspection does not.
    await asOwner(
      org.id,
      `update identity_role set permissions = array_remove(permissions, 'work:leave:read-own') where key = 'work-employee'`,
    );
    expect(await workGrantsOf(omit.security, result.access)).not.toContain('work:leave:read-own');
    await asOwner(org.id, `update identity_role set permissions = $1 where key = 'work-employee'`, [
      role('work-employee').grants,
    ]);
  });

  it('answers grants only when asked for a product the token is for, and only that namespace', async () => {
    const someone = await person();
    await give(omit.security, someone.id, 'work-employee');
    const result = await signIn(omit.auth, someone.email);
    if (!result.ok) throw new Error('refused');

    const plain = await introspectAccessToken(omit.security, result.access);
    expect(plain).toMatchObject({ kind: 'answered', answer: { active: true } });
    expect(plain.kind === 'answered' && 'grants' in plain.answer).toBe(false);
    expect(introspectedProduct('munaxa-control')).toBeUndefined();
    expect(introspectedProduct(['munaxa-work'])).toBeUndefined();

    const controlOnly = environmentFor({ IDENTITY_AUTH_AUDIENCE: 'munaxa-control' });
    const stack = await buildSecurityStack(controlOnly, prisma);
    try {
      const token = await signIn(new AuthService(stack, controlOnly, prisma), someone.email);
      if (!token.ok) throw new Error('refused');
      const answer = await introspectAccessToken(
        stack,
        token.access,
        undefined,
        introspectedProduct('munaxa-work'),
      );
      expect(answer.kind === 'answered' && answer.answer.active && 'grants' in answer.answer).toBe(
        false,
      );
    } finally {
      await stack.close();
    }
  });

  it('tells Work how many organisations the bearer belongs to, and only beside its grants', async () => {
    const someone = await person();
    await give(omit.security, someone.id, 'work-employee');
    const result = await signIn(omit.auth, someone.email);
    if (!result.ok) throw new Error('refused');

    const asked = await introspectAccessToken(
      omit.security,
      result.access,
      undefined,
      introspectedProduct('munaxa-work'),
    );
    expect(asked).toMatchObject({ kind: 'answered', answer: { active: true, organisations: 1 } });
    const plain = await introspectAccessToken(omit.security, result.access);
    expect(plain.kind === 'answered' && 'organisations' in plain.answer).toBe(false);
  });

  it('keeps other products’ grants in the token in omit mode, and everything in embed mode', () => {
    const grants = ['control:tenant:read', 'work:leave:read'];
    expect(tokenGrants(grants, 'omit')).toEqual(['control:tenant:read']);
    expect(tokenGrants(grants, 'embed')).toEqual(grants);
  });

  it('answers unavailable, never an empty set, when grants cannot be resolved', async () => {
    const someone = await person();
    const result = await signIn(omit.auth, someone.email);
    if (!result.ok) throw new Error('refused');
    const broken = {
      ...omit.security,
      productGrants: { forProduct: () => Promise.reject(new Error('database down')) },
    } as unknown as SecurityStack;
    expect(
      await introspectAccessToken(
        broken,
        result.access,
        undefined,
        introspectedProduct('munaxa-work'),
      ),
    ).toEqual({ kind: 'unavailable' });
  });
});

describe('a session too large for a browser is refused, never issued (H-2)', () => {
  it('refuses the sign-in with its own reason and leaves no live session behind', async () => {
    const big = await person();
    await give(embed.security, big.id, 'work-hr-admin');
    const result = await signIn(embed.auth, big.email);

    expect(result).toMatchObject({
      ok: false,
      failure: { kind: 'session-too-large', accountId: big.id },
    });
    const owner = await ownerPool.connect();
    try {
      await owner.query('begin');
      await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
      const live = await owner.query(
        'select count(*)::int as n from identity_session where account_id = $1 and revoked_at is null',
        [big.id],
      );
      const lineages = await owner.query(
        'select count(*)::int as n from identity_refresh_token where account_id = $1',
        [big.id],
      );
      await owner.query('commit');
      expect(live.rows[0].n).toBe(0);
      expect(lineages.rows[0].n).toBe(0);
    } finally {
      owner.release();
    }
    // The same person signs in in omit mode: the transport, not the role, was the problem.
    expect((await signIn(omit.auth, big.email)).ok).toBe(true);
  });

  it('refuses an operator assignment that would overflow, and changes nothing', async () => {
    const big = await person();
    await expect(
      roleAssign(deps(embed.security, embed.environment), {
        organisation: org.key,
        accountId: big.id,
        role: 'work-manager',
        reference: 'TKT-900',
        apply: true,
      }),
    ).resolves.toMatchObject({ applied: true });
    await give(embed.security, big.id, 'work-hr-officer');
    await expect(
      roleAssign(deps(embed.security, embed.environment), {
        organisation: org.key,
        accountId: big.id,
        role: 'work-employee',
        reference: 'TKT-901',
        apply: true,
      }),
    ).rejects.toThrowError(/4096-byte limit/);
    const held = (await embed.security.roles.listAssignments(org.id, big.id)).map((a) => a.roleId);
    expect(held).not.toContain('work-employee');
  });
});

describe('role-remove, the operator command (L-2)', () => {
  it('takes a role away through the service, with a reference, and Work sees it at once', async () => {
    const someone = await person();
    await give(omit.security, someone.id, 'work-hr-admin');
    const result = await signIn(omit.auth, someone.email);
    if (!result.ok) throw new Error('refused');
    expect(await workGrantsOf(omit.security, result.access)).toContain('work:people:person:read');

    const input = { organisation: org.key, accountId: someone.id, role: 'work-hr-admin' };
    expect(
      await roleRemove(deps(omit.security, omit.environment), { ...input, apply: false }),
    ).toMatchObject({ applied: false, held: true });
    await expect(
      roleRemove(deps(omit.security, omit.environment), { ...input, apply: true }),
    ).rejects.toBeInstanceOf(OperatorError);
    expect(
      await roleRemove(deps(omit.security, omit.environment), {
        ...input,
        reference: 'TKT-910',
        apply: true,
      }),
    ).toMatchObject({ applied: true });
    expect(await workGrantsOf(omit.security, result.access)).toEqual([]);
    expect(
      await roleRemove(deps(omit.security, omit.environment), {
        ...input,
        reference: 'TKT-911',
        apply: true,
      }),
    ).toMatchObject({ applied: false, held: false });
  });

  it('refuses an account of another organisation', async () => {
    const stranger = await person(other.id);
    await expect(
      roleRemove(deps(omit.security, omit.environment), {
        organisation: org.key,
        accountId: stranger.id,
        role: 'work-employee',
        reference: 'TKT-912',
        apply: true,
      }),
    ).rejects.toThrowError(/No such account/);
  });
});

/** The session a token names, marked as having passed a second factor (as an MFA sign-in does). */
const passedSecondFactor = async (token: string): Promise<void> => {
  const payload = JSON.parse(
    Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'),
  ) as { sid: string; tid: string };
  await asOwner(payload.tid, 'update identity_session set mfa_satisfied = true where id = $1', [
    payload.sid,
  ]);
};

describe('the organisation administrator API, as a service (C-3)', () => {
  const service = (stack: SecurityStack, environment: IdentityEnvironment) =>
    new OrganisationRolesService(stack, environment, prisma);

  const adminToken = async (): Promise<{ id: UserId; token: string }> => {
    const admin = await person();
    await give(omit.security, admin.id, 'work-org-admin');
    const result = await signIn(omit.auth, admin.email);
    if (!result.ok) throw new Error('refused');
    await passedSecondFactor(result.access);
    return { id: admin.id, token: result.access };
  };

  it('lists the organisation’s Work roles and gives and takes them, idempotently', async () => {
    const roles = service(omit.security, omit.environment);
    const admin = await adminToken();
    const who = await roles.administrator(admin.token, 'work', 'corr-1');
    if (!who.ok) throw new Error(who.refusal);

    const listed = await roles.roles(who.value);
    expect(listed.map((entry) => entry.key)).toEqual(expect.arrayContaining([...PRODUCTION]));
    expect(listed.every((entry) => entry.key.startsWith('work-'))).toBe(true);

    const lina = await person();
    expect(await roles.assign(who.value, lina.id, 'work-hr-admin')).toEqual({
      ok: true,
      value: { accountId: lina.id, role: 'work-hr-admin', changed: true },
    });
    expect(await roles.assign(who.value, lina.id, 'work-hr-admin')).toMatchObject({
      ok: true,
      value: { changed: false },
    });
    const member = await roles.memberRoles(who.value, lina.id);
    expect(member).toMatchObject({
      ok: true,
      value: { accountId: lina.id, identifier: lina.email, status: 'active' },
    });
    expect(member.ok && member.value.roles.map((entry) => entry.key)).toEqual(['work-hr-admin']);
    expect(await roles.remove(who.value, lina.id, 'work-hr-admin')).toMatchObject({
      ok: true,
      value: { changed: true },
    });
    expect(await roles.remove(who.value, lina.id, 'work-hr-admin')).toMatchObject({
      ok: true,
      value: { changed: false },
    });
  });

  it('refuses a caller without the administration grant, a token for another product, and nobody', async () => {
    const roles = service(omit.security, omit.environment);
    const hr = await person();
    await give(omit.security, hr.id, 'work-hr-admin');
    const signed = await signIn(omit.auth, hr.email);
    if (!signed.ok) throw new Error('refused');
    expect(await roles.administrator(signed.access, 'work', 'c')).toEqual({
      ok: false,
      refusal: 'forbidden',
    });
    expect(await roles.administrator(undefined, 'work', 'c')).toEqual({
      ok: false,
      refusal: 'unauthenticated',
    });
    expect(await roles.administrator('not-a-token', 'work', 'c')).toEqual({
      ok: false,
      refusal: 'unauthenticated',
    });
    const admin = await adminToken();
    expect(await roles.administrator(admin.token, 'control', 'c')).toEqual({
      ok: false,
      refusal: 'unknown-product',
    });
  });

  it('works only inside the caller’s organisation, and only on Work roles', async () => {
    const roles = service(omit.security, omit.environment);
    const admin = await adminToken();
    const who = await roles.administrator(admin.token, 'work', 'c');
    if (!who.ok) throw new Error(who.refusal);
    const stranger = await person(other.id);
    expect(await roles.assign(who.value, stranger.id, 'work-employee')).toEqual({
      ok: false,
      refusal: 'account-not-found',
    });
    expect(await roles.memberRoles(who.value, stranger.id)).toEqual({
      ok: false,
      refusal: 'account-not-found',
    });
    await asOwner(
      org.id,
      `insert into identity_role (id, tenant_id, key, name, permissions, inherits, system, created_at, updated_at)
       values ($1, $2, 'control-operator-admin', 'Control', '{}', '{}', true, now(), now()) on conflict do nothing`,
      [randomUUID(), org.id],
    );
    const lina = await person();
    expect(await roles.assign(who.value, lina.id, 'control-operator-admin')).toEqual({
      ok: false,
      refusal: 'role-not-found',
    });
    expect(await roles.assign(who.value, lina.id, "work-x'; drop")).toEqual({
      ok: false,
      refusal: 'invalid-request',
    });
  });

  it('will not let an administrator remove their own last administration role', async () => {
    const roles = service(omit.security, omit.environment);
    // Organisation-wide since review L-2: start from no administrator but this one.
    await asOwner(
      org.id,
      `delete from identity_role_assignment
        where role_id = (select id from identity_role where key = 'work-org-admin')`,
    );
    await omit.security.resolver.invalidateTenant(org.id);
    const admin = await adminToken();
    const who = await roles.administrator(admin.token, 'work', 'c');
    if (!who.ok) throw new Error(who.refusal);
    expect(await roles.remove(who.value, admin.id, 'work-org-admin')).toEqual({
      ok: false,
      refusal: 'last-administrator',
    });
    const second = await adminToken();
    expect(await roles.remove(who.value, second.id, 'work-org-admin')).toMatchObject({ ok: true });
  });

  it('lets an administrator without two-step administer when MFA_POLICY is off (ADR-0014)', async () => {
    expect(omit.environment.MFA_POLICY).toBe('off');
    const roles = service(omit.security, omit.environment);
    const admin = await person();
    await give(omit.security, admin.id, 'work-org-admin');
    const signed = await signIn(omit.auth, admin.email);
    if (!signed.ok) throw new Error('refused');
    expect(await roles.administrator(signed.access, 'work', 'c')).toMatchObject({ ok: true });
  });

  it('refuses an administrator who turned two-step on, on a session that did not use it', async () => {
    const roles = service(omit.security, omit.environment);
    const admin = await person();
    await give(omit.security, admin.id, 'work-org-admin');
    const signed = await signIn(omit.auth, admin.email);
    if (!signed.ok) throw new Error('refused');
    // Turned on after this session began (enrolling ends other sessions; this one stands in for one
    // that was not reached, e.g. a company sign-in that trusts the provider's own factor).
    await asOwner(org.id, 'update identity_account set mfa_enrolled = true where id = $1', [
      admin.id,
    ]);
    expect(await roles.administrator(signed.access, 'work', 'c')).toEqual({
      ok: false,
      refusal: 'mfa-required',
    });
  });

  it('refuses an administrator the MFA policy covers who has not passed a second factor', async () => {
    const enforcing = environmentFor({
      MFA_POLICY: 'privileged',
      MFA_PRIVILEGED_ROLES: 'work-org-admin',
      MFA_ENCRYPTION_KEYS: `mfa-test=${randomBytes(32).toString('base64url')}`,
      MFA_ENCRYPTION_PRIMARY_KID: 'mfa-test',
    });
    const stack = await buildSecurityStack(enforcing, prisma);
    try {
      const admin = await person();
      await give(omit.security, admin.id, 'work-org-admin');
      const signed = await signIn(omit.auth, admin.email);
      if (!signed.ok) throw new Error('refused');
      expect(await service(stack, enforcing).administrator(signed.access, 'work', 'c')).toEqual({
        ok: false,
        refusal: 'mfa-required',
      });
    } finally {
      await stack.close();
    }
  });

  it('refuses an assignment whose next session would not fit, and undoes it', async () => {
    const roles = service(embed.security, embed.environment);
    const admin = await adminToken();
    const who = await roles.administrator(admin.token, 'work', 'c');
    if (!who.ok) throw new Error(who.refusal);
    const lina = await person();
    expect(await roles.assign(who.value, lina.id, 'work-hr-admin')).toEqual({
      ok: false,
      refusal: 'session-too-large',
    });
    expect(await embed.security.roles.listAssignments(org.id, lina.id)).toEqual([]);
  });
});
