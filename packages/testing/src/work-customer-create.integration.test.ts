import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtemp, readdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { defaultPasswordHasher } from '@munaxa/crypto';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment, type IdentityEnvironment } from '../../config/src/index.js';
import { AuthService } from '../../../apps/api/src/auth/auth.service.js';
import {
  productionWorkRoles,
  workCustomerCreate,
  type WorkCustomerInput,
} from '../../../apps/api/src/ops/customer-operator.js';
import { OperatorError, type OperatorDeps } from '../../../apps/api/src/ops/operator.js';
import { parseArguments } from '../../../apps/api/src/ops/operator-cli.js';
import { PrismaService } from '../../../apps/api/src/persistence/prisma.service.js';
import { buildSecurityStack, type SecurityStack } from '../../../apps/api/src/platform/security.js';

/**
 * `work-customer-create` (Work walkthrough H-1) against the real stores: one guarded command makes
 * a customer's organisation, the production Work roles, the owner's account with a password nobody
 * knows, `work-org-admin`, and the invitation in the owner's language. A rerun finishes the job and
 * changes nothing that was right; it never hands a live customer to an address an operator typed.
 */

const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
}).privateKey;
const run = randomUUID().slice(0, 8);
const ISSUER = 'http://localhost:4001';
const NEW_PASSWORD = `A-chosen-password-${randomUUID()}`;

let outbox = '';
let environment: IdentityEnvironment;
let prisma: PrismaService;
let security: SecurityStack;
let ownerPool: pg.Pool;

const sink = (): { lines: string[]; out: (line: string) => void } => {
  const lines: string[] = [];
  return { lines, out: (line) => lines.push(line) };
};

const deps = (out: (line: string) => void = () => undefined): OperatorDeps => ({
  security,
  prisma,
  out,
  environment,
  operatorDatabase: ownerPool,
});

const input = (overrides: Partial<WorkCustomerInput> = {}): WorkCustomerInput => {
  const key = overrides.organisation ?? `cust-${run}`;
  return {
    organisation: key,
    organisationName: 'Nour Logistics Test',
    confirmOrganisation: key,
    ownerEmail: `owner-${run}@example.test`,
    ownerName: 'Lina Test',
    locale: 'ar',
    reference: 'TKT-1001',
    existingOrganisation: false,
    apply: true,
    ...overrides,
  };
};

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

const tenantOf = async (key: string): Promise<string | undefined> =>
  (await security.tenants.idForKey(key)) ?? undefined;

const invitationsTo = async (
  address: string,
): Promise<{ subject: string; body: string; html?: string }[]> => {
  const found: { subject: string; body: string; html?: string }[] = [];
  for (const name of (await readdir(outbox)).sort()) {
    const message = JSON.parse(await readFile(join(outbox, name), 'utf8')) as {
      subject: string;
      body: string;
      html?: string;
      recipient: { email?: string };
    };
    if (message.recipient.email?.toLowerCase() === address.toLowerCase()) found.push(message);
  }
  return found;
};

beforeAll(async () => {
  outbox = await mkdtemp(join(tmpdir(), 'identity-customer-outbox-'));
  environment = loadEnvironment({
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-customer-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
    IDENTITY_EMAIL_TRANSPORT: 'outbox',
    IDENTITY_EMAIL_FROM: 'no-reply@example.test',
    IDENTITY_EMAIL_OUTBOX_DIR: outbox,
    IDENTITY_PASSWORD_RESET_URL: `${ISSUER}/api/auth/password/reset`,
    MFA_PRIVILEGED_ROLES: 'work-org-admin',
  });
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  prisma = new PrismaService(environment);
  await prisma.$connect();
  security = await buildSecurityStack(environment, prisma);
});

afterAll(async () => {
  await security?.close();
  await prisma?.$disconnect();
  await ownerPool?.end();
});

describe('work-customer-create (H-1)', () => {
  it('reads the production roles the drift check guards', () => {
    const roles = productionWorkRoles();
    expect(roles.map((role) => role.key)).toContain('work-org-admin');
    expect(roles.map((role) => role.key)).toContain('work-employee');
    expect(roles.find((role) => role.key === 'work-org-admin')?.grants).toContain(
      'work:identity:membership:manage',
    );
  });

  it('parses its switches', () => {
    const parsed = parseArguments([
      'work-customer-create',
      '--organisation',
      'acme',
      '--existing-organisation',
      '--apply',
    ]);
    expect(parsed.command).toBe('work-customer-create');
    expect(parsed.switches.has('existing-organisation')).toBe(true);
    expect(parsed.apply).toBe(true);
  });

  it('changes nothing on a dry run, a wrong confirmation, a reserved key or no reference', async () => {
    const key = `dry-${run}`;
    const printed = sink();
    expect(
      await workCustomerCreate(deps(printed.out), input({ organisation: key, apply: false })),
    ).toEqual({ applied: false });
    expect(printed.lines.join('\n')).toMatch(/dry run: organisation .* would be created/);
    expect(printed.lines.join('\n')).not.toContain('owner-');
    expect(await tenantOf(key)).toBeUndefined();

    await expect(
      workCustomerCreate(deps(), input({ organisation: key, confirmOrganisation: 'other' })),
    ).rejects.toThrowError(/--confirm-organisation/);
    await expect(
      workCustomerCreate(deps(), input({ organisation: key, reference: undefined })),
    ).rejects.toThrowError(/--reference/);
    await expect(
      workCustomerCreate(deps(), input({ organisation: 'munaxa', confirmOrganisation: 'munaxa' })),
    ).rejects.toBeInstanceOf(OperatorError);
    await expect(
      workCustomerCreate(deps(), input({ organisation: key, ownerEmail: 'nope' })),
    ).rejects.toThrowError(/--owner-email/);
    const { environment: _unused, ...withoutEnvironment } = deps();
    await expect(
      workCustomerCreate(withoutEnvironment, input({ organisation: key })),
    ).rejects.toThrowError(/needs the service environment/);
    expect(await tenantOf(key)).toBeUndefined();
  });

  it('makes the customer end to end, and the owner signs in as administrator after the link', async () => {
    const printed = sink();
    const plan = input();
    const result = await workCustomerCreate(deps(printed.out), plan);
    expect(result).toMatchObject({ applied: true, invitation: 'sent' });
    const tenantId = result.tenantId ?? '';
    expect(await tenantOf(plan.organisation ?? '')).toBe(tenantId);

    const roles = await security.roles.listRoles(tenantId as TenantId);
    expect(roles.map((role) => role.id).sort()).toEqual(
      productionWorkRoles()
        .map((role) => role.key)
        .sort(),
    );
    const ownerId = result.ownerAccountId as UserId;
    expect(
      (await security.roles.listAssignments(tenantId as TenantId, ownerId)).map((r) => r.roleId),
    ).toEqual(['work-org-admin']);
    const [row] = await asOwner<{
      created_by: string;
      email_verified_at: Date | null;
      locale: string;
      display_name: string;
    }>(
      tenantId,
      'select created_by, email_verified_at, locale, display_name from identity_account where id = $1',
      [ownerId],
    );
    expect(row).toEqual({
      created_by: 'operator-invite:TKT-1001',
      email_verified_at: null,
      locale: 'ar',
      display_name: 'Lina Test',
    });

    // The printed next step binds Work to exactly this organisation and owner, and names no address.
    const text = printed.lines.join('\n');
    expect(text).toContain(
      `pnpm db:bootstrap --platform-user-id ${ownerId} --platform-tenant-id ${tenantId}`,
    );
    expect(text).toContain(
      `--confirm-organisation ${tenantId} --issuer ${environment.MUNAXA_TOKEN_ISSUER}`,
    );
    expect(text).toContain('Munaxa Control');
    expect(text).not.toContain(plan.ownerEmail ?? '');

    const mails = await invitationsTo(plan.ownerEmail ?? '');
    expect(mails).toHaveLength(1);
    expect(mails[0]?.subject).toBe('دعوة للانضمام إلى مُناخة للعمل');
    expect(mails[0]?.html).toContain('dir="rtl"');

    // Audit: the organisation and the role, each with the reference.
    const audited = await asOwner<{ event_name: string }>(
      tenantId,
      `select event_name from identity_audit_event where event->'payload'->>'reference' = 'TKT-1001'`,
    );
    expect(audited.map((e) => e.event_name).sort()).toEqual([
      'authz.role.assigned',
      'config.changed',
    ]);

    // The owner chooses a password through the link; the address is then checked.
    const link = new URL(
      /(https?:\/\/\S+\/api\/auth\/password\/reset\?\S+)/.exec(mails[0]?.body ?? '')?.[1] ?? '',
    );
    const done = await security.recovery.complete({
      organisation: link.searchParams.get('org') ?? '',
      token: link.searchParams.get('token') ?? '',
      password: NEW_PASSWORD,
      correlationId: toCorrelationId(`corr-${randomUUID()}`),
    });
    expect(done).toEqual({ kind: 'completed' });
    const auth = new AuthService(security, environment, prisma);
    const signed = await auth.login({
      identifier: plan.ownerEmail ?? '',
      password: NEW_PASSWORD,
      organisation: plan.organisation ?? '',
      correlationId: toCorrelationId(`corr-${randomUUID()}`),
    });
    expect(signed.ok).toBe(true);

    // A rerun needs --existing-organisation, and then changes and sends nothing.
    await expect(workCustomerCreate(deps(), plan)).rejects.toThrowError(/already exists/);
    const again = await workCustomerCreate(deps(), { ...plan, existingOrganisation: true });
    expect(again).toMatchObject({
      applied: true,
      tenantId,
      ownerAccountId: ownerId,
      invitation: 'not-needed',
    });
    expect(await invitationsTo(plan.ownerEmail ?? '')).toHaveLength(2); // + "password changed"
  });

  it('a rerun before the owner used the link sends no second email in the window', async () => {
    const plan = input({ organisation: `rerun-${run}`, ownerEmail: `rerun-${run}@example.test` });
    expect(await workCustomerCreate(deps(), plan)).toMatchObject({ invitation: 'sent' });
    expect(await workCustomerCreate(deps(), { ...plan, existingOrganisation: true })).toMatchObject(
      { invitation: 'already-sent' },
    );
    expect(await invitationsTo(plan.ownerEmail ?? '')).toHaveLength(1);
  });

  it('never hands an existing customer to another address', async () => {
    const plan = input({ organisation: `live-${run}`, ownerEmail: `first-${run}@example.test` });
    const first = await workCustomerCreate(deps(), plan);
    expect(first.applied).toBe(true);
    const intruder = `intruder-${run}@example.test`;
    await expect(
      workCustomerCreate(deps(), { ...plan, ownerEmail: intruder, existingOrganisation: true }),
    ).rejects.toThrowError(/already has a Munaxa Work administrator/);
    const [held] = await asOwner<{ n: number }>(
      first.tenantId ?? '',
      `select count(*)::int as n from identity_role_assignment a
         join identity_account c on c.id = a.account_id
        where c.identifier_normalized = $1`,
      [intruder],
    );
    expect(held?.n).toBe(0);
  });

  it('invites an owner address that already signs in to another organisation to join with that account (ADR-0010)', async () => {
    const elsewhere = { key: `elsewhere-${run}`, id: randomUUID() as TenantId };
    const client = await ownerPool.connect();
    await createOrganisation(client, elsewhere.key, elsewhere.id);
    client.release();
    const email = `taken-${run}@example.test`;
    await asOwner(
      elsewhere.id,
      `insert into identity_account
         (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
          password_updated_at, status, token_version, mfa_enrolled, must_change_password,
          identity_source, created_at, updated_at, version)
       values ($1, $2, $3, $3, $4, 'scrypt', now(), 'active', 1, false, false, 'local', now(), now(), 1)`,
      [randomUUID(), elsewhere.id, email, await defaultPasswordHasher.hash(NEW_PASSWORD)],
    );
    const created = await workCustomerCreate(
      deps(),
      input({ organisation: `fresh-${run}`, ownerEmail: email }),
    );
    expect(created).toMatchObject({ applied: true, invitation: 'sent' });
    const mails = await invitationsTo(email);
    expect(mails).toHaveLength(1);
    expect(mails[0]?.subject).toMatch(/join|إلى .* في /);
  });

  it('S2-11: the application role cannot create an organisation; the command needs the operator connection', async () => {
    const app = new pg.Pool({ connectionString: APPLICATION_URL, max: 1 });
    try {
      await expect(
        app.query('select * from identity_create_customer_organisation($1, $2)', [
          `app-${run}`,
          'App Role Test',
        ]),
      ).rejects.toThrowError(/permission denied/);
    } finally {
      await app.end();
    }
    const { operatorDatabase: _none, ...withoutOperator } = deps();
    await expect(
      workCustomerCreate(withoutOperator, input({ organisation: `noop-${run}` })),
    ).rejects.toThrowError(/IDENTITY_OPERATOR_DATABASE_URL/);
    expect(await tenantOf(`noop-${run}`)).toBeUndefined();
  });
});
