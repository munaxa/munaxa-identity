import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile } from 'node:fs/promises';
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

/**
 * A product invites a member of its own organisation (`POST /api/auth/oidc/accounts`), over real
 * HTTP through the whole application: the account it makes cannot sign in until the person uses
 * the emailed link, the link sets their password and marks the address checked, and nothing about
 * an existing account, another organisation or a company sign-in domain can be changed through it.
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
const org = { key: `invite-${run}`, id: randomUUID() as TenantId };
const other = { key: `invite-other-${run}`, id: randomUUID() as TenantId };
const third = { key: `invite-third-${run}`, id: randomUUID() as TenantId };
const SIGN_IN_ONLY = 'docs-sign-in-only';
const SIGN_IN_ONLY_SECRET = randomBytes(32).toString('base64url');
const ISSUER = 'http://localhost:4001';
const CLIENT = 'school-test';
const SECRET = randomBytes(32).toString('base64url');
const OTHER_CLIENT = 'school-other';
const OTHER_SECRET = randomBytes(32).toString('base64url');
const COMPANY_DOMAIN = `school-${run}.example.test`;
const ELSEWHERE_DOMAIN = `elsewhere-${run}.example.test`;
const NEW_PASSWORD = `A-chosen-password-${randomUUID()}`;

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
  } finally {
    owner.release();
  }
};

const invite = (
  email: unknown,
  credentials: { id: string; secret: string } = { id: CLIENT, secret: SECRET },
): Promise<Response> =>
  fetch(`${base}/api/auth/oidc/accounts`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
      authorization: `Basic ${Buffer.from(`${credentials.id}:${credentials.secret}`).toString('base64')}`,
    },
    body: JSON.stringify({ email }),
  });

const mailsTo = async (address: string): Promise<{ subject: string; body: string }[]> => {
  const found: { subject: string; body: string }[] = [];
  for (const name of await readdir(outbox)) {
    const message = JSON.parse(await readFile(join(outbox, name), 'utf8')) as {
      subject: string;
      body: string;
      recipient: { email?: string };
    };
    // Invitations only: completing one also sends the usual "your password was changed" notice.
    if (
      message.recipient.email?.toLowerCase() === address.toLowerCase() &&
      /invited/i.test(message.subject)
    ) {
      found.push(message);
    }
  }
  return found;
};

/** The "you now have" notices to an address. */
const noticesTo = async (address: string): Promise<{ subject: string; body: string }[]> => {
  const found: { subject: string; body: string }[] = [];
  for (const name of await readdir(outbox)) {
    const message = JSON.parse(await readFile(join(outbox, name), 'utf8')) as {
      subject: string;
      body: string;
      recipient: { email?: string };
    };
    if (
      message.recipient.email?.toLowerCase() === address.toLowerCase() &&
      /^You now have /.test(message.subject)
    ) {
      found.push(message);
    }
  }
  return found;
};

/** Forget the one-invitation-per-window record, as if the window had passed. */
const windowPassed = async (email: string, tenant: TenantId = org.id): Promise<void> => {
  await security.cache.delete(
    cacheKey('oidc', 'invite', sha256Hex(`${tenant}\n${email.trim().toLowerCase()}`)),
  );
};

const linkIn = (body: string): URL => {
  const match = /(https?:\/\/\S+\/api\/auth\/password\/reset\?\S+)/.exec(body);
  if (match === null) throw new Error('no link in the invitation');
  return new URL(match[1]!);
};

const signIn = (identifier: string, password: string, organisation = org.key) =>
  auth.login({
    identifier,
    password,
    organisation,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
  });

const account = async (email: string, tenant: TenantId = org.id) =>
  (
    await asOwner<{
      id: string;
      status: string;
      identity_source: string;
      password_hash: string | null;
      email_verified_at: Date | null;
      identity_provider_id: string | null;
      created_by: string | null;
    }>(
      tenant,
      `select id, status, identity_source, password_hash, email_verified_at, identity_provider_id,
              created_by
         from identity_account where identifier_normalized = $1`,
      [email.toLowerCase()],
    )
  )[0];

beforeAll(async () => {
  outbox = await mkdtemp(join(tmpdir(), 'identity-invite-outbox-'));
  variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-invite-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    IDENTITY_OIDC_PROVIDER: 'enabled',
    IDENTITY_OIDC_CLIENTS: `${CLIENT}|${org.key}|https://school.example.test/callback;${OTHER_CLIENT}|${other.key}|https://other.example.test/callback;${SIGN_IN_ONLY}|${third.key}|https://third.example.test/callback`,
    IDENTITY_OIDC_CLIENT_SECRETS: `${CLIENT}=${SECRET},${OTHER_CLIENT}=${OTHER_SECRET},${SIGN_IN_ONLY}=${SIGN_IN_ONLY_SECRET}`,
    IDENTITY_OIDC_ACCOUNT_INVITES: 'enabled',
    IDENTITY_OIDC_INVITE_CLIENTS: `${CLIENT},${OTHER_CLIENT}`,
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
  const owner = await ownerPool.connect();
  await createOrganisation(owner, org.key, org.id);
  await createOrganisation(owner, other.key, other.id);
  await createOrganisation(owner, third.key, third.id);
  owner.release();

  // A company sign-in connection in each organisation, one domain each.
  for (const [tenant, domain] of [
    [org.id, COMPANY_DOMAIN],
    [other.id, ELSEWHERE_DOMAIN],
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
  process.env = saved;
});

describe('inviting a new member', () => {
  it('makes an account that cannot sign in, and emails a link that sets the password', async () => {
    const email = `Teacher-${run}@example.test`;
    const response = await invite(email);
    expect(response.status).toBe(201);
    const body = (await response.json()) as { result: string; sub: string };
    expect(body.result).toBe('invited');

    const row = await account(email);
    expect(row?.id).toBe(body.sub);
    expect(row?.identity_source).toBe('local');
    expect(row?.status).toBe('active');
    expect(row?.email_verified_at).toBeNull();
    expect(row?.created_by).toBe(`oidc-client:${CLIENT}`);

    // Nobody knows the password it was made with.
    expect((await signIn(email, '')).ok).toBe(false);

    const mails = await mailsTo(email);
    expect(mails).toHaveLength(1);
    expect(mails[0]!.subject).toMatch(/invited/i);
    expect(mails[0]!.body).toMatch(/within 3 days/);
    const link = linkIn(mails[0]!.body);
    expect(link.searchParams.get('org')).toBe(org.key);

    const done = await fetch(`${base}/api/auth/password/reset`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
        origin: ISSUER,
      },
      body: JSON.stringify({
        organisation: org.key,
        token: link.searchParams.get('token'),
        password: NEW_PASSWORD,
      }),
    });
    expect(done.status).toBe(200);
    expect((await signIn(email, NEW_PASSWORD)).ok).toBe(true);
    expect((await account(email))?.email_verified_at).not.toBeNull();

    // Once the person has set their password, inviting again changes and sends nothing.
    await windowPassed(email);
    const again = await invite(email.toLowerCase());
    expect(again.status).toBe(200);
    expect(await again.json()).toEqual({ result: 'exists' });
    expect(await mailsTo(email)).toHaveLength(1);
    expect((await signIn(email, NEW_PASSWORD)).ok).toBe(true);
  });

  it('sends the invitation again while it has not been used, revoking the first link', async () => {
    const email = `waiting-${run}@example.test`;
    const first = (await (await invite(email)).json()) as { sub: string };
    const soon = await invite(email);
    expect(soon.status).toBe(429);
    await windowPassed(email);
    const second = await invite(email);
    expect(second.status).toBe(200);
    expect(await second.json()).toEqual({ result: 'reinvited', sub: first.sub });
    const mails = await mailsTo(email);
    expect(mails).toHaveLength(2);
    const links = mails.map((mail) => linkIn(mail.body).searchParams.get('token'));
    const states = await Promise.all(
      links.map(
        async (token) =>
          (await security.recovery.inspect({ organisation: org.key, token: token! })) as string,
      ),
    );
    expect(states.filter((state) => state === 'valid')).toHaveLength(1);
  });

  it('reports a disabled account and sends nothing', async () => {
    const email = `disabled-${run}@example.test`;
    const { sub } = (await (await invite(email)).json()) as { sub: string };
    await asOwner(org.id, `update identity_account set status = 'disabled' where id = $1`, [sub]);
    await windowPassed(email);
    const response = await invite(email);
    expect(await response.json()).toEqual({ result: 'disabled' });
    expect(sub).toEqual(expect.any(String));
    expect(await mailsTo(email)).toHaveLength(1);
  });

  it('never changes an account somebody already signs in with', async () => {
    const email = `existing-${run}@example.test`;
    const password = `Existing-password-${randomUUID()}`;
    const encoded = await defaultPasswordHasher.hash(password);
    const id = randomUUID() as UserId;
    await asOwner(
      org.id,
      `insert into identity_account
         (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
          password_updated_at, status, token_version, mfa_enrolled, must_change_password,
          identity_source, email_verified_at, created_at, updated_at, version)
       values ($1, $2, $3, $3, $4, $5, now(), 'active', 1, false, false, 'local', now(), now(),
               now(), 1)`,
      [id, org.id, email, encoded, encoded.split('$')[1] ?? 'unknown'],
    );
    const response = await invite(email);
    expect(await response.json()).toEqual({ result: 'exists' });
    expect(id).toEqual(expect.any(String));
    expect(await mailsTo(email)).toHaveLength(0);
    expect((await signIn(email, password)).ok).toBe(true);
    // No link, but they are told the product was added, with its own address and no token.
    const notices = await noticesTo(email);
    expect(notices).toHaveLength(1);
    expect(notices[0]!.subject).toBe('You now have Munaxa School');
    expect(notices[0]!.body).toContain('Open Munaxa School: https://school.example.test/');
    expect(notices[0]!.body).not.toMatch(/token=/);
    // Asked again in the same window (another product's invitation took it), still told once.
    expect((await invite(email)).status).toBe(429);
    expect(await noticesTo(email)).toHaveLength(1);
  });
});

describe('accounts an invitation did not make', () => {
  it('never sends a link to an operator-made account, even one whose address is unchecked', async () => {
    const email = `operator-made-${run}@example.test`;
    const encoded = await defaultPasswordHasher.hash(`Operator-set-${randomUUID()}`);
    await asOwner(
      org.id,
      `insert into identity_account
         (id, tenant_id, identifier, identifier_normalized, password_hash, password_algorithm,
          password_updated_at, status, token_version, mfa_enrolled, must_change_password,
          identity_source, created_by, created_at, updated_at, version)
       values ($1, $2, $3, $3, $4, $5, now(), 'active', 1, false, false, 'local',
               'operator:TEST-1', now(), now(), 1)`,
      [randomUUID(), org.id, email, encoded, encoded.split('$')[1] ?? 'unknown'],
    );
    const response = await invite(email);
    expect(await response.json()).toEqual({ result: 'exists' });
    expect(await mailsTo(email)).toHaveLength(0);
  });
});

describe('company sign-in', () => {
  it('makes a password-less account on the organisation’s own connection, and sends no email', async () => {
    const email = `staff-${run}@${COMPANY_DOMAIN}`;
    const response = await invite(email);
    expect(response.status).toBe(201);
    const body = (await response.json()) as { result: string; sub: string };
    expect(body.result).toBe('company-sign-in');
    const row = await account(email);
    expect(row?.identity_source).toBe('federated');
    expect(row?.password_hash).toBeNull();
    expect(row?.identity_provider_id).not.toBeNull();
    expect(await mailsTo(email)).toHaveLength(0);

    await windowPassed(email);
    const again = await invite(email);
    expect(await again.json()).toEqual({ result: 'company-sign-in' });
  });

  it('refuses an address on a domain another organisation signs in with', async () => {
    const email = `someone-${run}@${ELSEWHERE_DOMAIN}`;
    const response = await invite(email);
    expect(response.status).toBe(409);
    expect(await account(email)).toBeUndefined();
    expect(await account(email, other.id)).toBeUndefined();
  });
});

describe('who may invite', () => {
  it('creates only in the client’s own organisation', async () => {
    const email = `cross-${run}@example.test`;
    const response = await invite(email, { id: OTHER_CLIENT, secret: OTHER_SECRET });
    expect(response.status).toBe(201);
    expect(await account(email, other.id)).toBeDefined();
    expect(await account(email, org.id)).toBeUndefined();
    const mails = await mailsTo(email);
    expect(linkIn(mails[0]!.body).searchParams.get('org')).toBe(other.key);
  });

  it('refuses a wrong secret, an unknown client and no credentials, and creates nothing', async () => {
    const email = `refused-${run}@example.test`;
    expect((await invite(email, { id: CLIENT, secret: OTHER_SECRET })).status).toBe(401);
    expect((await invite(email, { id: 'nobody', secret: SECRET })).status).toBe(401);
    const bare = await fetch(`${base}/api/auth/oidc/accounts`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email }),
    });
    expect(bare.status).toBe(401);
    expect(await account(email)).toBeUndefined();
  });

  it('refuses a client that is not allowed to invite, and creates nothing', async () => {
    const email = `not-allowed-${run}@example.test`;
    const response = await invite(email, { id: SIGN_IN_ONLY, secret: SIGN_IN_ONLY_SECRET });
    expect(response.status).toBe(403);
    expect(await account(email, third.id)).toBeUndefined();
  });

  it('refuses something that is not an email address', async () => {
    for (const email of [
      '',
      'no-at-sign',
      'two@@example.test',
      'a@b',
      42,
      `${'x'.repeat(300)}@a.test`,
    ]) {
      const response = await invite(email);
      expect(response.status).toBe(400);
    }
  });
});
