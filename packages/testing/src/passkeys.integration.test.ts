import { generateKeyPairSync, randomUUID } from 'node:crypto';

import { defaultPasswordHasher } from '@munaxa/crypto';
import type { TenantId, UserId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { SoftwareAuthenticator as Authenticator } from './passkey-authenticator.js';
import { loadEnvironment } from '../../config/src/index.js';
import { AuthController } from '../../../apps/api/src/auth/auth.controller.js';
import { AuthService } from '../../../apps/api/src/auth/auth.service.js';
import { PrismaService } from '../../../apps/api/src/persistence/prisma.service.js';
import { buildSecurityStack, type SecurityStack } from '../../../apps/api/src/platform/security.js';
import { PasskeyStore } from '../../../apps/api/src/passkeys/passkey-store.js';
import { PasskeyService } from '../../../apps/api/src/passkeys/passkey.service.js';
import { PasskeysController } from '../../../apps/api/src/passkeys/passkeys.controller.js';
import { SignInRules } from '../../../apps/api/src/passkeys/sign-in-rules.js';

/**
 * Passkeys end to end (ADR-0018), with a software authenticator: the real WebAuthn checks
 * (@simplewebauthn/server), the real stack (PostgreSQL as `identity_app`, Redis, ES256), driven
 * through the controllers with a recording response, as `mfa-http.integration.test.ts` does.
 */

const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/605.1.15';
const ORIGIN = 'http://localhost:4001';
const RP_ID = 'localhost';
const org = { key: `passkeys-${randomUUID().slice(0, 8)}`, id: randomUUID() as TenantId };

const environment = loadEnvironment({
  NODE_ENV: 'test',
  IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
  DATABASE_URL: APPLICATION_URL,
  IDENTITY_BASE_URL: ORIGIN,
  IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
  IDENTITY_SIGNING_KID: 'identity-test-2026-12',
  IDENTITY_SIGNING_PRIVATE_KEY: signingKey.privateKey,
  CSRF_TRUSTED_ORIGINS: 'http://localhost:3001',
  REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
  IDENTITY_PASSKEYS: 'enabled',
  // Work's own host serves Identity's sign-in pages too (the edge routes /api/auth/* there).
  IDENTITY_PASSKEY_WEB_ORIGINS: 'http://localhost:3001',
});

class SoftwareAuthenticator extends Authenticator {
  public constructor() {
    super(RP_ID, ORIGIN);
  }
}

const logger = { error: () => {}, warn: () => {}, info: () => {}, debug: () => {} } as never;

// -------------------------------------------------------------------------------------------------

interface Recorded {
  status: number;
  headers: Record<string, unknown>;
  body: unknown;
  redirect?: string;
  cookies: string[];
}

const response = () => {
  const recorded: Recorded = { status: 200, headers: {}, body: undefined, cookies: [] };
  const res = {
    headersSent: false,
    status(code: number) {
      recorded.status = code;
      return res;
    },
    setHeader(name: string, value: unknown) {
      recorded.headers[name.toLowerCase()] = value;
      if (name.toLowerCase() === 'set-cookie') {
        recorded.cookies = [...recorded.cookies, ...(value as string[])];
      }
      return res;
    },
    getHeader(name: string) {
      return recorded.headers[name.toLowerCase()];
    },
    json(body: unknown) {
      recorded.body = body;
      return res;
    },
    type() {
      return res;
    },
    send(body: unknown) {
      recorded.body = body;
      return res;
    },
    redirect(status: number, to: string) {
      recorded.status = status;
      recorded.redirect = to;
    },
  };
  return { res: res as never, recorded };
};

const request = (cookies: Record<string, string> = {}, body: Record<string, unknown> = {}) =>
  ({
    cookies,
    body,
    headers: { 'user-agent': UA, 'content-type': 'application/json', host: 'localhost:4001' },
    ip: '198.51.100.9',
  }) as never;

const cookieValue = (recorded: Recorded, name: string): string | undefined => {
  const line = [...recorded.cookies].reverse().find((c) => c.startsWith(`${name}=`));
  return line === undefined
    ? undefined
    : decodeURIComponent(line.split(';')[0]!.slice(name.length + 1));
};

const SESSION = '__Host-mx_session';
const PASSKEY_COOKIE = '__Host-mx_passkey';

let prisma: PrismaService;
let security: SecurityStack;
let ownerPool: pg.Pool;
let owner: pg.PoolClient;
let rules: SignInRules;
let passkeys: PasskeyService;
let authController: AuthController;
let pageController: PasskeysController;

const people = {
  admin: { id: randomUUID() as UserId, email: `${randomUUID().slice(0, 8)}@passkeys.test` },
  employee: { id: randomUUID() as UserId, email: `${randomUUID().slice(0, 8)}@passkeys.test` },
  other: { id: randomUUID() as UserId, email: `${randomUUID().slice(0, 8)}@passkeys.test` },
};

beforeAll(async () => {
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  owner = await ownerPool.connect();
  await createOrganisation(owner, org.key, org.id);
  const hash = await defaultPasswordHasher.hash(PASSWORD);
  await owner.query('begin');
  await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
  for (const person of Object.values(people)) {
    await owner.query(
      `insert into identity_account
         (id, tenant_id, identifier, identifier_normalized, password_hash, status, token_version,
          mfa_enrolled, must_change_password, identity_source, created_at, updated_at, version)
       values ($1, $2, $3, $3, $4, 'active', 1, false, false, 'local', now(), now(), 1)`,
      [person.id, org.id, person.email, hash],
    );
  }
  await owner.query('commit');

  prisma = new PrismaService({ DATABASE_URL: APPLICATION_URL } as never);
  await prisma.$connect();
  security = await buildSecurityStack(environment, prisma);
  const store = new PasskeyStore(prisma);
  rules = new SignInRules(security, prisma, store);
  const auth = new AuthService(security, environment, prisma, rules);
  passkeys = new PasskeyService(security, environment, logger, prisma, store, rules, auth);
  authController = new AuthController(auth, logger, passkeys);
  pageController = new PasskeysController(passkeys, security, logger, environment);
});

afterAll(async () => {
  await security?.close();
  await prisma?.$disconnect();
  owner?.release();
  await ownerPool?.end();
});

const passwordSignIn = async (email: string) => {
  const signIn = response();
  await authController.login(
    { identifier: email, password: PASSWORD, organisation: org.key },
    request(),
    signIn.res,
  );
  return signIn.recorded;
};

/** Add a passkey on a fresh password session, as the Passkeys page's button does. */
const addPasskey = async (session: string, authenticator: SoftwareAuthenticator) => {
  const options = response();
  await pageController.registrationOptions(request({ [SESSION]: session }), options.res);
  expect(options.recorded.status).toBe(200);
  const started = options.recorded.body as {
    handle: string;
    options: { challenge: string; user: { id: string }; rp: { id: string } };
  };
  expect(started.options.rp.id).toBe(RP_ID);
  const added = response();
  await pageController.register(
    { handle: started.handle, credential: authenticator.create(started.options) },
    request({ [SESSION]: session }),
    added.res,
  );
  return added.recorded;
};

const passkeySignIn = async (authenticator: SoftwareAuthenticator, origin?: string) => {
  const options = response();
  await authController.passkeyOptions(options.res);
  expect(options.recorded.status).toBe(200);
  const handle = cookieValue(options.recorded, PASSKEY_COOKIE)!;
  const challenge = (options.recorded.body as { options: { challenge: string } }).options.challenge;
  const credential = authenticator.get(challenge, origin);
  const signIn = response();
  await authController.passkey(
    { credential: JSON.stringify(credential), organisation: org.key },
    request({ [PASSKEY_COOKIE]: handle }),
    signIn.res,
  );
  return { recorded: signIn.recorded, handle, credential };
};

describe('passkeys', () => {
  const phone = new SoftwareAuthenticator();

  it('adds a passkey from a fresh password session and lists it', async () => {
    const signedIn = await passwordSignIn(people.employee.email);
    expect(signedIn.status).toBe(200);
    const session = cookieValue(signedIn, SESSION)!;
    expect(await passkeys.shouldOffer(org.id, people.employee.id)).toBe(true);

    const added = await addPasskey(session, phone);
    expect(added.status).toBe(200);
    expect(added.body).toMatchObject({ ok: true, name: 'iPhone or iPad' });
    const held = await passkeys.list({ tenantId: org.id, userId: people.employee.id });
    expect(held).toHaveLength(1);
    expect(held[0]!.deviceType).toBe('multiDevice');
    expect(await passkeys.shouldOffer(org.id, people.employee.id)).toBe(false);
  });

  it('refuses the same passkey twice', async () => {
    const session = cookieValue(await passwordSignIn(people.employee.email), SESSION)!;
    const again = await addPasskey(session, phone);
    expect(again.status).toBe(409);
    expect(again.body).toEqual({ code: 'PASSKEY_DUPLICATE' });
  });

  it('signs in with the passkey alone, as two-step, and records its use', async () => {
    const { recorded } = await passkeySignIn(phone);
    expect(recorded.status).toBe(200);
    const session = cookieValue(recorded, SESSION)!;
    expect(session).toBeDefined();
    const claims = security.tokens.verifyAccessToken(session);
    expect(claims.sub).toBe(people.employee.id);
    const validation = await security.sessions.validate(org.id, claims.sid!, {
      tokenVersion: claims.ver,
    });
    expect(validation.valid && validation.session.mfaSatisfied).toBe(true);
    expect(validation.valid && validation.session.authMethods).toContain('passkey');
    const held = await passkeys.list({ tenantId: org.id, userId: people.employee.id });
    expect(held[0]!.lastUsedAt).not.toBeNull();
  });

  it('spends each challenge once: a replayed answer is refused', async () => {
    const first = await passkeySignIn(phone);
    expect(first.recorded.status).toBe(200);
    const replay = response();
    await authController.passkey(
      { credential: JSON.stringify(first.credential), organisation: org.key },
      request({ [PASSKEY_COOKIE]: first.handle }),
      replay.res,
    );
    expect(replay.recorded.status).toBe(401);
    expect(replay.recorded.body).toEqual({ code: 'AUTH_PASSKEY_REFUSED' });
  });

  it('refuses an answer made for another site', async () => {
    const { recorded } = await passkeySignIn(phone, 'https://evil.example');
    expect(recorded.status).toBe(401);
    expect(cookieValue(recorded, SESSION)).toBeUndefined();
  });

  it('accepts the same passkey on a related origin (Work host serving the sign-in page)', async () => {
    const { recorded } = await passkeySignIn(phone, 'http://localhost:3001');
    expect(recorded.status).toBe(200);
    expect(passkeys.relatedOrigins()).toEqual(['http://localhost:3001']);
  });

  it('refuses a passkey nobody registered, alike', async () => {
    const { recorded } = await passkeySignIn(new SoftwareAuthenticator());
    expect(recorded.status).toBe(401);
    expect(recorded.body).toEqual({ code: 'AUTH_PASSKEY_REFUSED' });
  });

  it('keeps passwords for everyone by default', async () => {
    expect(await rules.rule(org.id)).toBe('everyone');
    expect((await passwordSignIn(people.employee.email)).status).toBe(200);
  });

  it('with "everyone with a passkey": refuses the right password of a passkey holder only', async () => {
    await rules.setRule(org.id, 'passkey-holders', 'test');
    const refused = await passwordSignIn(people.employee.email);
    expect(refused.status).toBe(401);
    expect(refused.body).toMatchObject({ code: 'AUTH_PASSKEY_REQUIRED' });
    expect(cookieValue(refused, SESSION)).toBeUndefined();
    // Somebody with no passkey is never locked out.
    expect((await passwordSignIn(people.other.email)).status).toBe(200);
    // The passkey still signs in.
    expect((await passkeySignIn(phone)).recorded.status).toBe(200);
  });

  it('does not let the last passkey be removed while the organisation asks for one', async () => {
    const session = cookieValue((await passkeySignIn(phone)).recorded, SESSION)!;
    const [held] = await passkeys.list({ tenantId: org.id, userId: people.employee.id });
    const removed = response();
    await pageController.remove(
      { id: held!.id, lang: 'en' },
      request({ [SESSION]: session }),
      removed.res,
    );
    expect(removed.recorded.status).toBe(303);
    expect(removed.recorded.redirect).toContain('error=last-required');
    expect(await passkeys.list({ tenantId: org.id, userId: people.employee.id })).toHaveLength(1);
  });

  it('lets the password sign in once inside a setup code window (lost phone)', async () => {
    await rules.openSetupGrace({ tenantId: org.id, userId: people.employee.id });
    expect((await passwordSignIn(people.employee.email)).status).toBe(200);
    await rules.closeSetupGrace({ tenantId: org.id, userId: people.employee.id });
    expect((await passwordSignIn(people.employee.email)).status).toBe(401);
  });

  it('with "admins and HR": employees keep their password, HR with a passkey does not', async () => {
    await rules.setRule(org.id, 'admins-and-hr', 'test');
    expect((await passwordSignIn(people.employee.email)).status).toBe(200);

    const role = randomUUID();
    await owner.query('begin');
    await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
    await owner.query(
      `insert into identity_role (id, tenant_id, key, name, permissions, inherits, system, created_at, updated_at)
       values ($1, $2, 'work-hr-officer', 'HR officer', '{}', '{}', true, now(), now())`,
      [role, org.id],
    );
    await owner.query(
      `insert into identity_role_assignment (tenant_id, account_id, role_id, scope, assigned_at)
       values ($1, $2, $3, '', now())`,
      [org.id, people.admin.id, role],
    );
    await owner.query('commit');

    // HR without a passkey yet: the password still works (nobody is locked out).
    const first = await passwordSignIn(people.admin.email);
    expect(first.status).toBe(200);
    const hrPhone = new SoftwareAuthenticator();
    expect((await addPasskey(cookieValue(first, SESSION)!, hrPhone)).status).toBe(200);

    const refused = await passwordSignIn(people.admin.email);
    expect(refused.status).toBe(401);
    expect(refused.body).toMatchObject({ code: 'AUTH_PASSKEY_REQUIRED' });
    const { recorded } = await passkeySignIn(hrPhone);
    expect(recorded.status).toBe(200);
  });

  it('removes a passkey after a recent sign-in, once nothing asks for it', async () => {
    await rules.setRule(org.id, 'everyone', 'test');
    const session = cookieValue((await passkeySignIn(phone)).recorded, SESSION)!;
    const [held] = await passkeys.list({ tenantId: org.id, userId: people.employee.id });
    const removed = response();
    await pageController.remove(
      { id: held!.id, lang: 'en' },
      request({ [SESSION]: session }),
      removed.res,
    );
    expect(removed.recorded.redirect).toContain('notice=removed');
    expect(await passkeys.list({ tenantId: org.id, userId: people.employee.id })).toHaveLength(0);
    // And it no longer signs in.
    expect((await passkeySignIn(phone)).recorded.status).toBe(401);
  });

  it('adds and removes passkeys on the web only on Identity’s own host (review L-4)', async () => {
    const session = cookieValue(await passwordSignIn(people.other.email), SESSION)!;
    const options = response();
    await pageController.registrationOptions(
      {
        ...(request({ [SESSION]: session }) as object),
        headers: { host: 'localhost:3001' },
      } as never,
      options.res,
    );
    expect([options.recorded.status, options.recorded.body]).toEqual([
      403,
      { code: 'PASSKEY_WRONG_HOST' },
    ]);
    const page = response();
    await pageController.page(
      'en',
      undefined,
      'work',
      undefined,
      undefined,
      {
        ...(request({ [SESSION]: session }) as object),
        headers: { host: 'localhost:3001' },
      } as never,
      page.res,
    );
    expect(page.recorded.status).toBe(303);
    expect(page.recorded.redirect).toMatch(/^http:\/\/localhost:4001\/api\/auth\/passkeys\?/);
  });

  it('refuses to add a passkey on a session that did not sign in recently', async () => {
    const signedIn = await passwordSignIn(people.other.email);
    const session = cookieValue(signedIn, SESSION)!;
    const claims = security.tokens.verifyAccessToken(session);
    const validation = await security.sessions.validate(org.id, claims.sid!, {
      tokenVersion: claims.ver,
    });
    if (!validation.valid) throw new Error('expected a session');
    // Ten minutes later, with no confirmation since.
    expect(
      await security.reauthentication.isRecent(
        org.id,
        claims.sid!,
        validation.session.createdAt - 10 * 60_000,
      ),
    ).toBe(false);
    expect(
      await passkeys.mayChange(
        { tenantId: org.id, userId: people.other.id, sessionId: claims.sid! },
        validation.session.createdAt - 10 * 60_000,
      ),
    ).toBe(false);
  });

  it('refuses an answer without user verification, and a counter that went backwards', async () => {
    const session = cookieValue(await passwordSignIn(people.other.email), SESSION)!;
    const counting = new SoftwareAuthenticator();
    expect((await addPasskey(session, counting)).status).toBe(200);

    const options = response();
    await authController.passkeyOptions(options.res);
    const handle = cookieValue(options.recorded, PASSKEY_COOKIE)!;
    const challenge = (options.recorded.body as { options: { challenge: string } }).options
      .challenge;
    const unverified = counting.get(challenge, undefined, { verified: false });
    const signIn = response();
    await authController.passkey(
      { credential: JSON.stringify(unverified), organisation: org.key },
      request({ [PASSKEY_COOKIE]: handle }),
      signIn.res,
    );
    expect(signIn.recorded.status).toBe(401);

    counting.counter = 5;
    expect((await passkeySignIn(counting)).recorded.status).toBe(200);
    counting.counter = 3;
    expect((await passkeySignIn(counting)).recorded.status).toBe(401);
  });

  it('ends the other sessions when a passkey is removed (review L-2)', async () => {
    const older = cookieValue(await passwordSignIn(people.other.email), SESSION)!;
    const current = cookieValue(await passwordSignIn(people.other.email), SESSION)!;
    const [held] = await passkeys.list({ tenantId: org.id, userId: people.other.id });
    const removed = response();
    await pageController.remove(
      { id: held!.id, lang: 'en' },
      request({ [SESSION]: current }),
      removed.res,
    );
    expect(removed.recorded.redirect).toContain('notice=removed');
    const check = async (token: string) => {
      const claims = security.tokens.verifyAccessToken(token);
      return (await security.sessions.validate(org.id, claims.sid!, { tokenVersion: claims.ver }))
        .valid;
    };
    expect(await check(older)).toBe(false);
    expect(await check(current)).toBe(true);
  });

  it('lets only the setup code’s own reset token set a password for a covered person (review L-1)', async () => {
    await rules.setRule(org.id, 'passkey-holders', 'test');
    const session = cookieValue(await passwordSignIn(people.other.email), SESSION)!;
    expect((await addPasskey(session, new SoftwareAuthenticator())).status).toBe(200);
    const home = { tenantId: org.id, userId: people.other.id };
    await rules.openSetupGrace(home, 'setup-code-reset-token');
    expect(await rules.setupGraceToken(home, 'setup-code-reset-token')).toBe(true);
    expect(await rules.setupGraceToken(home, 'emailed-link-token')).toBe(false);
    await rules.closeSetupGrace(home);
    await rules.setRule(org.id, 'everyone', 'test');
  });

  it('removes every passkey at a reset by emailed link, and none at a setup code’s (owner, 14 Dec)', async () => {
    const session = cookieValue(await passwordSignIn(people.other.email), SESSION)!;
    expect((await addPasskey(session, new SoftwareAuthenticator())).status).toBe(200);
    const who = { tenantId: org.id, userId: people.other.id };
    const held = (await passkeys.list(who)).length;
    expect(held).toBeGreaterThan(0);

    // A setup code's reset token: kept, it is how a new phone gets a passkey.
    await rules.markSetupToken('setup-code-reset-token-2');
    expect(
      await passkeys.afterPasswordReset(
        org.id,
        people.other.id,
        'setup-code-reset-token-2',
        randomUUID(),
      ),
    ).toBe(0);
    expect(await passkeys.list(who)).toHaveLength(held);

    // An emailed link's token: all of them go.
    expect(
      await passkeys.afterPasswordReset(
        org.id,
        people.other.id,
        'emailed-link-token-2',
        randomUUID(),
      ),
    ).toBe(held);
    expect(await passkeys.list(who)).toHaveLength(0);
  });

  it('serves the Android statement only when an app is configured', () => {
    expect(passkeys.assetLinks()).toEqual([]);
  });
});
