import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, readdir } from 'node:fs/promises';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { totpCode } from '@munaxa/auth';
import { defaultPasswordHasher } from '@munaxa/crypto';
import type { UserId, TenantId } from '@munaxa/types';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { APPLICATION_URL, OWNER_URL, createOrganisation } from './index.js';
import { loadEnvironment } from '../../config/src/index.js';
import type { createApplication as CreateApplication } from '../../../apps/api/src/application.js';
import type { PasswordRecovery as PasswordRecoveryType } from '../../../apps/api/src/password/password-recovery.js';
import type { SecurityStack } from '../../../apps/api/src/platform/security.js';

/**
 * Two-step settings and a forgotten password on Munaxa's own app screens (ADR-0014), over real
 * HTTP: two-step is the person's choice and they turn it on and off from the app's own session;
 * a browser session's token is refused; a reset code from the email becomes a reset token once.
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
const { SECURITY_STACK } = load<{ SECURITY_STACK: symbol }>('tokens.js');

const signingKey = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
}).privateKey;
const run = randomUUID().slice(0, 8);
const org = { key: `native-account-${run}`, id: randomUUID() as TenantId };
const ISSUER = 'http://localhost:4001';
const PASSWORD = `Correct-Horse-${randomUUID()}`;
const CLIENT = 'work-mobile';
const OTHER_CLIENT = 'school-mobile';
const REDIRECT = 'https://work.example.test/app/signed-in';
const UA = 'MunaxaWork/1.0 (Android 15)';

let saved: NodeJS.ProcessEnv;
let app: Awaited<ReturnType<typeof createApplication>>;
let base = '';
let security: SecurityStack;
let ownerPool: pg.Pool;
let outbox = '';

const asOwner = async (sql: string, values: unknown[] = []): Promise<void> => {
  const owner = await ownerPool.connect();
  try {
    await owner.query('begin');
    await owner.query('select set_config($1, $2, true)', ['identity.tenant_id', org.id]);
    await owner.query(sql, values);
    await owner.query('commit');
  } finally {
    owner.release();
  }
};

const person = async (): Promise<{ id: UserId; email: string }> => {
  const id = randomUUID() as UserId;
  const email = `a-${randomUUID().slice(0, 10)}@example.test`;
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

const steadyNow = async (): Promise<number> => {
  for (;;) {
    const into = (Date.now() / 1_000) % 30;
    if (into > 1 && into < 27) return Date.now();
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
};

interface Answer {
  status: number;
  body: Record<string, unknown>;
  headers: Headers;
}

const call = async (
  method: 'GET' | 'POST',
  path: string,
  body?: Record<string, unknown>,
  access?: string,
  contentType = 'application/json',
): Promise<Answer> => {
  const response = await fetch(`${base}/api/auth/native/${path}`, {
    method,
    headers: {
      'user-agent': UA,
      ...(body === undefined ? {} : { 'content-type': contentType }),
      ...(access === undefined ? {} : { authorization: `Bearer ${access}` }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return {
    status: response.status,
    body: (await response.json()) as Record<string, unknown>,
    headers: response.headers,
  };
};

/** Signed in on the app's own form; the app's access token. */
const signIn = async (email: string, password = PASSWORD, client = CLIENT): Promise<Answer> =>
  call('POST', 'password', {
    client_id: client,
    identifier: email,
    password,
    organization: org.key,
  });

const appToken = async (email: string, client = CLIENT): Promise<string> => {
  const answer = await signIn(email, PASSWORD, client);
  expect(answer.status).toBe(200);
  return (answer.body as { access_token: string }).access_token;
};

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

const codeIn = (mail: Mail): string => {
  const match = /(\d{4}) (\d{4})/.exec(mail.body);
  if (match === null) throw new Error('no code in the message');
  return `${match[1]}${match[2]}`;
};

beforeAll(async () => {
  outbox = await mkdtemp(join(tmpdir(), 'identity-native-account-outbox-'));
  const variables = {
    NODE_ENV: 'test',
    IDENTITY_SIGNING_SECRET: `test-only-pepper-${randomUUID()}`,
    DATABASE_URL: APPLICATION_URL,
    IDENTITY_BASE_URL: ISSUER,
    IDENTITY_AUTH_AUDIENCE: 'munaxa-work',
    IDENTITY_SIGNING_KID: 'identity-native-account-test',
    IDENTITY_SIGNING_PRIVATE_KEY: signingKey,
    CSRF_TRUSTED_ORIGINS: `http://localhost:3001,${ISSUER}`,
    REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://localhost:6379',
    IDENTITY_NATIVE_SIGN_IN: 'enabled',
    IDENTITY_NATIVE_CLIENTS: `${CLIENT}|${REDIRECT};${OTHER_CLIENT}|https://school.example.test/app/signed-in`,
    MFA_ENCRYPTION_KEYS: `mfa-test=${randomBytes(32).toString('base64url')}`,
    MFA_ENCRYPTION_PRIMARY_KID: 'mfa-test',
    IDENTITY_PASSWORD_RESET: 'enabled',
    IDENTITY_EMAIL_TRANSPORT: 'outbox',
    IDENTITY_EMAIL_FROM: 'no-reply@example.test',
    IDENTITY_EMAIL_OUTBOX_DIR: outbox,
    IDENTITY_PASSWORD_RESET_URL: `${ISSUER}/api/auth/password/reset`,
    IDENTITY_DEFAULT_ORGANISATION: org.key,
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
  owner.release();
  app = await createApplication(loadEnvironment(variables), { quiet: true });
  await app.listen(0, '127.0.0.1');
  base = `http://127.0.0.1:${String((app.getHttpServer().address() as AddressInfo).port)}`;
  security = app.get<SecurityStack>(SECURITY_STACK);
});

afterAll(async () => {
  await app?.close();
  await ownerPool?.end();
  for (const key of Object.keys(process.env)) {
    if (!(key in saved)) Reflect.deleteProperty(process.env, key);
  }
  Object.assign(process.env, saved);
});

const recovery = (): PasswordRecoveryType => security.recovery;

describe('two-step sign-in is the person’s choice, from the app (ADR-0014)', () => {
  it('is off by default and turns on from the app: secret, first code, recovery codes', async () => {
    const who = await person();
    const access = await appToken(who.email);

    const before = await call('GET', `account/two-step?client_id=${CLIENT}`, undefined, access);
    expect(before.status).toBe(200);
    expect(before.headers.get('cache-control')).toBe('no-store');
    expect(before.body).toMatchObject({
      available: true,
      enabled: false,
      required: false,
      has_password: true,
      // Signed in a moment ago: inside the step-up window.
      confirmed: true,
    });

    const setup = await call('POST', 'account/two-step/setup', { client_id: CLIENT }, access);
    expect(setup.status).toBe(200);
    const secret = (setup.body as { secret: string }).secret;
    expect((setup.body as { uri: string }).uri).toMatch(/^otpauth:\/\/totp\//);

    const wrong = await call(
      'POST',
      'account/two-step/confirm',
      { client_id: CLIENT, code: '000000' },
      access,
    );
    expect(wrong).toMatchObject({ status: 400, body: { error: 'invalid_code' } });

    const confirmed = await call(
      'POST',
      'account/two-step/confirm',
      { client_id: CLIENT, code: totpCode(secret, await steadyNow()) },
      access,
    );
    expect(confirmed.status).toBe(200);
    expect((confirmed.body as { recovery_codes: string[] }).recovery_codes).toHaveLength(10);

    const after = await call('GET', `account/two-step?client_id=${CLIENT}`, undefined, access);
    expect(after.body).toMatchObject({ enabled: true, recovery_codes_left: 10 });

    // The next sign-in asks for the code, on the app's own screen.
    const next = await signIn(who.email);
    expect(next.body).toMatchObject({ next: 'two_step' });
  });

  it('turns off from the app with a confirmation, and refuses a wrong password', async () => {
    const who = await person();
    const access = await appToken(who.email);
    const setup = await call('POST', 'account/two-step/setup', { client_id: CLIENT }, access);
    const secret = (setup.body as { secret: string }).secret;
    await call(
      'POST',
      'account/two-step/confirm',
      { client_id: CLIENT, code: totpCode(secret, await steadyNow()) },
      access,
    );
    // Still inside the step-up window of the sign-in, which used both factors.
    const unconfirmed = await call('POST', 'account/two-step/off', { client_id: CLIENT }, access);
    expect(unconfirmed.status).toBe(200);

    const again = await call('GET', `account/two-step?client_id=${CLIENT}`, undefined, access);
    expect(again.body).toMatchObject({ enabled: false });

    const bad = await call(
      'POST',
      'account/confirm',
      { client_id: CLIENT, password: `${PASSWORD}-not` },
      access,
    );
    expect(bad).toMatchObject({ status: 400, body: { error: 'invalid_credentials' } });
    const good = await call(
      'POST',
      'account/confirm',
      { client_id: CLIENT, password: PASSWORD },
      access,
    );
    expect(good).toMatchObject({ status: 200, body: { ok: true } });
  });

  it('refuses a token without a session of this app: another app, none at all, a cookie', async () => {
    const who = await person();
    const access = await appToken(who.email);
    const other = await call(
      'GET',
      `account/two-step?client_id=${OTHER_CLIENT}`,
      undefined,
      access,
    );
    expect(other).toMatchObject({ status: 401, body: { error: 'invalid_token' } });
    expect(other.headers.get('www-authenticate')).toBe('Bearer');
    const none = await call('GET', `account/two-step?client_id=${CLIENT}`);
    expect(none.status).toBe(401);
    const unknown = await call('GET', 'account/two-step?client_id=nope', undefined, access);
    expect(unknown).toMatchObject({ status: 401, body: { error: 'invalid_client' } });
    // A browser's session cookie is never read here.
    const cookie = await fetch(`${base}/api/auth/native/account/two-step?client_id=${CLIENT}`, {
      headers: { cookie: `__Host-mx_session=${access}` },
    });
    expect(cookie.status).toBe(401);
    // A browser sign-in's token (no native session binding) is refused.
    const web = await fetch(`${base}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ISSUER },
      body: JSON.stringify({ identifier: who.email, password: PASSWORD, organisation: org.key }),
    });
    const webCookie = /__Host-mx_session=([^;]+)/.exec(web.headers.get('set-cookie') ?? '')?.[1];
    expect(webCookie).toBeDefined();
    const fromWeb = await call('GET', `account/two-step?client_id=${CLIENT}`, undefined, webCookie);
    expect(fromWeb.status).toBe(401);
  });

  it('takes JSON only for its changes', async () => {
    const who = await person();
    const access = await appToken(who.email);
    const form = await fetch(`${base}/api/auth/native/account/two-step/setup`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Bearer ${access}`,
      },
      body: `client_id=${CLIENT}`,
    });
    expect(form.status).toBe(415);
  });
});

describe('my devices and my password, from the app (owner request, 2 Dec 2026)', () => {
  it('lists where I am signed in, this phone first, with a coarse device name only', async () => {
    const who = await person();
    await appToken(who.email);
    const access = await appToken(who.email);

    const listed = await call('GET', `account/sessions?client_id=${CLIENT}`, undefined, access);
    expect(listed.status).toBe(200);
    expect(listed.headers.get('cache-control')).toBe('no-store');
    const sessions = (listed.body as { sessions: Record<string, unknown>[] }).sessions;
    expect(sessions).toHaveLength(2);
    expect(sessions[0]).toMatchObject({ current: true, device: 'Android' });
    expect(sessions[1]).toMatchObject({ current: false });
    for (const session of sessions) {
      expect(Object.keys(session).sort()).toEqual(
        ['current', 'device', 'id', 'last_active_at', 'signed_in_at'].sort(),
      );
    }
  });

  it('signs out every other device and keeps this one', async () => {
    const who = await person();
    const other = await appToken(who.email);
    const access = await appToken(who.email);

    const done = await call(
      'POST',
      'account/sessions/sign-out-others',
      { client_id: CLIENT },
      access,
    );
    expect(done).toMatchObject({ status: 200, body: { ok: true, signed_out: 1 } });

    const gone = await call('GET', `account/sessions?client_id=${CLIENT}`, undefined, other);
    expect(gone.status).toBe(401);
    const still = await call('GET', `account/sessions?client_id=${CLIENT}`, undefined, access);
    expect((still.body as { sessions: unknown[] }).sessions).toHaveLength(1);
  });

  it('changes my password with the current one, and every session ends', async () => {
    const who = await person();
    const access = await appToken(who.email);
    const next = `New-Horse-${randomUUID()}`;

    const wrong = await call(
      'POST',
      'account/password',
      { client_id: CLIENT, current_password: 'not-it', new_password: next },
      access,
    );
    expect(wrong).toMatchObject({ status: 400, body: { error: 'invalid_credentials' } });

    const weak = await call(
      'POST',
      'account/password',
      { client_id: CLIENT, current_password: PASSWORD, new_password: 'short' },
      access,
    );
    expect(weak).toMatchObject({ status: 400, body: { error: 'password_rejected' } });

    const changed = await call(
      'POST',
      'account/password',
      { client_id: CLIENT, current_password: PASSWORD, new_password: next },
      access,
    );
    expect(changed).toMatchObject({ status: 200, body: { ok: true } });

    // This phone's session ended too: the app signs in again with the new password.
    const after = await call('GET', `account/sessions?client_id=${CLIENT}`, undefined, access);
    expect(after.status).toBe(401);
    expect((await signIn(who.email)).status).not.toBe(200);
    expect((await signIn(who.email, next)).status).toBe(200);
  });

  it('with two-step on, a fresh sign-in with the code is the confirmation it needs', async () => {
    const who = await person();
    const access = await appToken(who.email);
    const setup = await call('POST', 'account/two-step/setup', { client_id: CLIENT }, access);
    const secret = (setup.body as { secret: string }).secret;
    const enrolledAt = await steadyNow();
    const on = await call(
      'POST',
      'account/two-step/confirm',
      { client_id: CLIENT, code: totpCode(secret, enrolledAt) },
      access,
    );
    expect(on.status).toBe(200);

    const first = await signIn(who.email);
    expect(first.body.next).toBe('two_step');
    // The next time step: the enrolment just used this one, and a code is accepted once.
    const signedIn = await call('POST', 'two-step', {
      client_id: CLIENT,
      challenge: first.body.challenge,
      code: totpCode(secret, enrolledAt + 30_000),
    });
    expect(signedIn.status).toBe(200);
    const fresh = (signedIn.body as { access_token: string }).access_token;

    const changed = await call(
      'POST',
      'account/password',
      { client_id: CLIENT, current_password: PASSWORD, new_password: `Two-Step-${randomUUID()}` },
      fresh,
    );
    expect(changed).toMatchObject({ status: 200, body: { ok: true } });
  });

  it('refuses another app’s token and a browser’s, and takes JSON only', async () => {
    const who = await person();
    const access = await appToken(who.email);
    const otherApp = await call(
      'GET',
      `account/sessions?client_id=${OTHER_CLIENT}`,
      undefined,
      access,
    );
    expect(otherApp).toMatchObject({ status: 401, body: { error: 'invalid_token' } });
    const none = await call('POST', 'account/password', {
      client_id: CLIENT,
      current_password: PASSWORD,
      new_password: `X-${randomUUID()}`,
    });
    expect(none.status).toBe(401);
    const form = await fetch(`${base}/api/auth/native/account/password`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Bearer ${access}`,
      },
      body: `client_id=${CLIENT}&current_password=x&new_password=y`,
    });
    expect(form.status).toBe(415);
    // Nothing above changed the password.
    expect((await signIn(who.email)).status).toBe(200);
  });
});

describe('a forgotten password, reset on the app’s own screens (ADR-0014)', () => {
  it('emails a code, exchanges it once for a reset token, and sets the new password', async () => {
    const who = await person();
    const asked = await call('POST', 'password-reset', {
      client_id: CLIENT,
      identifier: who.email,
    });
    expect(asked).toMatchObject({ status: 200, body: { ok: true } });
    await recovery().idle();
    const [mail] = await mailTo(who.email, /reset code/);
    expect(mail).toBeDefined();
    expect(mail?.body).not.toMatch(/https?:\/\//);
    const code = codeIn(mail!);

    const wrong = await call('POST', 'password-reset/code', {
      client_id: CLIENT,
      identifier: who.email,
      code: code === '00000000' ? '11111111' : '00000000',
    });
    expect(wrong).toMatchObject({ status: 400, body: { error: 'invalid_code' } });
    // Another app cannot use this app's code.
    const otherApp = await call('POST', 'password-reset/code', {
      client_id: OTHER_CLIENT,
      identifier: who.email,
      code,
    });
    expect(otherApp).toMatchObject({ status: 400, body: { error: 'invalid_code' } });

    const right = await call('POST', 'password-reset/code', {
      client_id: CLIENT,
      identifier: who.email.toUpperCase(),
      code: `${code.slice(0, 4)} ${code.slice(4)}`,
    });
    expect(right.status).toBe(200);
    const { reset_token: token, organization } = right.body as {
      reset_token: string;
      organization: string;
    };
    expect(organization).toBe(org.key);
    // Once only.
    const twice = await call('POST', 'password-reset/code', {
      client_id: CLIENT,
      identifier: who.email,
      code,
    });
    expect(twice).toMatchObject({ status: 400, body: { error: 'invalid_code' } });

    const weak = await call('POST', 'password-reset/new-password', {
      client_id: CLIENT,
      organization,
      reset_token: token,
      password: 'short',
    });
    expect(weak).toMatchObject({ status: 400, body: { error: 'password_rejected' } });

    const fresh = `Another-Horse-${randomUUID()}`;
    const set = await call('POST', 'password-reset/new-password', {
      client_id: CLIENT,
      organization,
      reset_token: token,
      password: fresh,
    });
    expect(set).toMatchObject({ status: 200, body: { ok: true } });
    expect((await signIn(who.email, fresh)).status).toBe(200);
    expect((await signIn(who.email)).status).toBe(400);
    const reused = await call('POST', 'password-reset/new-password', {
      client_id: CLIENT,
      organization,
      reset_token: token,
      password: `Third-Horse-${randomUUID()}`,
    });
    expect(reused).toMatchObject({ status: 400, body: { error: 'expired' } });
  });

  it('answers an unknown address exactly as a known one, and sends nothing', async () => {
    const nobody = `nobody-${randomUUID()}@example.test`;
    const asked = await call('POST', 'password-reset', { client_id: CLIENT, identifier: nobody });
    expect(asked).toMatchObject({ status: 200, body: { ok: true } });
    await recovery().idle();
    expect(await mailTo(nobody, /./)).toHaveLength(0);
    const typed = await call('POST', 'password-reset/code', {
      client_id: CLIENT,
      identifier: nobody,
      code: '12345678',
    });
    expect(typed).toMatchObject({ status: 400, body: { error: 'invalid_code' } });
  });

  it('ends a code after five wrong guesses', async () => {
    const who = await person();
    await call('POST', 'password-reset', { client_id: CLIENT, identifier: who.email });
    await recovery().idle();
    const code = codeIn((await mailTo(who.email, /reset code/))[0]!);
    const wrongCode = code === '00000000' ? '11111111' : '00000000';
    const answers: string[] = [];
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const answer = await call('POST', 'password-reset/code', {
        client_id: CLIENT,
        identifier: who.email,
        code: wrongCode,
      });
      answers.push(String(answer.body.error));
    }
    expect(answers.slice(0, 4)).toEqual(Array(4).fill('invalid_code'));
    expect(answers[4]).toBe('expired');
    const late = await call('POST', 'password-reset/code', {
      client_id: CLIENT,
      identifier: who.email,
      code,
    });
    expect(late.status).toBe(400);
  });

  it('answers five guesses the same whether or not the address has an account (review M1)', async () => {
    const answers: string[] = [];
    for (let i = 0; i < 5; i += 1) {
      const answer = await call('POST', 'password-reset/code', {
        client_id: CLIENT,
        identifier: 'nobody@nowhere.example.test',
        code: '00000000',
      });
      answers.push(String(answer.body.error));
    }
    expect(answers.slice(0, 4)).toEqual(Array(4).fill('invalid_code'));
    expect(answers[4]).toBe('expired');
  });

  it('takes JSON only, and refuses an unknown client', async () => {
    const form = await fetch(`${base}/api/auth/native/password-reset`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `client_id=${CLIENT}&identifier=x%40example.test`,
    });
    expect(form.status).toBe(415);
    const unknown = await call('POST', 'password-reset', {
      client_id: 'nope',
      identifier: 'x@example.test',
    });
    expect(unknown.status).toBe(401);
  });
});

describe('company sign-in from the address typed in the app (ADR-0014)', () => {
  const common = {
    response_type: 'code',
    client_id: CLIENT,
    redirect_uri: REDIRECT,
    state: 'state-0123456789',
    code_challenge: 'a'.repeat(43),
    code_challenge_method: 'S256',
  };
  const authorize = (params: Record<string, string>): Promise<Response> =>
    fetch(`${base}/api/auth/native/authorize?${new URLSearchParams(params).toString()}`, {
      redirect: 'manual',
    });

  it('goes back to the app when the company does not use Microsoft or Google with Munaxa', async () => {
    const answer = await authorize({
      ...common,
      sign_in: 'company',
      login_hint: 'person@no-company.example.test',
    });
    expect(answer.status).toBe(303);
    const back = new URL(answer.headers.get('location') ?? '');
    expect(back.href.split('?')[0]).toBe(REDIRECT);
    expect(back.searchParams.get('error')).toBe('access_denied');
    expect(back.searchParams.get('error_description')).toBe('company_sign_in_not_offered');
    expect(back.searchParams.get('state')).toBe(common.state);
  });

  it('needs the address, and never goes round the loop twice', async () => {
    const missing = await authorize({ ...common, sign_in: 'company' });
    expect(new URL(missing.headers.get('location') ?? '').searchParams.get('error')).toBe(
      'invalid_request',
    );
    const looped = await authorize({
      ...common,
      sign_in: 'company',
      login_hint: 'person@example.test',
      sso_returned: '1',
    });
    expect(
      new URL(looped.headers.get('location') ?? '').searchParams.get('error_description'),
    ).toBe('company_sign_in_failed');
  });

  it('a repeated sso_returned still ends the round trip (review L3)', async () => {
    const answer = await fetch(
      `${base}/api/auth/native/authorize?${new URLSearchParams({ ...common, sign_in: 'company', login_hint: 'person@example.test' }).toString()}&sso_returned=0&sso_returned=1`,
      { redirect: 'manual' },
    );
    expect(
      new URL(answer.headers.get('location') ?? '').searchParams.get('error_description'),
    ).toBe('company_sign_in_failed');
  });

  it('without company sign-in, still opens Identity’s own sign-in page', async () => {
    const answer = await authorize({ ...common, login_hint: 'person@example.test' });
    expect(answer.headers.get('location')).toMatch(/^\/api\/auth\/login\?/);
  });
});
