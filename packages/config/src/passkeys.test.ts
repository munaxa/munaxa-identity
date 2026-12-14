import { describe, expect, it } from 'vitest';

import {
  parsePasskeyAndroidApps,
  parsePasskeyWebOrigins,
  passkeyIssues,
  passkeyRpId,
} from './passkeys.js';

const FINGERPRINT = Array.from({ length: 32 }, (_, i) =>
  i.toString(16).padStart(2, '0').toUpperCase(),
).join(':');

const resolved = (overrides: Partial<Parameters<typeof passkeyIssues>[0]> = {}) => ({
  MUNAXA_ENV: 'production',
  MUNAXA_TOKEN_ISSUER: 'https://id.munaxa.com',
  IDENTITY_PASSKEYS: 'enabled' as const,
  IDENTITY_PASSKEY_RP_ID: '',
  IDENTITY_PASSKEY_ANDROID_APPS: '',
  ...overrides,
});

describe('passkey settings (ADR-0018)', () => {
  it('uses Identity host as the relying party unless one is set', () => {
    expect(passkeyRpId(resolved())).toBe('id.munaxa.com');
    expect(passkeyRpId(resolved({ IDENTITY_PASSKEY_RP_ID: ' Munaxa.com ' }))).toBe('munaxa.com');
  });

  it('accepts the host itself or a domain it is under, nothing else', () => {
    expect(passkeyIssues(resolved())).toEqual([]);
    expect(passkeyIssues(resolved({ IDENTITY_PASSKEY_RP_ID: 'munaxa.com' }))).toEqual([]);
    expect(passkeyIssues(resolved({ IDENTITY_PASSKEY_RP_ID: 'evil.com' }))).toHaveLength(1);
    expect(passkeyIssues(resolved({ IDENTITY_PASSKEY_RP_ID: 'xid.munaxa.com' }))).toHaveLength(1);
    expect(passkeyIssues(resolved({ IDENTITY_PASSKEY_RP_ID: '10.0.0.1' }))).toHaveLength(1);
  });

  it('needs https in production', () => {
    expect(
      passkeyIssues(resolved({ MUNAXA_TOKEN_ISSUER: 'http://id.munaxa.com' })).map((i) => i.key),
    ).toEqual(['IDENTITY_PASSKEYS']);
    expect(
      passkeyIssues(
        resolved({ MUNAXA_ENV: 'development', MUNAXA_TOKEN_ISSUER: 'http://localhost:4001' }),
      ),
    ).toEqual([]);
  });

  it('checks nothing about the relying party while passkeys are off', () => {
    expect(
      passkeyIssues(
        resolved({ IDENTITY_PASSKEYS: 'disabled', IDENTITY_PASSKEY_RP_ID: 'evil.com' }),
      ),
    ).toEqual([]);
  });

  it('reads Android apps as package|fingerprint, ; between apps', () => {
    const parsed = parsePasskeyAndroidApps(
      `com.munaxa.work|${FINGERPRINT.toLowerCase()}|work-mobile;com.munaxa.school|${FINGERPRINT},${FINGERPRINT}`,
    );
    expect(parsed.problems).toEqual([]);
    expect(parsed.apps).toEqual([
      { packageName: 'com.munaxa.work', fingerprints: [FINGERPRINT], clientId: 'work-mobile' },
      { packageName: 'com.munaxa.school', fingerprints: [FINGERPRINT, FINGERPRINT] },
    ]);
  });

  it('refuses a malformed app, a short fingerprint and a package listed twice', () => {
    expect(parsePasskeyAndroidApps('work|AB:CD').problems).toHaveLength(1);
    expect(
      parsePasskeyAndroidApps(`com.munaxa.work|${FINGERPRINT}|bad client`).problems,
    ).toHaveLength(1);
    expect(
      parsePasskeyAndroidApps(`com.munaxa.work|${FINGERPRINT};com.munaxa.work|${FINGERPRINT}`)
        .problems,
    ).toHaveLength(1);
    expect(
      passkeyIssues(
        resolved({ IDENTITY_PASSKEYS: 'disabled', IDENTITY_PASSKEY_ANDROID_APPS: 'x|y' }),
      ),
    ).toHaveLength(1);
  });

  it('reads related web origins: exact origins only, https in production', () => {
    expect(
      parsePasskeyWebOrigins('https://work.munaxa.com, https://control.munaxa.com/', true),
    ).toEqual({ origins: ['https://work.munaxa.com', 'https://control.munaxa.com'], problems: [] });
    expect(parsePasskeyWebOrigins('https://work.munaxa.com/app', true).problems).toHaveLength(1);
    expect(parsePasskeyWebOrigins('http://work.munaxa.com', true).problems).toHaveLength(1);
    expect(parsePasskeyWebOrigins('http://localhost:3001', false).problems).toEqual([]);
    expect(parsePasskeyWebOrigins('work.munaxa.com', false).problems).toHaveLength(1);
  });
});
