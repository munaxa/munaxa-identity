import { oneOf, string } from '@munaxa/config';

/**
 * Passkeys (WebAuthn, ADR-0018).
 *
 *     IDENTITY_PASSKEYS              enabled | disabled (default; every passkey route answers 404,
 *                                    the sign-in page shows no passkey button)
 *     IDENTITY_PASSKEY_RP_ID         the relying party id passkeys are made for. Empty (the default):
 *                                    the host of IDENTITY_BASE_URL, e.g. id.munaxa.com. A passkey
 *                                    is bound to this name for ever, so it is set once.
 *     IDENTITY_PASSKEY_ANDROID_APPS  Munaxa's Android apps allowed to use these passkeys on their
 *                                    own screen (Android Credential Manager):
 *                                    `<package>|<SHA-256 fingerprint>[,<fingerprint>…]`, `;` between
 *                                    apps, the fingerprint as keytool prints it. Published in
 *                                    https://<rp id>/.well-known/assetlinks.json, and each signing
 *                                    key becomes an accepted origin
 *                                    `android:apk-key-hash:<base64url of the SHA-256>`.
 *
 * The browser's origin is always IDENTITY_BASE_URL's: passkeys are made and used only on Identity's
 * own pages, so no product site ever handles one. An iPhone app without its own Apple developer
 * account (Associated Domains) uses those pages in Apple's sign-in sheet.
 */
export const PASSKEY_FIELDS = {
  IDENTITY_PASSKEYS: oneOf(['enabled', 'disabled'] as const, { default: 'disabled' }),
  IDENTITY_PASSKEY_RP_ID: string({ default: '', minLength: 0 }),
  IDENTITY_PASSKEY_ANDROID_APPS: string({ default: '', minLength: 0 }),
};

export interface PasskeyAndroidApp {
  readonly packageName: string;
  /** Upper-case hex pairs joined by `:`, as keytool prints them. */
  readonly fingerprints: readonly string[];
}

const PACKAGE = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/;
const FINGERPRINT = /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/;
const HOST =
  /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

export const parsePasskeyAndroidApps = (
  value: string,
): { readonly apps: readonly PasskeyAndroidApp[]; readonly problems: readonly string[] } => {
  const apps: PasskeyAndroidApp[] = [];
  const problems: string[] = [];
  for (const entry of value
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part !== '')) {
    const [packageName = '', prints = '', ...rest] = entry.split('|').map((part) => part.trim());
    const fingerprints = prints
      .split(',')
      .map((print) => print.trim().toUpperCase())
      .filter((print) => print !== '');
    if (
      rest.length > 0 ||
      !PACKAGE.test(packageName) ||
      fingerprints.length === 0 ||
      !fingerprints.every((print) => FINGERPRINT.test(print))
    ) {
      problems.push(
        'IDENTITY_PASSKEY_ANDROID_APPS: each app is <package>|<SHA-256 fingerprint>[,<fingerprint>…], the fingerprint 32 hex pairs joined by ":".',
      );
      continue;
    }
    if (apps.some((app) => app.packageName === packageName)) {
      problems.push(`IDENTITY_PASSKEY_ANDROID_APPS: ${packageName} is listed twice.`);
      continue;
    }
    apps.push({ packageName, fingerprints });
  }
  return { apps, problems };
};

/** The relying party id: the configured one, or IDENTITY_BASE_URL's host. */
export const passkeyRpId = (resolved: {
  readonly IDENTITY_PASSKEY_RP_ID: string;
  readonly MUNAXA_TOKEN_ISSUER: string;
}): string => {
  const configured = resolved.IDENTITY_PASSKEY_RP_ID.trim().toLowerCase();
  if (configured !== '') return configured;
  try {
    return new URL(resolved.MUNAXA_TOKEN_ISSUER).hostname.toLowerCase();
  } catch {
    return '';
  }
};

export const passkeyIssues = (resolved: {
  readonly MUNAXA_ENV: string;
  readonly MUNAXA_TOKEN_ISSUER: string;
  readonly IDENTITY_PASSKEYS: 'enabled' | 'disabled';
  readonly IDENTITY_PASSKEY_RP_ID: string;
  readonly IDENTITY_PASSKEY_ANDROID_APPS: string;
}): { key: string; problem: string }[] => {
  const issues = parsePasskeyAndroidApps(resolved.IDENTITY_PASSKEY_ANDROID_APPS).problems.map(
    (problem) => ({ key: 'IDENTITY_PASSKEY_ANDROID_APPS', problem }),
  );
  if (resolved.IDENTITY_PASSKEYS !== 'enabled') return issues;
  const rpId = passkeyRpId(resolved);
  let host = '';
  try {
    host = new URL(resolved.MUNAXA_TOKEN_ISSUER).hostname.toLowerCase();
  } catch {
    // IDENTITY_BASE_URL's own check reports it.
  }
  if (!HOST.test(rpId) || /^\d+(\.\d+){3}$/.test(rpId)) {
    issues.push({ key: 'IDENTITY_PASSKEY_RP_ID', problem: 'must be a host name, not an address.' });
  } else if (host !== '' && host !== rpId && !host.endsWith(`.${rpId}`)) {
    // WebAuthn accepts only the page's own host or a parent of it.
    issues.push({
      key: 'IDENTITY_PASSKEY_RP_ID',
      problem: `must be IDENTITY_BASE_URL's host (${host}) or a domain it is under.`,
    });
  }
  if (
    resolved.MUNAXA_ENV === 'production' &&
    !resolved.MUNAXA_TOKEN_ISSUER.startsWith('https://')
  ) {
    issues.push({ key: 'IDENTITY_PASSKEYS', problem: 'needs IDENTITY_BASE_URL on https.' });
  }
  return issues;
};
