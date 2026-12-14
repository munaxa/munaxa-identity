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
 *                                    `<package>|<SHA-256 fingerprint>[,<fingerprint>…][|<client id>]`,
 *                                    `;` between apps, the fingerprint as keytool prints it, the
 *                                    client id the app signs in as (IDENTITY_NATIVE_CLIENTS; without
 *                                    it, any native client may use that app's key). Published in
 *                                    https://<rp id>/.well-known/assetlinks.json, and each signing
 *                                    key becomes an accepted origin
 *                                    `android:apk-key-hash:<base64url of the SHA-256>`.
 *
 *     IDENTITY_PASSKEY_WEB_ORIGINS   other sites that serve Identity's own pages under their own name
 *                                    (the edge routes work.munaxa.com/api/auth/* to Identity), comma
 *                                    separated: `https://work.munaxa.com,https://control.munaxa.com`.
 *                                    Browsers allow them through WebAuthn related origins: Identity
 *                                    publishes them at https://<rp id>/.well-known/webauthn.
 *
 * Passkeys are made and used only on Identity's own pages, at IDENTITY_BASE_URL or at one of those
 * origins, so no product's own code ever handles one. An iPhone app without its own Apple developer
 * account (Associated Domains) uses those pages in Apple's sign-in sheet.
 */
export const PASSKEY_FIELDS = {
  IDENTITY_PASSKEYS: oneOf(['enabled', 'disabled'] as const, { default: 'disabled' }),
  IDENTITY_PASSKEY_RP_ID: string({ default: '', minLength: 0 }),
  IDENTITY_PASSKEY_ANDROID_APPS: string({ default: '', minLength: 0 }),
  IDENTITY_PASSKEY_WEB_ORIGINS: string({ default: '', minLength: 0 }),
};

/** The extra web origins, each `scheme://host[:port]` exactly, and what is wrong with the value. */
export const parsePasskeyWebOrigins = (
  value: string,
  production: boolean,
): { readonly origins: readonly string[]; readonly problems: readonly string[] } => {
  const origins: string[] = [];
  const problems: string[] = [];
  for (const entry of value
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part !== '')) {
    let url: URL | undefined;
    try {
      url = new URL(entry);
    } catch {
      url = undefined;
    }
    if (
      url === undefined ||
      url.origin !== entry.replace(/\/$/, '') ||
      (url.protocol !== 'https:' && (production || url.protocol !== 'http:'))
    ) {
      problems.push(
        `IDENTITY_PASSKEY_WEB_ORIGINS: ${entry} is not an origin (https://host, nothing after it).`,
      );
      continue;
    }
    if (!origins.includes(url.origin)) origins.push(url.origin);
  }
  return { origins, problems };
};

export interface PasskeyAndroidApp {
  readonly packageName: string;
  /** Upper-case hex pairs joined by `:`, as keytool prints them. */
  readonly fingerprints: readonly string[];
  /** The native client this app signs in as; undefined: any native client. */
  readonly clientId?: string;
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
    const [packageName = '', prints = '', clientId, ...rest] = entry
      .split('|')
      .map((part) => part.trim());
    const fingerprints = prints
      .split(',')
      .map((print) => print.trim().toUpperCase())
      .filter((print) => print !== '');
    if (
      rest.length > 0 ||
      (clientId !== undefined && !/^[A-Za-z0-9._-]{1,64}$/.test(clientId)) ||
      !PACKAGE.test(packageName) ||
      fingerprints.length === 0 ||
      !fingerprints.every((print) => FINGERPRINT.test(print))
    ) {
      problems.push(
        'IDENTITY_PASSKEY_ANDROID_APPS: each app is <package>|<SHA-256 fingerprint>[,<fingerprint>…][|<client id>], the fingerprint 32 hex pairs joined by ":".',
      );
      continue;
    }
    if (apps.some((app) => app.packageName === packageName)) {
      problems.push(`IDENTITY_PASSKEY_ANDROID_APPS: ${packageName} is listed twice.`);
      continue;
    }
    apps.push({ packageName, fingerprints, ...(clientId === undefined ? {} : { clientId }) });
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
  readonly IDENTITY_PASSKEY_WEB_ORIGINS?: string;
}): { key: string; problem: string }[] => {
  const issues = [
    ...parsePasskeyAndroidApps(resolved.IDENTITY_PASSKEY_ANDROID_APPS).problems.map((problem) => ({
      key: 'IDENTITY_PASSKEY_ANDROID_APPS',
      problem,
    })),
    ...parsePasskeyWebOrigins(
      resolved.IDENTITY_PASSKEY_WEB_ORIGINS ?? '',
      resolved.MUNAXA_ENV === 'production',
    ).problems.map((problem) => ({ key: 'IDENTITY_PASSKEY_WEB_ORIGINS', problem })),
  ];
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
