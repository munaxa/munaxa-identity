import { randomBytes } from 'node:crypto';

import { Inject, Injectable } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import { sha256Hex } from '@munaxa/crypto';
import {
  cacheKey,
  toCorrelationId,
  type SecurityEventName,
  type SessionId,
  type TenantId,
  type UserId,
} from '@munaxa/types';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import {
  parsePasskeyAndroidApps,
  parsePasskeyWebOrigins,
  passkeyRpId,
  type IdentityEnvironment,
  type PasskeyAndroidApp,
} from '@identity/config';
import type { Logger } from 'pino';

import { AuthService, type LoginResult } from '../auth/auth.service.js';
import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import { PasskeyStore, type StoredPasskey } from './passkey-store.js';
import { SignInRules } from './sign-in-rules.js';

/**
 * Passkeys (WebAuthn): making one, and signing in with one (ADR-0018).
 *
 * **Where.** Every ceremony is Identity's: the relying party id is Identity's host
 * (`IDENTITY_PASSKEY_RP_ID`), the browser origin is `IDENTITY_BASE_URL`'s, and Munaxa's Android
 * apps are accepted by their signing key (`android:apk-key-hash:…`, published in assetlinks.json).
 * No product site makes or checks a passkey.
 *
 * **Challenges** are random, single use and short-lived: kept in the shared cache under a digest of
 * a random handle the caller holds (a cookie on the web, the app's own request), with what the
 * ceremony is for. Taking one deletes it first; only the caller that deleted it may go on. A
 * registration challenge names the session it was made for, so it cannot be finished by another.
 *
 * **What is required:** a discoverable credential (the person types nothing to sign in) and user
 * verification (the fingerprint, face or screen lock), every time. A passkey without user
 * verification is refused, because the passkey stands in for the password *and* the second factor.
 * No attestation is asked for: Munaxa does not restrict which password manager people use.
 *
 * **Counters.** A passkey whose authenticator keeps a signature counter must present a larger one
 * each time; a counter that goes backwards means the key was copied, and the sign-in is refused
 * (the library refuses it; `recordUse` refuses a race). Synced passkeys send 0 and are not counted.
 */
/** The client name of a browser ceremony on Identity's pages. */
export const WEB_CLIENT = 'web';

export const PASSKEY_CHALLENGE_TTL_MS = 5 * 60 * 1_000;
const HANDLE = /^[A-Za-z0-9_-]{43}$/;
const CREDENTIAL_ID = /^[A-Za-z0-9_-]{16,1400}$/;
/** The JSON a browser or app sends back is small; anything larger is not a passkey response. */
export const PASSKEY_RESPONSE_MAX_BYTES = 16 * 1024;

export type PasskeyVia = 'web' | 'app' | 'setup-code';

interface SignInChallenge {
  readonly v: 1;
  readonly purpose: 'sign-in';
  readonly challenge: string;
  /** The native client that asked, or `web`. Only it may finish. */
  readonly client: string;
}

interface RegisterChallenge {
  readonly v: 1;
  readonly purpose: 'register';
  readonly challenge: string;
  readonly client: string;
  /** The member session that asked; registration is finished only on it. */
  readonly tenantId: string;
  readonly userId: string;
  readonly sessionId: string;
  /** The credential the passkey is added to (the home, ADR-0010). */
  readonly homeTenantId: string;
  readonly homeUserId: string;
}

type Challenge = SignInChallenge | RegisterChallenge;

export interface PasskeyMember {
  readonly tenantId: TenantId;
  readonly userId: UserId;
  readonly sessionId: SessionId;
}

export interface PasskeyContext {
  readonly correlationId: string;
  readonly ipAddress?: string | undefined;
  readonly userAgent?: string | undefined;
}

export type PasskeyRefusal =
  | 'disabled'
  | 'invalid-request'
  | 'expired'
  | 'not-recognised'
  | 'not-verified'
  | 'duplicate'
  | 'full'
  | 'unavailable';

export type PasskeyOutcome<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly refusal: PasskeyRefusal };

const ok = <T>(value: T): PasskeyOutcome<T> => ({ ok: true, value });
const refuse = <T>(refusal: PasskeyRefusal): PasskeyOutcome<T> => ({ ok: false, refusal });

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * A WebAuthn response as JSON, checked for shape only (the library checks everything that
 * matters). Accepts the object, or the JSON text of it (a form field).
 */
export const passkeyResponseOf = (value: unknown): Record<string, unknown> | undefined => {
  let parsed: unknown = value;
  if (typeof value === 'string') {
    if (value.length === 0 || value.length > PASSKEY_RESPONSE_MAX_BYTES) return undefined;
    try {
      parsed = JSON.parse(value);
    } catch {
      return undefined;
    }
  }
  if (!isRecord(parsed)) return undefined;
  if (JSON.stringify(parsed).length > PASSKEY_RESPONSE_MAX_BYTES) return undefined;
  if (
    typeof parsed.id !== 'string' ||
    !CREDENTIAL_ID.test(parsed.id) ||
    parsed.rawId !== parsed.id ||
    parsed.type !== 'public-key' ||
    !isRecord(parsed.response)
  ) {
    return undefined;
  }
  return parsed;
};

/** `android:apk-key-hash:<base64url of the SHA-256>` for a keytool fingerprint. */
export const androidOrigin = (fingerprint: string): string =>
  `android:apk-key-hash:${Buffer.from(fingerprint.replaceAll(':', ''), 'hex').toString('base64url')}`;

/**
 * The password managers most people's passkeys live in, by the AAGUID their passkeys carry (the
 * community list at github.com/passkeydeveloper/passkey-authenticator-aaguids). Only for the name a
 * person sees in their list; nothing is allowed or refused by it.
 */
const PROVIDERS: Readonly<Record<string, string>> = {
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': 'Google Password Manager',
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': 'iCloud Keychain',
  'dd4ec289-e01d-41c9-bb89-70fa845d4bf2': 'iCloud Keychain',
  '08987058-cadc-4b81-b6e1-30de50dcbe96': 'Windows Hello',
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9': 'Windows Hello',
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': 'Windows Hello',
  '53414d53-554e-4700-0000-000000000000': 'Samsung Pass',
  'bada5566-a7aa-401f-bd96-45619a55120d': '1Password',
  'd548826e-79b4-db40-a3d8-11116f7e8349': 'Bitwarden',
  'adce0002-35bc-c60a-648b-0b25f1f05503': 'Chrome on Mac',
};

/** What a person sees in their list when they do not name a passkey. */
const defaultName = (
  aaguid: string | undefined,
  userAgent: string | undefined,
  via: PasskeyVia,
): string => {
  const provider = aaguid === undefined ? undefined : PROVIDERS[aaguid.toLowerCase()];
  if (provider !== undefined) return provider;
  const agent = userAgent ?? '';
  if (/iPhone|iPad/.test(agent)) return 'iPhone or iPad';
  if (/Android/.test(agent)) return 'Android phone';
  if (/Macintosh/.test(agent)) return 'Mac';
  if (/Windows/.test(agent)) return 'Windows';
  return via === 'app' ? 'Phone' : 'Passkey';
};

@Injectable()
export class PasskeyService {
  private readonly androidApps: readonly PasskeyAndroidApp[];
  private readonly webOrigins: readonly string[];

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly prisma: PrismaService,
    private readonly store: PasskeyStore,
    private readonly rules: SignInRules,
    private readonly auth: AuthService,
  ) {
    // Startup has already refused a value with problems (`passkeyIssues`).
    this.androidApps = parsePasskeyAndroidApps(environment.IDENTITY_PASSKEY_ANDROID_APPS).apps;
    this.webOrigins = parsePasskeyWebOrigins(
      environment.IDENTITY_PASSKEY_WEB_ORIGINS,
      environment.MUNAXA_ENV === 'production',
    ).origins;
    // Owner rule 3: an email reset does not bring a refused password back; HR's setup code opens a
    // short window in which the new password signs in once, to add a passkey on the new phone.
    security.recovery.usePasskeyRule({
      passwordMaySet: async (tenantId, userId, token) => {
        const home = await this.security.homes.home(tenantId, userId);
        if (home === undefined) return true;
        if (!(await this.coveredAnywhere(home))) return true;
        // Only the setup code's own reset token, never an emailed link (security review L-1).
        return this.rules.setupGraceToken(home, token);
      },
      setupCodeRedeemed: async (tenantId, userId, token) => {
        await this.rules.markSetupToken(token);
        const home = await this.security.homes.home(tenantId, userId);
        if (home !== undefined) await this.rules.openSetupGrace(home, token);
      },
      // Owner, 14 Dec 2026: a reset by emailed link removes every passkey, so one added by somebody
      // who learnt the password does not outlive the reset (review M-1 follow-up). A setup code's
      // reset keeps them: it is how a person adds one on a new phone.
      passwordReset: (tenantId, userId, token, correlationId) =>
        this.afterPasswordReset(tenantId, userId, token, correlationId),
    });
  }

  public get enabled(): boolean {
    return this.environment.IDENTITY_PASSKEYS === 'enabled';
  }

  /**
   * After a password reset with `token`: an emailed link's reset removes every passkey of the
   * person and answers how many (owner, 14 Dec 2026); a setup code's reset removes none.
   */
  public async afterPasswordReset(
    tenantId: TenantId,
    userId: UserId,
    token: string,
    correlationId: string,
  ): Promise<number> {
    if (await this.rules.fromSetupCode(token)) return 0;
    const home = (await this.security.homes.home(tenantId, userId)) ?? { tenantId, userId };
    const removed = await this.store.removeAll(home.tenantId, home.userId);
    if (removed > 0) {
      await this.security.audit.write(
        anonymousAuditEvent(home.tenantId, toCorrelationId(correlationId), {
          name: 'auth.mfa.removed',
          outcome: 'success',
          actor: { kind: 'user', id: home.userId },
          target: { type: 'account', id: home.userId },
          payload: { method: 'passkey', passkeysRemoved: removed, reason: 'password-reset-email' },
        }),
      );
    }
    return removed;
  }

  public get rpId(): string {
    return passkeyRpId(this.environment);
  }

  /**
   * Whether a browser request reached Identity on its own host, not through a product host that
   * also serves Identity's pages (security review L-4): passkeys are added and removed on the web
   * only there, where no product's own script runs beside the page.
   */
  public onOwnHost(host: string | undefined): boolean {
    return (
      host !== undefined &&
      host.trim().toLowerCase() === new URL(this.environment.MUNAXA_TOKEN_ISSUER).host.toLowerCase()
    );
  }

  /** Identity's own web origin. */
  public get webOrigin(): string {
    return new URL(this.environment.MUNAXA_TOKEN_ISSUER).origin;
  }

  /**
   * The origins one ceremony accepts (security review L-3): a browser's (`web`) only Identity's
   * own origin and its related web origins; a native client only Identity's origin (the iPhone's
   * in-app sheet, with Associated Domains) and the signing keys of the Android apps that sign in
   * as that client (`IDENTITY_PASSKEY_ANDROID_APPS`).
   */
  public originsFor(client: string): readonly string[] {
    const web = this.webOrigin;
    if (client === WEB_CLIENT) {
      return [web, ...this.webOrigins.filter((origin) => origin !== web)];
    }
    return [
      web,
      ...this.androidApps
        .filter((app) => app.clientId === undefined || app.clientId === client)
        .flatMap((app) => app.fingerprints.map((print) => androidOrigin(print))),
    ];
  }

  /**
   * The Digital Asset Links statement Android reads at `https://<rp id>/.well-known/assetlinks.json`
   * before an app may use these passkeys. Only when passkeys are on and an app is configured.
   */
  /**
   * WebAuthn related origins (`https://<rp id>/.well-known/webauthn`): the other sites that serve
   * Identity's own pages under their own name, so a browser lets them use these passkeys.
   */
  public relatedOrigins(): readonly string[] {
    return this.enabled ? this.webOrigins : [];
  }

  public assetLinks(): readonly unknown[] {
    if (!this.enabled) return [];
    return this.androidApps.map((app) => ({
      relation: [
        'delegate_permission/common.handle_all_urls',
        'delegate_permission/common.get_login_creds',
      ],
      target: {
        namespace: 'android_app',
        package_name: app.packageName,
        sha256_cert_fingerprints: app.fingerprints,
      },
    }));
  }

  // ---------------------------------------------------------------------------------------------
  // Signing in
  // ---------------------------------------------------------------------------------------------

  /** Options for `navigator.credentials.get` (or Credential Manager), and the handle to finish. */
  public async signInOptions(client: string): Promise<
    PasskeyOutcome<{
      readonly handle: string;
      readonly options: PublicKeyCredentialRequestOptionsJSON;
      readonly expiresInSeconds: number;
    }>
  > {
    if (!this.enabled) return refuse('disabled');
    const options = await generateAuthenticationOptions({
      rpID: this.rpId,
      userVerification: 'required',
      timeout: PASSKEY_CHALLENGE_TTL_MS,
    });
    const handle = await this.issue({
      v: 1,
      purpose: 'sign-in',
      challenge: options.challenge,
      client,
    });
    return ok({ handle, options, expiresInSeconds: PASSKEY_CHALLENGE_TTL_MS / 1_000 });
  }

  /**
   * Check a passkey sign-in and sign the person in (`AuthService.passkeySignIn`): to `organisation`
   * when one is named, else their only organisation, else a choice. Every refusal reads the same to
   * the caller, and nothing tells an unknown passkey from a wrong signature.
   */
  public async signIn(input: {
    readonly handle: string;
    readonly client: string;
    readonly response: unknown;
    readonly organisation?: string | undefined;
    readonly context: PasskeyContext;
  }): Promise<PasskeyOutcome<LoginResult>> {
    if (!this.enabled) return refuse('disabled');
    const response = passkeyResponseOf(input.response);
    if (response === undefined) return refuse('invalid-request');
    const challenge = await this.take(input.handle, 'sign-in', input.client);
    if (challenge === undefined) return refuse('expired');

    const credentialId = response.id as string;
    const owner = await this.store.owner(credentialId);
    const passkey =
      owner === undefined ? undefined : await this.store.find(owner.tenantId, credentialId);
    if (owner === undefined || passkey === undefined) {
      this.log('warn', 'auth.passkey.unknown', input.context, {});
      return refuse('not-recognised');
    }

    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response: response as unknown as AuthenticationResponseJSON,
        expectedChallenge: challenge.challenge,
        expectedOrigin: [...this.originsFor(challenge.client)],
        expectedRPID: this.rpId,
        requireUserVerification: true,
        credential: {
          id: passkey.credentialId,
          publicKey: new Uint8Array(passkey.publicKey),
          counter: passkey.signCount,
          transports: passkey.transports as never,
        },
      });
    } catch (error) {
      await this.audit(
        passkey.tenantId,
        input.context,
        'auth.login.failed',
        'failure',
        passkey.accountId,
        {
          method: 'passkey',
          reason: 'verification',
          detail: (error as Error).name,
        },
      );
      return refuse('not-verified');
    }
    const userHandle = isRecord(response.response) ? response.response.userHandle : undefined;
    if (
      !verification.verified ||
      (typeof userHandle === 'string' &&
        userHandle !== '' &&
        userHandle !== Buffer.from(passkey.accountId, 'utf8').toString('base64url'))
    ) {
      await this.audit(
        passkey.tenantId,
        input.context,
        'auth.login.failed',
        'failure',
        passkey.accountId,
        {
          method: 'passkey',
          reason: 'not-verified',
        },
      );
      return refuse('not-verified');
    }
    const info = verification.authenticationInfo;
    const counted = await this.store.recordUse(
      passkey.tenantId,
      passkey.id,
      passkey.signCount,
      info.newCounter,
      info.credentialBackedUp,
    );
    if (!counted) {
      await this.audit(
        passkey.tenantId,
        input.context,
        'auth.login.failed',
        'failure',
        passkey.accountId,
        {
          method: 'passkey',
          reason: 'counter',
        },
      );
      return refuse('not-verified');
    }

    const result = await this.auth.passkeySignIn({
      home: { tenantId: passkey.tenantId, userId: passkey.accountId },
      organisation: input.organisation,
      ipAddress: input.context.ipAddress,
      userAgent: input.context.userAgent,
    });
    await this.audit(
      passkey.tenantId,
      input.context,
      result.ok || result.failure.kind === 'choose-organisation'
        ? 'auth.login.succeeded'
        : 'auth.login.failed',
      result.ok || result.failure.kind === 'choose-organisation' ? 'success' : 'failure',
      passkey.accountId,
      {
        method: 'passkey',
        passkey: passkey.id,
        ...(result.ok ? { organisation: result.claims.tid } : { result: result.failure.kind }),
      },
    );
    return ok(result);
  }

  // ---------------------------------------------------------------------------------------------
  // Adding and removing
  // ---------------------------------------------------------------------------------------------

  /**
   * Options for `navigator.credentials.create` (or Credential Manager), for the person signed in on
   * `member`'s session. The caller has checked that the session may add one now (`mayChange`).
   */
  public async registrationOptions(
    member: PasskeyMember,
    client: string,
  ): Promise<
    PasskeyOutcome<{
      readonly handle: string;
      readonly options: PublicKeyCredentialCreationOptionsJSON;
      readonly expiresInSeconds: number;
    }>
  > {
    if (!this.enabled) return refuse('disabled');
    const home = await this.security.homes.home(member.tenantId, member.userId);
    if (home === undefined) return refuse('not-recognised');
    const account = await this.prisma.withTenant(home.tenantId, (tx) =>
      tx.identityAccount.findFirst({
        where: { tenantId: home.tenantId, id: home.userId, status: 'active' },
        select: {
          identifier: true,
          displayName: true,
          employeeNumber: true,
          tenant: { select: { name: true } },
        },
      }),
    );
    if (account === null) return refuse('not-recognised');
    const existing = await this.store.list(home.tenantId, home.userId);
    // What the password manager shows: the address, or for a login without one (ADR-0015) the
    // employee number and the organisation, since a number alone names nobody.
    const userName = account.identifier.includes('@')
      ? account.identifier
      : `${account.employeeNumber ?? 'Munaxa'} · ${account.tenant.name}`.slice(0, 120);
    const options = await generateRegistrationOptions({
      rpName: 'Munaxa',
      rpID: this.rpId,
      userID: new Uint8Array(Buffer.from(home.userId, 'utf8')),
      userName,
      userDisplayName: (account.displayName ?? userName).slice(0, 120),
      timeout: PASSKEY_CHALLENGE_TTL_MS,
      attestationType: 'none',
      excludeCredentials: existing.map((passkey) => ({
        id: passkey.credentialId,
        transports: [...passkey.transports],
      })),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    const handle = await this.issue({
      v: 1,
      purpose: 'register',
      challenge: options.challenge,
      client,
      tenantId: member.tenantId,
      userId: member.userId,
      sessionId: member.sessionId,
      homeTenantId: home.tenantId,
      homeUserId: home.userId,
    });
    return ok({ handle, options, expiresInSeconds: PASSKEY_CHALLENGE_TTL_MS / 1_000 });
  }

  /** Check the new passkey and keep it on the person's credential. */
  public async register(input: {
    readonly member: PasskeyMember;
    readonly client: string;
    readonly handle: string;
    readonly response: unknown;
    readonly via: PasskeyVia;
    readonly name?: string | undefined;
    readonly context: PasskeyContext;
  }): Promise<PasskeyOutcome<StoredPasskey>> {
    if (!this.enabled) return refuse('disabled');
    const response = passkeyResponseOf(input.response);
    if (response === undefined) return refuse('invalid-request');
    const challenge = await this.take(input.handle, 'register', input.client);
    if (
      challenge === undefined ||
      challenge.tenantId !== input.member.tenantId ||
      challenge.userId !== input.member.userId ||
      challenge.sessionId !== input.member.sessionId
    ) {
      return refuse('expired');
    }
    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response: response as unknown as RegistrationResponseJSON,
        expectedChallenge: challenge.challenge,
        expectedOrigin: [...this.originsFor(challenge.client)],
        expectedRPID: this.rpId,
        requireUserPresence: true,
        requireUserVerification: true,
      });
    } catch (error) {
      this.log('warn', 'auth.passkey.registration_refused', input.context, {
        error: (error as Error).name,
      });
      return refuse('not-verified');
    }
    if (!verification.verified) return refuse('not-verified');
    const info = verification.registrationInfo;
    const home = {
      tenantId: challenge.homeTenantId as TenantId,
      userId: challenge.homeUserId as UserId,
    };
    const typed = input.name?.trim();
    const added = await this.store.add({
      tenantId: home.tenantId,
      accountId: home.userId,
      credentialId: info.credential.id,
      publicKey: info.credential.publicKey,
      signCount: info.credential.counter,
      transports: (info.credential.transports ?? []).slice(0, 8),
      aaguid: info.aaguid,
      deviceType: info.credentialDeviceType,
      backedUp: info.credentialBackedUp,
      name:
        typed !== undefined && typed !== ''
          ? typed.slice(0, 100)
          : defaultName(info.aaguid, input.context.userAgent, input.via),
      addedVia: input.via,
    });
    if (added === 'duplicate') return refuse('duplicate');
    if (added === 'full') return refuse('full');
    // The new phone has its passkey: the setup code's window for the password ends now.
    await this.rules.closeSetupGrace(home);
    await this.audit(home.tenantId, input.context, 'auth.mfa.enrolled', 'success', home.userId, {
      method: 'passkey',
      passkey: added.id,
      via: input.via,
      synced: added.deviceType === 'multiDevice',
      ...(home.tenantId === input.member.tenantId ? {} : { organisation: input.member.tenantId }),
    });
    // The person hears of every new passkey at their own address (security review M-1): one added
    // by somebody else with their password stands out at once.
    await this.security.recovery
      .notifyPasskeyAdded(
        home.tenantId,
        home.userId,
        toCorrelationId(input.context.correlationId),
        {
          name: added.name,
        },
      )
      .catch(() => false);
    return ok(added);
  }

  /** Whether to offer a passkey after this password sign-in: passkeys on, and the person has none. */
  public async shouldOffer(tenantId: string, userId: string): Promise<boolean> {
    if (!this.enabled) return false;
    const home = await this.security.homes.home(tenantId as TenantId, userId as UserId);
    return home !== undefined && (await this.store.count(home.tenantId, home.userId)) === 0;
  }

  /** The passkeys of the person signed in on `member`'s session. */
  public async list(member: {
    readonly tenantId: TenantId;
    readonly userId: UserId;
  }): Promise<readonly StoredPasskey[]> {
    const home = await this.security.homes.home(member.tenantId, member.userId);
    return home === undefined ? [] : this.store.list(home.tenantId, home.userId);
  }

  /**
   * Remove one of the person's passkeys. Refused (`last-required`) when it is the last one and an
   * organisation of theirs asks them to sign in with a passkey: they add another first, so nobody
   * locks themselves out, and taking the last one away cannot bring a refused password back.
   */
  public async remove(
    member: PasskeyMember,
    id: string,
    context: PasskeyContext,
  ): Promise<'removed' | 'not-found' | 'last-required'> {
    const home = await this.security.homes.home(member.tenantId, member.userId);
    if (home === undefined) return 'not-found';
    const held = await this.store.list(home.tenantId, home.userId);
    if (!held.some((passkey) => passkey.id === id)) return 'not-found';
    if (held.length === 1 && (await this.coveredAnywhere(home))) return 'last-required';
    if (!(await this.store.remove(home.tenantId, home.userId, id))) return 'not-found';
    // Whatever that passkey signed in stays signed in no longer (security review L-2): every other
    // session of the person ends, in every organisation; this one, which removed it, stays.
    await this.security.revocation.revokeOtherSessions(
      member.tenantId,
      member.userId,
      member.sessionId,
      'mfa-changed',
    );
    for (const membership of await this.security.homes.memberships(home.tenantId, home.userId)) {
      if (membership.tenantId === member.tenantId) continue;
      await this.security.revocation.revokeAllForUser(
        membership.tenantId,
        membership.accountId,
        'mfa-changed',
      );
    }
    await this.audit(home.tenantId, context, 'auth.mfa.removed', 'success', home.userId, {
      method: 'passkey',
      passkey: id,
      by: 'self',
    });
    return 'removed';
  }

  /** As `coveredAnywhere`, for the person signed in on `member`'s session. */
  public async coveredFor(member: {
    readonly tenantId: TenantId;
    readonly userId: UserId;
  }): Promise<boolean> {
    const home = await this.security.homes.home(member.tenantId, member.userId);
    return home !== undefined && (await this.coveredAnywhere(home));
  }

  /** Whether any organisation this person belongs to asks them to sign in with a passkey. */
  public async coveredAnywhere(home: {
    readonly tenantId: TenantId;
    readonly userId: UserId;
  }): Promise<boolean> {
    const memberships = (await this.security.homes.memberships(home.tenantId, home.userId)).filter(
      (membership) => membership.status === 'active',
    );
    for (const membership of memberships) {
      if (
        await this.rules.covers(
          { tenantId: membership.tenantId, userId: membership.accountId },
          home,
        )
      ) {
        return true;
      }
    }
    return false;
  }

  /**
   * Whether this session may add or remove a passkey now: it was made, or confirmed with the
   * password and factor (`/api/auth/reauthenticate`) or a passkey, within `MFA_REAUTH_WINDOW`. A
   * stolen session cookie alone must not be able to add the thief's own passkey.
   */
  public async mayChange(member: PasskeyMember, sessionCreatedAt: number): Promise<boolean> {
    return this.security.reauthentication.isRecent(
      member.tenantId,
      member.sessionId,
      sessionCreatedAt,
    );
  }

  // ---------------------------------------------------------------------------------------------

  private async issue(record: Challenge): Promise<string> {
    const handle = randomBytes(32).toString('base64url');
    await this.security.cache.set(this.key(handle), record, { ttl: PASSKEY_CHALLENGE_TTL_MS });
    return handle;
  }

  private async take<P extends Challenge['purpose']>(
    handle: string,
    purpose: P,
    client: string,
  ): Promise<Extract<Challenge, { purpose: P }> | undefined> {
    if (!HANDLE.test(handle)) return undefined;
    const key = this.key(handle);
    const record = await this.security.cache.get<Challenge>(key);
    // Spent before use: only the caller whose delete removed it goes on.
    if (record === undefined || !(await this.security.cache.delete(key))) return undefined;
    if (record.v !== 1 || record.purpose !== purpose || record.client !== client) return undefined;
    return record as Extract<Challenge, { purpose: P }>;
  }

  private key(handle: string): string {
    return cacheKey('auth', 'passkey-challenge', sha256Hex(handle));
  }

  private async audit(
    tenantId: TenantId,
    context: PasskeyContext,
    name: SecurityEventName,
    outcome: 'success' | 'failure',
    userId: UserId | undefined,
    payload: Readonly<Record<string, unknown>>,
  ): Promise<void> {
    await this.security.audit
      .write(
        anonymousAuditEvent(tenantId, toCorrelationId(context.correlationId), {
          name,
          outcome,
          ...(userId === undefined ? {} : { actor: { kind: 'user' as const, id: userId } }),
          payload,
          ...(context.ipAddress === undefined && context.userAgent === undefined
            ? {}
            : {
                source: {
                  ...(context.ipAddress === undefined ? {} : { ipAddress: context.ipAddress }),
                  ...(context.userAgent === undefined ? {} : { userAgent: context.userAgent }),
                },
              }),
        }),
      )
      .catch((error: unknown) => {
        this.log('error', 'auth.passkey.audit_failed', context, { error: (error as Error).name });
      });
  }

  private log(
    level: 'warn' | 'error',
    event: string,
    context: PasskeyContext,
    fields: Readonly<Record<string, unknown>>,
  ): void {
    this.logger[level]({ event, correlationId: context.correlationId, ...fields }, event);
  }
}
