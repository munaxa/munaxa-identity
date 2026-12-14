import { Inject, Injectable, Optional } from '@nestjs/common';
import type { AccessTokenClaims } from '@munaxa/auth';
import type { LoginOutcome } from '@munaxa/auth';
import { defaultPasswordHasher, dummyPasswordHash, sha256Hex } from '@munaxa/crypto';
import { cacheKey, isPlatformError } from '@munaxa/types';
import type { AuthMethod, CorrelationId, SessionId, TenantId, UserId } from '@munaxa/types';
import type { IdentityEnvironment } from '@identity/config';

import { isAddress, signInIdentifier } from '../account/employee-numbers.js';
import { ENVIRONMENT, SECURITY_STACK } from '../tokens.js';
import { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import { NO_ORGANISATION_SCOPE } from './address-lockout.js';
import { resolvePrincipal, verifiedClaimsIgnoringExpiry, type Principal } from './principal.js';
import { tokenGrants } from './product-grants.js';
import { SESSION_COOKIE_LIMIT_BYTES, sessionCookieBytes } from './session-size.js';
import { PasskeyStore } from '../passkeys/passkey-store.js';
import { SignInRules } from '../passkeys/sign-in-rules.js';

/**
 * The authentication flow, end to end.
 *
 * The single most consequential line in this file is `permissions: resolved.permissions`. Platform
 * emits the `perms` claim only when the caller passes it, and Platform's own reference login
 * example does not — so a service written by copying that example issues tokens that authenticate
 * perfectly and authorize nothing, and every Munaxa Work route answers 403 while the session looks
 * healthy. It is passed on **both** the login and the refresh path: resolving only at sign-in would
 * freeze somebody's permissions for the thirty-day life of a refresh lineage.
 */

/**
 * The Platform error codes that mean "this sign-in attempt was refused", as opposed to "the sign-in
 * machinery broke". Anything not in this set is treated as infrastructure; see `failureOf`.
 */
const AUTHENTICATION_OUTCOMES: ReadonlySet<string> = new Set([
  'AUTH_INVALID_CREDENTIALS',
  'AUTH_ACCOUNT_DISABLED',
  'AUTH_MFA_INVALID',
  'AUTH_MFA_REQUIRED',
  'AUTH_PASSWORD_BREACHED',
  'AUTH_PASSWORD_POLICY',
  'AUTH_PASSWORD_REUSED',
]);

export type LoginFailure =
  | { readonly kind: 'invalid-credentials' }
  /**
   * The security infrastructure is unavailable — not the caller's credentials.
   *
   * Kept distinct from `invalid-credentials` because collapsing them tells an operator the wrong
   * thing at the worst moment: with Redis stopped every sign-in answered 401, indistinguishable
   * from a room full of people mistyping their passwords. It discloses nothing new — a stranger
   * learns the service is unwell, which the readiness probe already says out loud, and learns
   * nothing about whether any account exists.
   */
  | { readonly kind: 'dependency-unavailable'; readonly dependency: 'cache' | 'database' }
  /**
   * The password was right and a second factor is needed. `challenge` is present when MFA is
   * available: `verify` for an enrolled account, `enroll` when policy requires MFA and none is
   * enrolled. Absent, MFA is unavailable in this deployment and the sign-in is simply refused.
   */
  | {
      readonly kind: 'mfa-required';
      readonly challenge?: {
        readonly token: string;
        readonly kind: 'verify' | 'enroll';
        readonly ttlMs: number;
      };
    }
  | { readonly kind: 'password-change-required' }
  /**
   * The password was right, but this organisation asks this person to sign in with their passkey
   * (ADR-0018). Said only after the password was proven, so it tells nobody without it anything.
   */
  | { readonly kind: 'passkey-required' }
  | { readonly kind: 'rate-limited'; readonly retryAfterSeconds: number }
  | { readonly kind: 'unknown-organisation' }
  /**
   * The password was right, no organisation was named, and the person belongs to more than one
   * (ADR-0010). Nothing is issued but a short-lived choice (`OrganisationChoices`); the list is the
   * person's own organisations, shown only after their password was proven.
   */
  | {
      readonly kind: 'choose-organisation';
      readonly token: string;
      readonly ttlMs: number;
      readonly organisations: readonly OrganisationChoice[];
    }
  /** A choice cookie that is missing, spent, expired, or from another browser. */
  | { readonly kind: 'choice-expired' }
  /**
   * Switching organisation needs a fresh sign-in there: its second-factor rule asks for more than
   * this session proved.
   */
  | { readonly kind: 'sign-in-required'; readonly organisation: string }
  /**
   * The password (and factor) were right, but the session cookie would be larger than a browser
   * stores (Munaxa Work H-2). The session that was created for it has been revoked again. Refused
   * rather than issued, because an oversized cookie is dropped by the browser in silence and the
   * person is told only that they are not signed in. `accountId` is for the operator log, never
   * for the response.
   */
  | { readonly kind: 'session-too-large'; readonly accountId: string; readonly bytes: number };

export type LoginResult =
  | {
      readonly ok: true;
      readonly access: string;
      readonly refresh: string;
      readonly claims: AccessTokenClaims;
    }
  | { readonly ok: false; readonly failure: LoginFailure };

/** One organisation a person may sign in to: shown to them by name. */
export interface OrganisationChoice {
  readonly key: string;
  readonly name: string;
}

/** The person behind a session, and the organisations they belong to. */
export interface OrganisationsView {
  readonly current: string;
  readonly organisations: readonly (OrganisationChoice & { readonly current: boolean })[];
}

/** What the password check proved, carried to the organisation the person signs in to. */
interface ProvenCredential {
  readonly mfaOwed: boolean;
  readonly authMethods: readonly AuthMethod[];
}

const provenBy = (outcome: LoginOutcome): ProvenCredential | 'password-change-required' =>
  outcome.status === 'password-change-required'
    ? 'password-change-required'
    : outcome.status === 'mfa-required'
      ? { mfaOwed: true, authMethods: ['password'] }
      : { mfaOwed: false, authMethods: outcome.authMethods };

export interface LoginRequest {
  readonly identifier: string;
  readonly password: string;
  readonly organisation?: string | undefined;
  /**
   * A product that serves many organisations sent the person without naming one (School with no
   * school code): sign in by the address alone, never in `IDENTITY_DEFAULT_ORGANISATION` (review
   * L-1 of identity#53), so the person reaches their own organisation.
   */
  readonly withoutDefaultOrganisation?: boolean | undefined;
  readonly ipAddress?: string | undefined;
  readonly userAgent?: string | undefined;
  readonly correlationId: CorrelationId;
}

export interface RefreshRequest {
  readonly refreshToken: string;
  readonly organisation?: string | undefined;
  readonly ipAddress?: string | undefined;
  readonly userAgent?: string | undefined;
}

@Injectable()
export class AuthService {
  private readonly rules: SignInRules;

  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    private readonly prisma: PrismaService,
    @Optional() rules?: SignInRules,
  ) {
    // Built here when nothing injected one (a test constructing the service by hand): the same rule,
    // read from the same table.
    this.rules = rules ?? new SignInRules(security, prisma, new PasskeyStore(prisma));
  }

  public get sessionCookieMaxAge(): number {
    return this.environment.SESSION_COOKIE_MAX_AGE;
  }

  /** Whether the sign-in page offers company sign-in (`IDENTITY_SSO`). */
  public get companySignInEnabled(): boolean {
    return this.environment.IDENTITY_SSO === 'enabled';
  }

  /** Whether the sign-in page offers "Forgot your password?": recovery is on and can deliver. */
  public get passwordRecoveryAvailable(): boolean {
    return this.security.recovery.availability === 'available';
  }

  /** Whether the sign-in form must ask which organisation somebody belongs to. */
  public get hasDefaultOrganisation(): boolean {
    return this.environment.IDENTITY_DEFAULT_ORGANISATION.trim() !== '';
  }

  /** The key of the organisation a completed sign-in belongs to, for the sign-in page's hint. */
  public async organisationKeyOf(tenantId: string): Promise<string | undefined> {
    const row = await this.prisma.identityTenant.findUnique({
      where: { id: tenantId },
      select: { key: true },
    });
    return row?.key;
  }

  /**
   * Resolve the organisation a sign-in belongs to.
   *
   * Every Platform port method takes a tenant as its first argument, so this has to happen before
   * an account can be looked up at all. An unknown slug produces the same generic refusal as a
   * wrong password: telling a stranger which organisations exist is a disclosure, and telling them
   * that one exists but their password is wrong is two.
   */
  private async organisation(slug: string | undefined): Promise<TenantId | undefined> {
    const key = (slug ?? this.environment.IDENTITY_DEFAULT_ORGANISATION).trim();
    return key === '' ? undefined : this.security.tenants.idForKey(key);
  }

  /**
   * Sign in.
   *
   * The whole body is classified, not just the call to `authenticate`. Phase 11 taught this the
   * expensive way: the dependency probe was wrapped around the authentication call alone, so a
   * cache outage produced a clean 503 while a *database* outage escaped as an unhandled 500 —
   * from `organisation` above, which must run before any account can be looked up, and from the
   * session write below. Both are database work, and both were outside the one try that knew what
   * a dependency failure looks like.
   *
   * It still never fails open: `failureOf` returns a generic refusal when every dependency answers
   * and the error is unrecognised, so an unexplained failure anywhere in this method is a refusal.
   */
  public async login(request: LoginRequest): Promise<LoginResult> {
    try {
      return await this.attemptLogin(request);
    } catch (error) {
      return { ok: false, failure: await this.failureOf(error) };
    }
  }

  private async attemptLogin(typed: LoginRequest): Promise<LoginResult> {
    let request = typed;
    const named = (
      request.organisation ??
      (request.withoutDefaultOrganisation === true
        ? ''
        : this.environment.IDENTITY_DEFAULT_ORGANISATION)
    ).trim();
    if (named === '') {
      return this.answeredInScope(NO_ORGANISATION_SCOPE, request, () =>
        this.signInWithoutOrganisation(request),
      );
    }
    const tenantId = await this.organisation(request.organisation);
    if (tenantId === undefined) {
      return { ok: false, failure: { kind: 'unknown-organisation' } };
    }

    // An employee number signs in as its account (ADR-0015): from here on this is that account's
    // sign-in, with its own password check, lockout counter and two-step, exactly as if its address
    // had been typed. A number nobody here has becomes an identifier no account has.
    // Trimmed here, because the directory finds the account by the trimmed, lowercased identifier
    // while Platform 2.4.1 keys the lockout by the lowercased one only: `" victim@x"` found the same
    // account under a fresh lockout counter, so every respelling handed back a full set of guesses.
    const typedNumber = request.identifier.trim();
    const byNumber = !isAddress(typedNumber);
    // A number that failed `numberFailureCap` times lately signs in as nobody (review M-2): its
    // guesses stop reaching the account's own lockout counter, so walking a company's numbers
    // cannot lock its people out of signing in with their address.
    const capped = byNumber && (await this.numberFailures(tenantId, typedNumber)) >= this.numberCap;
    const identifier = capped
      ? `employee-number:${typedNumber.toLowerCase().slice(0, 64)}`
      : await signInIdentifier(this.prisma, tenantId, request.identifier);
    request = { ...request, identifier };
    if (byNumber) {
      const result = await this.signInAs(tenantId, identifier, request);
      if (result.ok) await this.clearNumberFailures(tenantId, typedNumber);
      else if (result.failure.kind === 'invalid-credentials') {
        await this.countNumberFailure(tenantId, typedNumber);
      }
      return result;
    }
    return this.signInAs(tenantId, identifier, request);
  }

  /** Failures of this typed number in this organisation within the lockout window. */
  private async numberFailures(tenantId: TenantId, typed: string): Promise<number> {
    return (await this.security.cache.get<number>(this.numberKey(tenantId, typed))) ?? 0;
  }

  private async countNumberFailure(tenantId: TenantId, typed: string): Promise<void> {
    await this.security.cache
      .increment(this.numberKey(tenantId, typed), 1, { ttl: this.numberWindow })
      .catch(() => 0);
  }

  private async clearNumberFailures(tenantId: TenantId, typed: string): Promise<void> {
    await this.security.cache.delete(this.numberKey(tenantId, typed)).catch(() => false);
  }

  private numberKey(tenantId: TenantId, typed: string): string {
    return cacheKey('auth', 'number-failures', tenantId, sha256Hex(typed.toLowerCase()));
  }

  /**
   * At most half the account lockout, so number guesses alone, even with the person's own typos in
   * the same window, never lock an account (security review L-6).
   */
  private get numberCap(): number {
    return Math.max(1, Math.floor(this.environment.MUNAXA_LOGIN_MAX_ATTEMPTS / 2));
  }

  /** At least Platform's 15-minute attempt window, however short the lockout (review L-6). */
  private get numberWindow(): number {
    return Math.max(this.environment.MUNAXA_LOGIN_LOCKOUT, 15 * 60 * 1000);
  }

  private async signInAs(
    tenantId: TenantId,
    identifier: string,
    request: LoginRequest,
  ): Promise<LoginResult> {
    // A linked membership (ADR-0010) has no password of its own: the person's home credential is
    // checked, with the home's lockout counter, and the session is this organisation's.
    const member = await this.security.directory.findByIdentifier(tenantId, identifier);
    const home =
      member === undefined ? undefined : await this.security.homes.home(tenantId, member.userId);
    if (member !== undefined && home?.linked === true) {
      return this.answeredInScope(tenantId, request, async () => {
        let proven;
        try {
          proven = provenBy(
            await this.security.login.authenticate(
              identifier,
              request.password,
              this.loginContext(home.tenantId, request),
            ),
          );
        } catch (error) {
          return { ok: false, failure: await this.failureOf(error) };
        }
        return this.continueAs(
          proven,
          { tenantId, userId: member.userId },
          { tenantId: home.tenantId, userId: home.userId },
          request,
        );
      });
    }

    let outcome;
    try {
      outcome = await this.security.login.authenticate(
        identifier,
        request.password,
        this.loginContext(tenantId, request),
      );
    } catch (error) {
      return { ok: false, failure: await this.failureOf(error) };
    }

    // The password is right. This organisation may still ask this person for their passkey
    // instead (ADR-0018); checked before a second-factor challenge, so none is issued for it.
    if (
      outcome.status !== 'password-change-required' &&
      (await this.rules.passwordRefused(
        { tenantId, userId: outcome.account.userId },
        { tenantId, userId: outcome.account.userId },
      ))
    ) {
      return { ok: false, failure: { kind: 'passkey-required' } };
    }

    if (outcome.status === 'mfa-required') {
      // No session and no token yet: only a short-lived challenge the MFA routes can redeem. With
      // MFA unavailable (no key ring, development only) there is nothing to redeem it with, so the
      // sign-in is refused — never admitted without the factor.
      if (this.security.mfa === undefined) {
        return { ok: false, failure: { kind: 'mfa-required' } };
      }
      const kind = outcome.account.mfaEnrolled ? 'verify' : 'enroll';
      return this.challenge(
        kind,
        tenantId,
        outcome.account.userId,
        outcome.account.tokenVersion,
        request,
      );
    }
    if (outcome.status === 'password-change-required') {
      return { ok: false, failure: { kind: 'password-change-required' } };
    }

    const { account } = outcome;
    return this.completeSignIn({
      tenantId,
      userId: account.userId,
      tokenVersion: account.tokenVersion,
      authMethods: outcome.authMethods,
      mfaSatisfied: false,
      ipAddress: request.ipAddress,
      userAgent: request.userAgent,
    });
  }

  /**
   * A sign-in whose password is checked at another organisation's home answers lockout from a
   * counter kept for the scope the request named, the same for every address (review R-1, R-2;
   * `address-lockout.ts`). The home's own lockout is reported as a wrong password, after the same
   * hash work a wrong password costs, so neither its timing nor its status tells anybody where the
   * person belongs.
   */
  private async answeredInScope(
    scope: string,
    request: LoginRequest,
    run: () => Promise<LoginResult>,
  ): Promise<LoginResult> {
    const lockout = this.security.addressLockout;
    const identifier = request.identifier.trim();
    const wait = await lockout.locked(scope, identifier);
    if (wait !== undefined) {
      return { ok: false, failure: { kind: 'rate-limited', retryAfterSeconds: wait } };
    }
    const result = await run();
    if (result.ok) {
      await lockout.clear(scope, identifier);
      return result;
    }
    switch (result.failure.kind) {
      case 'rate-limited':
        await defaultPasswordHasher.verify(
          request.password,
          await dummyPasswordHash(defaultPasswordHasher),
        );
        await lockout.recordFailure(scope, identifier);
        return { ok: false, failure: { kind: 'invalid-credentials' } };
      case 'invalid-credentials':
        await lockout.recordFailure(scope, identifier);
        return result;
      case 'mfa-required':
      case 'choose-organisation':
      case 'password-change-required':
      case 'passkey-required':
        await lockout.clear(scope, identifier);
        return result;
      default:
        return result;
    }
  }

  private loginContext(tenantId: TenantId, request: LoginRequest) {
    return {
      tenantId,
      correlationId: request.correlationId,
      ...(request.ipAddress === undefined ? {} : { ipAddress: request.ipAddress }),
      ...(request.userAgent === undefined ? {} : { userAgent: request.userAgent }),
    };
  }

  private async challenge(
    kind: 'verify' | 'enroll',
    tenantId: TenantId,
    userId: UserId,
    tokenVersion: number,
    request: { readonly userAgent?: string | undefined },
  ): Promise<LoginResult> {
    const issued = await this.security.mfaChallenges.issue({
      kind,
      tenantId,
      userId,
      tokenVersion,
      userAgent: request.userAgent,
    });
    return {
      ok: false,
      failure: {
        kind: 'mfa-required',
        challenge: { token: issued.token, kind, ttlMs: this.security.mfaChallenges.ttlOf(kind) },
      },
    };
  }

  /**
   * The person proved their home credential; now sign them in to one organisation they belong to.
   *
   * The organisation's own rules apply here, not the home's: its membership must be active, and a
   * second factor is owed when the home credential has one, when the password check already said
   * so, or when this organisation's policy requires one for the roles held **here**. A factor owed
   * becomes a challenge for this membership (verified against the home's factor by `MfaFlowService`);
   * otherwise the session is created for this membership.
   */
  private async continueAs(
    proven: ProvenCredential | 'password-change-required',
    target: { readonly tenantId: TenantId; readonly userId: UserId },
    home: { readonly tenantId: TenantId; readonly userId: UserId },
    request: {
      readonly ipAddress?: string | undefined;
      readonly userAgent?: string | undefined;
    },
  ): Promise<LoginResult> {
    if (proven === 'password-change-required') {
      return { ok: false, failure: { kind: 'password-change-required' } };
    }
    const member = await this.security.directory.findById(target.tenantId, target.userId);
    if (member === undefined || member.status !== 'active') {
      return { ok: false, failure: { kind: 'invalid-credentials' } };
    }
    // A passkey is a second factor in itself (ADR-0018, owner rule 1): the phone, and the
    // fingerprint, face or screen lock that unlocked it. Nothing more is asked.
    if (proven.authMethods.includes('passkey')) {
      return this.completeSignIn({
        tenantId: target.tenantId,
        userId: target.userId,
        tokenVersion: member.tokenVersion,
        authMethods: proven.authMethods,
        mfaSatisfied: true,
        ipAddress: request.ipAddress,
        userAgent: request.userAgent,
      });
    }
    // The organisation signed in to decides whether this person's password still opens it.
    if (
      proven.authMethods.includes('password') &&
      (await this.rules.passwordRefused(target, home))
    ) {
      return { ok: false, failure: { kind: 'passkey-required' } };
    }
    const owed =
      proven.mfaOwed ||
      member.mfaEnrolled ||
      (await this.security.mfaPolicy.requires(target.tenantId, target.userId));
    if (owed) {
      if (this.security.mfa === undefined) {
        return { ok: false, failure: { kind: 'mfa-required' } };
      }
      return this.challenge(
        member.mfaEnrolled ? 'verify' : 'enroll',
        target.tenantId,
        target.userId,
        member.tokenVersion,
        request,
      );
    }
    return this.completeSignIn({
      tenantId: target.tenantId,
      userId: target.userId,
      tokenVersion: member.tokenVersion,
      authMethods: proven.authMethods,
      mfaSatisfied: false,
      ipAddress: request.ipAddress,
      userAgent: request.userAgent,
    });
  }

  /**
   * A sign-in that names no organisation, on a deployment with no default (ADR-0010).
   *
   * The address finds its credential (`identity_sign_in_home`); the password is checked there, with
   * that credential's own lockout; then the person goes straight to their only organisation, or picks
   * one of theirs. An address with no credential costs a real password check against a hash nobody
   * knows and gets the same refusal as a wrong password.
   */
  private async signInWithoutOrganisation(request: LoginRequest): Promise<LoginResult> {
    const identifier = request.identifier.trim();
    // An employee number means nothing without its organisation (ADR-0015), and an account with no
    // address is reached only through its number: neither is looked up here.
    const home = isAddress(identifier)
      ? await this.security.homes.signInHome(identifier)
      : undefined;
    if (home === undefined) {
      await defaultPasswordHasher.verify(
        request.password,
        await dummyPasswordHash(defaultPasswordHasher),
      );
      return { ok: false, failure: { kind: 'invalid-credentials' } };
    }
    let outcome;
    try {
      outcome = await this.security.login.authenticate(
        identifier,
        request.password,
        this.loginContext(home.tenantId, request),
      );
    } catch (error) {
      return { ok: false, failure: await this.failureOf(error) };
    }
    const proven = provenBy(outcome);
    if (proven === 'password-change-required') {
      return { ok: false, failure: { kind: 'password-change-required' } };
    }
    const memberships = (
      await this.security.homes.memberships(home.tenantId, outcome.account.userId)
    ).filter((membership) => membership.status === 'active');
    const only = memberships.length === 1 ? memberships[0] : undefined;
    if (only !== undefined) {
      return this.continueAs(
        proven,
        { tenantId: only.tenantId, userId: only.accountId },
        { tenantId: home.tenantId, userId: outcome.account.userId },
        request,
      );
    }
    if (memberships.length === 0) {
      return { ok: false, failure: { kind: 'invalid-credentials' } };
    }
    const issued = await this.security.organisationChoices.issue({
      homeTenantId: home.tenantId,
      homeUserId: outcome.account.userId,
      homeTokenVersion: outcome.account.tokenVersion,
      mfaOwed: proven.mfaOwed,
      authMethods: proven.authMethods,
      userAgent: request.userAgent,
    });
    return {
      ok: false,
      failure: {
        kind: 'choose-organisation',
        token: issued.token,
        ttlMs: issued.ttlMs,
        organisations: memberships.map((membership) => ({
          key: membership.organisationKey,
          name: membership.organisationName,
        })),
      },
    };
  }

  /**
   * Sign in with a passkey that `PasskeyService` has already verified (ADR-0018): the person proved
   * their home credential with it, and nothing else is asked, a second factor included. Then, as
   * after a password, the organisation they named (an app that remembers it, a product page that
   * carries it), their only one, or a choice among theirs.
   */
  public async passkeySignIn(input: {
    readonly home: { readonly tenantId: TenantId; readonly userId: UserId };
    readonly organisation?: string | undefined;
    readonly ipAddress?: string | undefined;
    readonly userAgent?: string | undefined;
  }): Promise<LoginResult> {
    try {
      const account = await this.security.directory.findById(
        input.home.tenantId,
        input.home.userId,
      );
      if (account === undefined || account.status !== 'active') {
        return { ok: false, failure: { kind: 'invalid-credentials' } };
      }
      const proven: ProvenCredential = { mfaOwed: false, authMethods: ['passkey'] };
      const memberships = (
        await this.security.homes.memberships(input.home.tenantId, input.home.userId)
      ).filter((membership) => membership.status === 'active');
      const wanted = input.organisation?.trim().toLowerCase();
      const target =
        wanted !== undefined && wanted !== ''
          ? memberships.find((membership) => membership.organisationKey.toLowerCase() === wanted)
          : memberships.length === 1
            ? memberships[0]
            : undefined;
      if (target !== undefined) {
        return await this.continueAs(
          proven,
          { tenantId: target.tenantId, userId: target.accountId },
          input.home,
          input,
        );
      }
      if ((wanted !== undefined && wanted !== '') || memberships.length === 0) {
        return { ok: false, failure: { kind: 'invalid-credentials' } };
      }
      const issued = await this.security.organisationChoices.issue({
        homeTenantId: input.home.tenantId,
        homeUserId: input.home.userId,
        homeTokenVersion: account.tokenVersion,
        mfaOwed: false,
        authMethods: proven.authMethods,
        userAgent: input.userAgent,
      });
      return {
        ok: false,
        failure: {
          kind: 'choose-organisation',
          token: issued.token,
          ttlMs: issued.ttlMs,
          organisations: memberships.map((membership) => ({
            key: membership.organisationKey,
            name: membership.organisationName,
          })),
        },
      };
    } catch (error) {
      return { ok: false, failure: await this.failureOf(error) };
    }
  }

  /** The organisations offered by a choice still pending in this browser (to draw the list). */
  public async pendingChoice(
    token: string | undefined,
    userAgent: string | undefined,
  ): Promise<readonly OrganisationChoice[] | undefined> {
    const record = await this.security.organisationChoices.peek(token, userAgent);
    if (record === undefined) return undefined;
    return (await this.security.homes.memberships(record.homeTenantId, record.homeUserId))
      .filter((membership) => membership.status === 'active')
      .map((membership) => ({
        key: membership.organisationKey,
        name: membership.organisationName,
      }));
  }

  /**
   * The person picked an organisation after a sign-in that named none. The choice is spent first;
   * the home credential must still be the one whose password was proven (same version, active), and
   * the organisation one of the person's active memberships now.
   */
  public async chooseOrganisation(input: {
    readonly token: string | undefined;
    readonly organisation: string;
    readonly ipAddress?: string | undefined;
    readonly userAgent?: string | undefined;
  }): Promise<LoginResult> {
    try {
      const record = await this.security.organisationChoices.take(input.token, input.userAgent);
      if (record === undefined) return { ok: false, failure: { kind: 'choice-expired' } };
      const home = await this.security.directory.findById(record.homeTenantId, record.homeUserId);
      if (
        home === undefined ||
        home.status !== 'active' ||
        home.tokenVersion !== record.homeTokenVersion
      ) {
        return { ok: false, failure: { kind: 'invalid-credentials' } };
      }
      const wanted = input.organisation.trim().toLowerCase();
      const target = (
        await this.security.homes.memberships(record.homeTenantId, record.homeUserId)
      ).find(
        (membership) =>
          membership.status === 'active' && membership.organisationKey.toLowerCase() === wanted,
      );
      if (target === undefined) return { ok: false, failure: { kind: 'invalid-credentials' } };
      return await this.continueAs(
        { mfaOwed: record.mfaOwed, authMethods: record.authMethods },
        { tenantId: target.tenantId, userId: target.accountId },
        { tenantId: record.homeTenantId, userId: record.homeUserId },
        input,
      );
    } catch (error) {
      return { ok: false, failure: await this.failureOf(error) };
    }
  }

  /** The organisations the signed-in person belongs to, for the switcher. */
  public async organisations(
    accessToken: string | undefined,
  ): Promise<OrganisationsView | undefined> {
    const resolved = await resolvePrincipal(this.security, accessToken);
    if (!resolved.ok) return undefined;
    const { tenantId, userId } = resolved.principal;
    const memberships = (await this.security.homes.memberships(tenantId, userId)).filter(
      (membership) => membership.status === 'active',
    );
    const current = memberships.find((membership) => membership.tenantId === tenantId);
    if (current === undefined) return undefined;
    return {
      current: current.organisationKey,
      organisations: memberships.map((membership) => ({
        key: membership.organisationKey,
        name: membership.organisationName,
        current: membership.tenantId === tenantId,
      })),
    };
  }

  /**
   * Move this browser's session to another organisation the same person belongs to, without asking
   * for the password again (ADR-0010) — the way Slack and Microsoft switch.
   *
   * What makes that safe:
   *
   * - The target is found among the memberships of **the session's own account's person**, never
   *   from anything the request names but a key, and must be active.
   * - The new session proves exactly what the old one did: the same methods, the same second-factor
   *   flag, and the **same start and absolute end**. Switching back and forth can never make a session
   *   newer, longer, or more trusted than the sign-in it came from.
   * - When the target owes a second factor this session did not prove (its policy, or a factor the
   *   person has enrolled since), nothing is switched: the person signs in there (`sign-in-required`).
   * - The old session ends, so one browser holds one live session.
   */
  public async switchOrganisation(input: {
    readonly accessToken: string | undefined;
    readonly organisation: string;
    readonly ipAddress?: string | undefined;
    readonly userAgent?: string | undefined;
  }): Promise<LoginResult> {
    try {
      const resolved = await resolvePrincipal(this.security, input.accessToken);
      if (!resolved.ok) return { ok: false, failure: { kind: 'invalid-credentials' } };
      return await this.switchPrincipal(resolved.principal, input.organisation, input);
    } catch (error) {
      return { ok: false, failure: await this.failureOf(error) };
    }
  }

  /** `switchOrganisation` for a principal already resolved (the OIDC provider's authorize). */
  public async switchPrincipal(
    principal: Principal,
    organisation: string,
    request: { readonly ipAddress?: string | undefined; readonly userAgent?: string | undefined },
  ): Promise<LoginResult> {
    const wanted = organisation.trim().toLowerCase();
    const target = (
      await this.security.homes.memberships(principal.tenantId, principal.userId)
    ).find(
      (membership) =>
        membership.status === 'active' && membership.organisationKey.toLowerCase() === wanted,
    );
    if (target === undefined) return { ok: false, failure: { kind: 'invalid-credentials' } };
    if (target.tenantId === principal.tenantId) {
      return { ok: false, failure: { kind: 'invalid-credentials' } };
    }
    const member = await this.security.directory.findById(target.tenantId, target.accountId);
    if (member === undefined || member.status !== 'active') {
      return { ok: false, failure: { kind: 'invalid-credentials' } };
    }
    const owed =
      member.mfaEnrolled ||
      (await this.security.mfaPolicy.requires(target.tenantId, target.accountId));
    if (owed && !principal.session.mfaSatisfied) {
      return {
        ok: false,
        failure: { kind: 'sign-in-required', organisation: target.organisationKey },
      };
    }
    // A session a password opened does not carry the person into an organisation that asks them
    // for their passkey (ADR-0018): they sign in there with it.
    if (!principal.session.authMethods.includes('passkey')) {
      const home = await this.security.homes.home(principal.tenantId, principal.userId);
      if (
        home === undefined ||
        (await this.rules.passwordRefused(
          { tenantId: target.tenantId, userId: target.accountId },
          { tenantId: home.tenantId, userId: home.userId },
        ))
      ) {
        return {
          ok: false,
          failure: { kind: 'sign-in-required', organisation: target.organisationKey },
        };
      }
    }

    const session = await this.security.sessions.create({
      tenantId: target.tenantId,
      userId: target.accountId,
      authMethods: principal.session.authMethods,
      mfaSatisfied: principal.session.mfaSatisfied,
      tokenVersion: member.tokenVersion,
      ...(request.ipAddress === undefined ? {} : { ipAddress: request.ipAddress }),
      ...(request.userAgent === undefined ? {} : { userAgent: request.userAgent }),
    });
    const absolute = Math.min(session.absoluteExpiresAt, principal.session.absoluteExpiresAt);
    await this.prisma.withTenant(target.tenantId, (tx) =>
      tx.identitySession.updateMany({
        where: { tenantId: target.tenantId, id: session.id },
        data: {
          createdAt: new Date(principal.session.createdAt),
          absoluteExpiresAt: new Date(absolute),
          idleExpiresAt: new Date(Math.min(session.idleExpiresAt, absolute)),
        },
      }),
    );
    // The old session ends before the new one is handed out; if that fails, the switch fails and
    // the new session (never issued) is unusable, rather than two live sessions (review R-9).
    await this.security.revocation.revokeSession(
      principal.tenantId,
      principal.userId,
      principal.sessionId,
      'logout',
    );
    return this.issue(
      target.tenantId,
      target.accountId,
      member.tokenVersion,
      session.id,
      undefined,
      {
        authMethods: session.authMethods,
        mfaSatisfied: session.mfaSatisfied,
      },
    );
  }

  /**
   * Create the session and mint its tokens. The one place a sign-in becomes a session — after a
   * password alone (no factor required), or after `MfaFlowService` has redeemed a challenge, in
   * which case the methods actually used and `mfaSatisfied: true` are recorded on the session and
   * carried into the token's `amr` and `mfa` claims.
   */
  public async completeSignIn(input: {
    readonly tenantId: TenantId;
    readonly userId: UserId;
    readonly tokenVersion: number;
    readonly authMethods: readonly AuthMethod[];
    readonly mfaSatisfied: boolean;
    readonly ipAddress?: string | undefined;
    readonly userAgent?: string | undefined;
  }): Promise<LoginResult> {
    const session = await this.security.sessions.create({
      tenantId: input.tenantId,
      userId: input.userId,
      authMethods: input.authMethods,
      mfaSatisfied: input.mfaSatisfied,
      tokenVersion: input.tokenVersion,
      ...(input.ipAddress === undefined ? {} : { ipAddress: input.ipAddress }),
      ...(input.userAgent === undefined ? {} : { userAgent: input.userAgent }),
    });

    return this.issue(input.tenantId, input.userId, input.tokenVersion, session.id, undefined, {
      authMethods: session.authMethods,
      mfaSatisfied: session.mfaSatisfied,
    });
  }

  /** Rotate a session. Classified end to end for the same reason `login` is. */
  public async refresh(request: RefreshRequest): Promise<LoginResult> {
    try {
      return await this.attemptRefresh(request);
    } catch (error) {
      return { ok: false, failure: await this.failureOf(error) };
    }
  }

  private async attemptRefresh(request: RefreshRequest): Promise<LoginResult> {
    const tenantId = await this.organisation(request.organisation);
    if (tenantId === undefined) {
      return { ok: false, failure: { kind: 'unknown-organisation' } };
    }

    let rotation;
    try {
      // Reuse detection lives here: a token that has already been rotated revokes its whole
      // lineage inside `rotate`, and the caller sees a refusal rather than a new token.
      rotation = await this.security.refreshTokens.rotate(tenantId, request.refreshToken);
    } catch {
      return { ok: false, failure: { kind: 'invalid-credentials' } };
    }

    const { record } = rotation.issued;
    const sessionId = record.sessionId;

    // Identity binds every lineage to a session at sign-in. One without a session is a lineage no
    // user can see in their session list or sign out, so it is refused rather than honoured.
    if (sessionId === undefined) {
      await this.security.refreshTokens.revokeFamily(tenantId, record.familyId, 'admin-revoked');
      return { ok: false, failure: { kind: 'invalid-credentials' } };
    }

    // The account first, because its *current* token version is what everything else is held to.
    // A reset, a disablement or an MFA removal bumps it; a lineage minted before the bump is dead,
    // and so is the session it belonged to. Comparing the refresh record with the session — both
    // copied from the account at sign-in — would compare two copies of the old value and pass.
    const account = await this.security.directory.findById(tenantId, record.userId);
    if (
      account === undefined ||
      account.status !== 'active' ||
      account.tokenVersion !== record.tokenVersion
    ) {
      const reason =
        account !== undefined && account.status === 'active'
          ? 'password-changed'
          : 'account-disabled';
      await this.security.revocation.revokeSession(tenantId, record.userId, sessionId, reason);
      await this.security.refreshTokens.revokeFamily(tenantId, record.familyId, reason);
      return { ok: false, failure: { kind: 'invalid-credentials' } };
    }

    // The session is re-checked on every rotation. A refresh is the one moment a revoked session
    // can be caught before the access token's lifetime runs out, and rotation must never be a way
    // to bring a revoked session back: the new token in this lineage dies here on its first use.
    const validation = await this.security.sessions.validate(tenantId, sessionId, {
      tokenVersion: account.tokenVersion,
    });
    if (!validation.valid || validation.session.userId !== record.userId) {
      await this.security.refreshTokens.revokeFamily(
        tenantId,
        record.familyId,
        validation.valid ? 'token-reuse' : validation.reason,
      );
      return { ok: false, failure: { kind: 'invalid-credentials' } };
    }

    // `touch` re-reads the row, and the store writes only an unrevoked one, so a revocation that
    // committed after the check above is caught here as well and is a refusal too. What remains is
    // the gap between touch's own read and the mint below: a revocation landing inside it lets one
    // access token out, which every Identity route then refuses (`resolvePrincipal` validates the
    // session) and which no refresh can extend, because this lineage's next rotation fails above.
    const touched = await this.security.sessions.touch(tenantId, sessionId, {
      ...(request.ipAddress === undefined ? {} : { ipAddress: request.ipAddress }),
      ...(request.userAgent === undefined ? {} : { userAgent: request.userAgent }),
    });
    if (touched === undefined) {
      await this.security.refreshTokens.revokeFamily(tenantId, record.familyId, 'logout');
      return { ok: false, failure: { kind: 'invalid-credentials' } };
    }

    return this.issue(
      tenantId,
      account.userId,
      account.tokenVersion,
      sessionId,
      rotation.issued.token,
      // The factors are the session's, fixed at sign-in; a refresh can neither add nor drop one.
      {
        authMethods: validation.session.authMethods,
        mfaSatisfied: validation.session.mfaSatisfied,
      },
    );
  }

  /**
   * Ends the session and its refresh lineage. Never fails because a token has expired, and never
   * fails at all from the caller's point of view: signing out twice, or signing out with no
   * session, is the same success.
   *
   * The access token must be one Identity signed — its expiry is the only check relaxed (see
   * `verifiedClaimsIgnoringExpiry`). This used to read the token with `decodeUnsafe`, which meant a
   * forged token naming somebody else's `sid` signed that person out. Now nothing happens on the
   * strength of a token Identity did not issue.
   */
  public async logout(input: {
    readonly refreshToken?: string | undefined;
    readonly accessToken?: string | undefined;
    /** The organisation key, for a sign-out that has only a refresh token (a phone app). */
    readonly organisation?: string | undefined;
  }): Promise<void> {
    const claims = verifiedClaimsIgnoringExpiry(this.security, input.accessToken);
    const tenantId = claims?.tid;

    if (tenantId === undefined && input.refreshToken !== undefined) {
      await this.logoutByRefreshToken(input.refreshToken, input.organisation);
      return;
    }

    if (tenantId !== undefined && input.refreshToken !== undefined) {
      await this.security.refreshTokens
        .revoke(tenantId, input.refreshToken, 'logout')
        .catch(() => false);
    }
    if (tenantId !== undefined && claims?.sid !== undefined) {
      // The session row and every refresh token bound to it, in one transaction.
      await this.security.revocation
        .revokeSession(tenantId, claims.sub as UserId, claims.sid as SessionId, 'logout')
        .catch(() => false);
    }
  }

  /**
   * A sign-out that carries only a refresh token: a phone app holds its access token in memory
   * only, so after a restart (or offline) it has none. Without this the token was revoked on the
   * phone alone and the session stayed live at Identity (security review L-1, 13 Dec 2026).
   *
   * The token is redeemed once to learn its session, and the session is then ended with every
   * refresh token bound to it. Only the token's holder can do this, and it ends only that holder's
   * own session. A token already used is a replay: rotation itself ends the lineage and the session.
   */
  private async logoutByRefreshToken(
    refreshToken: string,
    organisation: string | undefined,
  ): Promise<void> {
    if (organisation === undefined) return;
    const tenantId = await this.organisation(organisation).catch(() => undefined);
    if (tenantId === undefined) return;
    let record;
    try {
      record = (await this.security.refreshTokens.rotate(tenantId, refreshToken)).issued.record;
    } catch {
      return;
    }
    if (record.sessionId === undefined) {
      await this.security.refreshTokens
        .revokeFamily(tenantId, record.familyId, 'logout')
        .catch(() => undefined);
      return;
    }
    await this.security.revocation
      .revokeSession(tenantId, record.userId, record.sessionId, 'logout')
      .catch(() => false);
  }

  /** The minimum a signed-in browser may be told about itself. Never a token, never a permission set. */
  public async session(
    accessToken: string | undefined,
  ): Promise<
    | { readonly signedIn: false }
    | { readonly signedIn: true; readonly subject: string; readonly expiresAt: number }
  > {
    try {
      // The same gate every authenticated route uses: a revoked session, a disabled account or a
      // token minted before a version bump all read as signed out here too.
      const resolved = await resolvePrincipal(this.security, accessToken);
      if (!resolved.ok) return { signedIn: false };
      const { claims } = resolved.principal;
      return { signedIn: true, subject: claims.sub, expiresAt: claims.exp * 1_000 };
    } catch {
      return { signedIn: false };
    }
  }

  /**
   * Resolve permissions, then mint. The order is the contract.
   */
  private async issue(
    tenantId: TenantId,
    userId: UserId,
    tokenVersion: number,
    sessionId: SessionId | undefined,
    existingRefresh?: string,
    factors?: { readonly authMethods: readonly string[]; readonly mfaSatisfied: boolean },
  ): Promise<LoginResult> {
    const resolved = await this.security.resolver.resolve(tenantId, userId);

    const access = this.security.tokens.issueAccessToken({
      subject: userId,
      tenantId,
      tokenVersion,
      // ADR-0009: a product that resolves its grants by introspection (Munaxa Work) does not have
      // them in the token unless the deployment asks for the previous behaviour.
      permissions: tokenGrants(
        resolved.permissions,
        this.environment.IDENTITY_TOKEN_PRODUCT_GRANTS,
      ),
      ...(sessionId === undefined ? {} : { sessionId }),
      ...(factors === undefined
        ? {}
        : { authMethods: factors.authMethods, mfaSatisfied: factors.mfaSatisfied }),
    });

    // Never hand a browser a cookie it will drop in silence. Checked before a refresh token is
    // issued, so a refused sign-in leaves no lineage behind; the session row is revoked here.
    const bytes = sessionCookieBytes(access.token, this.environment.SESSION_COOKIE_MAX_AGE);
    if (bytes > SESSION_COOKIE_LIMIT_BYTES) {
      if (sessionId !== undefined) {
        await this.security.revocation
          .revokeSession(tenantId, userId, sessionId, 'session-too-large')
          .catch(() => false);
      }
      return { ok: false, failure: { kind: 'session-too-large', accountId: userId, bytes } };
    }

    const refresh =
      existingRefresh ??
      (
        await this.security.refreshTokens.issue({
          tenantId,
          userId,
          tokenVersion,
          ...(sessionId === undefined ? {} : { sessionId }),
        })
      ).token;

    return { ok: true, access: access.token, refresh, claims: access.claims };
  }

  /**
   * Decide what a thrown sign-in error actually was.
   *
   * Platform's authentication errors are a closed vocabulary — `AUTH_INVALID_CREDENTIALS`,
   * `AUTH_ACCOUNT_DISABLED`, `AUTH_ACCOUNT_LOCKED`, the MFA and password-policy codes. Anything
   * outside it is not an authentication outcome at all; it is the machinery underneath having
   * failed. So rather than pattern-matching connection errors by message — which is guesswork that
   * rots the first time a driver rewords something — an unrecognised error is answered by *asking
   * the dependencies whether they are alive*. That is deterministic, and it costs one round trip
   * on a path that has already failed.
   *
   * It never fails open. When every dependency answers and the error is still unrecognised, the
   * caller gets the same generic refusal as a wrong password: an unexplained failure inside the
   * security stack is a refusal, not a pass.
   */
  private async failureOf(error: unknown): Promise<LoginFailure> {
    if (isPlatformError(error) && error.code === 'AUTH_ACCOUNT_LOCKED') {
      // The one refusal that is not generic, and has to be: a caller being throttled needs to know
      // to stop, and that they are being throttled reveals nothing about whether the account exists
      // — lockout is keyed by a digest of the identifier precisely so a guess at an address that
      // does not exist is throttled too.
      const retry = (error.details as { retryAfterSeconds?: number } | undefined)
        ?.retryAfterSeconds;
      return { kind: 'rate-limited', retryAfterSeconds: retry ?? 900 };
    }

    if (isPlatformError(error) && AUTHENTICATION_OUTCOMES.has(error.code)) {
      return { kind: 'invalid-credentials' };
    }

    if (!(await this.security.cacheReachable())) {
      return { kind: 'dependency-unavailable', dependency: 'cache' };
    }
    if (!(await this.databaseReachable())) {
      return { kind: 'dependency-unavailable', dependency: 'database' };
    }

    return { kind: 'invalid-credentials' };
  }

  private async databaseReachable(): Promise<boolean> {
    try {
      await this.prisma.$queryRaw`select 1`;
      return true;
    } catch {
      return false;
    }
  }
}

/**
 * Every credential failure looks the same from outside.
 *
 * A wrong password, an unknown identifier and a disabled account are one answer, because any
 * difference between them is an oracle: it tells somebody enumerating addresses which ones are
 * real. Rate limiting is the exception and has to be — a caller who is being throttled needs to
 * know to stop, and the fact that they are being throttled reveals nothing about the account.
 */
