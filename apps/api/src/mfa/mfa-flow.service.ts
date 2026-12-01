import { Inject, Injectable } from '@nestjs/common';
import { anonymousAuditEvent } from '@munaxa/audit';
import { defaultPasswordHasher, dummyPasswordHash, recoveryCode, sha256Hex } from '@munaxa/crypto';
import {
  isPlatformError,
  toCorrelationId,
  type AuthMethod,
  type SecurityEventName,
  type TenantId,
  type UserId,
} from '@munaxa/types';
import type { IdentityEnvironment } from '@identity/config';

import { AuthService, type LoginResult } from '../auth/auth.service.js';
import { resolvePrincipal, type Principal } from '../auth/principal.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, SECURITY_STACK } from '../tokens.js';
import type { ChallengeRecord } from './mfa-challenges.js';
import type { IdentityMfa } from './mfa-runtime.js';

/**
 * The MFA flows: the sign-in challenge, enrollment, reauthentication, recovery codes, removal.
 *
 * Every TOTP and recovery-code check is Platform's `MfaService` (via `IdentityMfa`); this class
 * decides *who may ask* and *what happens after*. The rules it enforces:
 *
 * - A pending challenge is never a credential. It is redeemed here, once, and only then does
 *   `AuthService.completeSignIn` create a session — with the methods actually used and
 *   `mfaSatisfied: true`.
 * - An `enroll` challenge admits to enrollment and nothing else, and only for an account with no
 *   active factor.
 * - Enrolling through a session, replacing, removing and regenerating recovery codes all require a
 *   recent reauthentication of that session; the marker is spent by the change it authorised.
 * - Wrong answers count against the challenge and against the account; either limit ends the
 *   attempt. Nothing returned or logged ever contains a secret, a code or a token.
 */

export type Actor =
  | { readonly via: 'session'; readonly principal: Principal }
  | { readonly via: 'challenge'; readonly token: string; readonly record: ChallengeRecord };

export type MfaRefusal =
  | 'unauthenticated'
  | 'expired'
  | 'invalid'
  | 'locked'
  | 'reauth-required'
  | 'not-enrolled'
  | 'already-enrolled'
  | 'required-by-policy'
  /** Both factors were right, but the session would not fit in a browser cookie (Work H-2). */
  | 'session-too-large'
  | 'unavailable';

export type Outcome<T> =
  { readonly ok: true; readonly value: T } | { readonly ok: false; readonly refusal: MfaRefusal };

const refuse = <T>(refusal: MfaRefusal): Outcome<T> => ({ ok: false, refusal });
const ok = <T>(value: T): Outcome<T> => ({ ok: true, value });

export interface RequestContext {
  readonly userAgent?: string | undefined;
  readonly ipAddress?: string | undefined;
  readonly correlationId: string;
}

/** `abcde fghij klmno`, `ABCDEFGHIJKLMNO` and `abcde-fghij-klmno` are the same code. */
export const normaliseRecoveryCode = (input: string): string => {
  const compact = input.toUpperCase().replaceAll(/[^A-Z0-9]/g, '');
  return compact.length === 15
    ? `${compact.slice(0, 5)}-${compact.slice(5, 10)}-${compact.slice(10)}`
    : input.trim().toUpperCase();
};

/** A six-digit code, possibly typed with a space in the middle. */
const normaliseTotp = (input: string): string => input.replaceAll(/\s/g, '');

@Injectable()
export class MfaFlowService {
  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    private readonly auth: AuthService,
  ) {}

  public get available(): boolean {
    return this.security.mfa !== undefined;
  }

  public get challengeTtlSeconds(): Record<'verify' | 'enroll', number> {
    return {
      verify: Math.ceil(this.security.mfaChallenges.ttlOf('verify') / 1_000),
      enroll: Math.ceil(this.security.mfaChallenges.ttlOf('enroll') / 1_000),
    };
  }

  // -----------------------------------------------------------------------------------------------
  // Who is asking
  // -----------------------------------------------------------------------------------------------

  public async principal(accessToken: string | undefined): Promise<Principal | undefined> {
    const resolved = await resolvePrincipal(this.security, accessToken);
    return resolved.ok ? resolved.principal : undefined;
  }

  /**
   * A live challenge of `kind`, still matching the account it was issued for. A challenge whose
   * account was disabled, or whose token version moved (a password change or reset), is destroyed.
   */
  public async challenge(
    token: string | undefined,
    kind: 'verify' | 'enroll',
    context: RequestContext,
  ): Promise<Outcome<ChallengeRecord>> {
    const record = await this.security.mfaChallenges.peek(token, kind, context.userAgent);
    if (record === undefined || token === undefined) return refuse('expired');
    if (await this.security.mfaChallenges.exhausted(token)) return refuse('expired');
    const account = await this.security.directory.findById(record.tenantId, record.userId);
    if (
      account === undefined ||
      account.status !== 'active' ||
      account.tokenVersion !== record.tokenVersion ||
      (kind === 'verify' && !account.mfaEnrolled) ||
      (kind === 'enroll' && account.mfaEnrolled)
    ) {
      await this.security.mfaChallenges.consume(token);
      return refuse('expired');
    }
    // Locked: refused, but not deleted. A correct answer reserved before the lock may still be
    // redeeming this challenge; the lock alone keeps every later attempt out. Counted per
    // credential: a person in several organisations has one budget of wrong answers (ADR-0010).
    const credential = await this.credential(record.tenantId, record.userId);
    if (credential === undefined) {
      await this.security.mfaChallenges.consume(token);
      return refuse('expired');
    }
    if (await this.security.mfaFailures.locked(credential.tenantId, credential.userId)) {
      return refuse('locked');
    }
    return ok(record);
  }

  // -----------------------------------------------------------------------------------------------
  // Sign-in: redeem a `verify` challenge
  // -----------------------------------------------------------------------------------------------

  public async verifyChallenge(
    token: string | undefined,
    answer: { readonly code?: string | undefined; readonly recoveryCode?: string | undefined },
    context: RequestContext,
  ): Promise<Outcome<Extract<LoginResult, { ok: true }>>> {
    const mfa = this.security.mfa;
    if (mfa === undefined) return refuse('unavailable');
    const found = await this.challenge(token, 'verify', context);
    if (!found.ok) return found;
    const record = found.value;
    const { tenantId, userId } = record;
    // The factor is the person's: a linked membership is checked against its home's (ADR-0010).
    const credential = await this.credential(tenantId, userId);
    if (credential === undefined) return refuse('expired');

    // Reserve the attempt before checking the answer, so concurrent guesses cannot exceed either
    // limit (`reserve`).
    const reserved = await this.reserve(credential.tenantId, credential.userId, {
      token: token as string,
      record,
    });
    if (!reserved.ok) return reserved;
    const method = await this.checkFactor(mfa, credential.tenantId, credential.userId, answer);
    if (method === undefined) {
      return this.failed(tenantId, userId, context, 'sign-in', reserved.value);
    }

    // Exactly one redemption across the fleet. A correct answer that loses this race is refused:
    // the other request already created the session.
    if (!(await this.security.mfaChallenges.consume(token as string))) return refuse('expired');
    await this.security.mfaFailures.clear(credential.tenantId, credential.userId);

    const signedIn = await this.auth.completeSignIn({
      tenantId,
      userId,
      tokenVersion: record.tokenVersion,
      authMethods: [record.primary ?? 'password', method],
      mfaSatisfied: true,
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });
    if (!signedIn.ok) {
      return refuse(
        signedIn.failure.kind === 'session-too-large' ? 'session-too-large' : 'unavailable',
      );
    }
    await this.audit(tenantId, userId, context, 'auth.mfa.succeeded', 'success', {
      method,
      ...(method === 'recovery-code'
        ? {
            recoveryCodesRemaining: await mfa.store.remainingRecoveryCodes(
              credential.tenantId,
              credential.userId,
            ),
          }
        : {}),
    });
    return ok(signedIn);
  }

  // -----------------------------------------------------------------------------------------------
  // Reauthentication
  // -----------------------------------------------------------------------------------------------

  public async reauthenticate(
    principal: Principal,
    input: {
      readonly password: string;
      readonly code?: string | undefined;
      readonly recoveryCode?: string | undefined;
    },
    context: RequestContext,
  ): Promise<Outcome<{ readonly expiresInSeconds: number }>> {
    const { tenantId, userId, sessionId } = principal;
    // The password and factor are the person's home credential's (ADR-0010).
    const credential = await this.credential(tenantId, userId);
    if (credential === undefined) return refuse('unauthenticated');
    const reserved = await this.reserve(credential.tenantId, credential.userId);
    if (!reserved.ok) return reserved;

    const account = await this.security.directory.findById(credential.tenantId, credential.userId);
    // The same cost whether or not the account has a password, as at sign-in.
    const encoded = account?.passwordHash ?? (await dummyPasswordHash(defaultPasswordHasher));
    const passwordOk =
      (await defaultPasswordHasher.verify(input.password, encoded)) &&
      account?.passwordHash !== null &&
      account !== undefined;

    let factorOk = true;
    if (passwordOk && account.mfaEnrolled) {
      const mfa = this.security.mfa;
      factorOk =
        mfa !== undefined &&
        (await this.checkFactor(mfa, credential.tenantId, credential.userId, input)) !== undefined;
    }

    if (!passwordOk || !factorOk) {
      return this.failed(tenantId, userId, context, 'reauthentication', reserved.value);
    }
    await this.security.mfaFailures.clear(credential.tenantId, credential.userId);
    await this.security.reauthentication.record(tenantId, sessionId);
    return ok({ expiresInSeconds: Math.floor(this.environment.MFA_REAUTH_WINDOW / 1_000) });
  }

  /**
   * Whether the person's credential has a password here: an account that signs in only with
   * Microsoft or Google has none, and confirms it is them by signing in again instead.
   */
  public async hasPassword(principal: Principal): Promise<boolean> {
    const credential = await this.credential(principal.tenantId, principal.userId);
    if (credential === undefined) return false;
    const account = await this.security.directory.findById(credential.tenantId, credential.userId);
    return account?.passwordHash !== undefined && account.passwordHash !== null;
  }

  /** Whether `principal`'s session reauthenticated recently enough for a sensitive change. */
  public recentlyReauthenticated(principal: Principal): Promise<boolean> {
    return this.security.reauthentication.isRecent(
      principal.tenantId,
      principal.sessionId,
      principal.session.createdAt,
    );
  }

  // -----------------------------------------------------------------------------------------------
  // Enrollment
  // -----------------------------------------------------------------------------------------------

  public async startEnrollment(
    actor: Actor,
    context: RequestContext,
  ): Promise<Outcome<{ readonly secret: string; readonly uri: string }>> {
    const mfa = this.security.mfa;
    if (mfa === undefined) return refuse('unavailable');
    const { tenantId, userId } = subjectOf(actor);
    if (actor.via === 'session' && !(await this.recentlyReauthenticated(actor.principal))) {
      return refuse('reauth-required');
    }
    const credential = await this.credential(tenantId, userId);
    if (credential === undefined) return refuse('unauthenticated');
    if (await this.security.mfaFailures.locked(credential.tenantId, credential.userId)) {
      return refuse('locked');
    }

    const account = await this.security.directory.findById(tenantId, userId);
    if (account === undefined || account.status !== 'active') return refuse('unauthenticated');

    const started = await mfa
      .enroller(credential.tenantId, credential.userId)
      .beginTotpEnrollment(credential.tenantId, credential.userId, {
        issuer: this.environment.MFA_ISSUER,
        account: account.identifier,
      });
    void context;
    return ok(started);
  }

  public async confirmEnrollment(
    actor: Actor,
    code: string,
    context: RequestContext,
  ): Promise<
    Outcome<{
      readonly recoveryCodes: readonly string[];
      readonly signIn?: Extract<LoginResult, { ok: true }>;
    }>
  > {
    const mfa = this.security.mfa;
    if (mfa === undefined) return refuse('unavailable');
    const { tenantId, userId } = subjectOf(actor);
    if (actor.via === 'session' && !(await this.recentlyReauthenticated(actor.principal))) {
      return refuse('reauth-required');
    }
    const credential = await this.credential(tenantId, userId);
    if (credential === undefined) return refuse('unauthenticated');
    const replacing = await mfa
      .verifier(credential.tenantId, credential.userId)
      .isEnrolled(credential.tenantId, credential.userId);
    if (actor.via === 'challenge' && replacing) return refuse('already-enrolled');

    const reserved = await this.reserve(
      credential.tenantId,
      credential.userId,
      actor.via === 'challenge' ? { token: actor.token, record: actor.record } : undefined,
    );
    if (!reserved.ok) return reserved;

    let recoveryCodes: readonly string[];
    try {
      recoveryCodes = await mfa
        .enroller(credential.tenantId, credential.userId)
        .confirmTotpEnrollment(credential.tenantId, credential.userId, normaliseTotp(code));
    } catch (error) {
      if (isPlatformError(error) && error.code === 'AUTH_MFA_INVALID') {
        return this.failed(tenantId, userId, context, 'enrollment', reserved.value);
      }
      throw error;
    }

    // Platform's confirmation does not claim the TOTP step it accepted. Claim it now, through the
    // active factor that confirmation just created, so the same code cannot then be presented at
    // sign-in or reauthentication within its window.
    await mfa
      .verifier(credential.tenantId, credential.userId)
      .verifyTotpCode(credential.tenantId, credential.userId, normaliseTotp(code));
    await this.security.mfaFailures.clear(credential.tenantId, credential.userId);
    await this.audit(tenantId, userId, context, 'auth.mfa.enrolled', 'success', {
      method: 'totp',
      replaced: replacing,
    });
    // Sessions in the person's other organisations were established without this factor too.
    await this.revokeOtherMemberships(tenantId, userId, 'mfa-changed');

    if (actor.via === 'session') {
      // Every other session was established without this factor (or with the one it replaced).
      await this.security.revocation.revokeOtherSessions(
        tenantId,
        userId,
        actor.principal.sessionId,
        'mfa-changed',
      );
      await this.security.reauthentication.clear(tenantId, actor.principal.sessionId);
      return ok({ recoveryCodes });
    }

    // Enrollment during sign-in. Any session the account already holds was established without a
    // second factor (`mfaSatisfied: false`, typically from before enforcement was turned on); it
    // ends now, before the new session exists, so only the session that proved both factors lives.
    await this.security.revocation.revokeAllForUser(tenantId, userId, 'mfa-changed');

    // Enrollment during sign-in: the challenge is spent and the sign-in completes now, with both
    // factors proven. If another request already spent it, the factor stands but no session is
    // created here; the person signs in again normally.
    if (!(await this.security.mfaChallenges.consume(actor.token))) return ok({ recoveryCodes });
    const signedIn = await this.auth.completeSignIn({
      tenantId,
      userId,
      tokenVersion: actor.record.tokenVersion,
      authMethods: [actor.record.primary ?? 'password', 'totp'],
      mfaSatisfied: true,
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });
    return ok(signedIn.ok ? { recoveryCodes, signIn: signedIn } : { recoveryCodes });
  }

  // -----------------------------------------------------------------------------------------------
  // Recovery codes, removal, status
  // -----------------------------------------------------------------------------------------------

  /** Spends this session's confirmation without using it (the recovery-codes page, L5). */
  public async forgetReauthentication(principal: Principal): Promise<void> {
    await this.security.reauthentication.clear(principal.tenantId, principal.sessionId);
  }

  public async regenerateRecoveryCodes(
    principal: Principal,
    context: RequestContext,
  ): Promise<Outcome<{ readonly recoveryCodes: readonly string[] }>> {
    const mfa = this.security.mfa;
    if (mfa === undefined) return refuse('unavailable');
    const { tenantId, userId } = principal;
    if (!(await this.recentlyReauthenticated(principal))) return refuse('reauth-required');
    const credential = await this.credential(tenantId, userId);
    if (credential === undefined) return refuse('unauthenticated');
    if (
      !(await mfa
        .verifier(credential.tenantId, credential.userId)
        .isEnrolled(credential.tenantId, credential.userId))
    ) {
      return refuse('not-enrolled');
    }
    // Same generator and same hash as `MfaService.confirmTotpEnrollment`; Platform has no
    // regenerate method yet (ADR-0005). The store replaces the whole previous set atomically.
    const recoveryCodes = Array.from({ length: 10 }, () => recoveryCode());
    await mfa.store.saveRecoveryCodes(
      credential.tenantId,
      credential.userId,
      recoveryCodes.map((value) => sha256Hex(value)),
    );
    await this.security.reauthentication.clear(tenantId, principal.sessionId);
    await this.audit(tenantId, userId, context, 'auth.mfa.enrolled', 'success', {
      recoveryCodesRegenerated: true,
    });
    return ok({ recoveryCodes });
  }

  public async remove(principal: Principal, context: RequestContext): Promise<Outcome<null>> {
    const mfa = this.security.mfa;
    if (mfa === undefined) return refuse('unavailable');
    const { tenantId, userId } = principal;
    if (!(await this.recentlyReauthenticated(principal))) return refuse('reauth-required');
    const credential = await this.credential(tenantId, userId);
    if (credential === undefined) return refuse('unauthenticated');
    if (
      !(await mfa
        .verifier(credential.tenantId, credential.userId)
        .isEnrolled(credential.tenantId, credential.userId))
    ) {
      return refuse('not-enrolled');
    }
    // A required factor cannot be switched off by its holder. Replacing it is the supported path;
    // a lost device goes through the operator recovery procedure (docs/runbooks/mfa.md). The factor
    // is the person's, so a requirement in any organisation they belong to counts (ADR-0010).
    if (await this.requiredAnywhere(tenantId, userId)) {
      return refuse('required-by-policy');
    }
    await mfa
      .enroller(credential.tenantId, credential.userId)
      .remove(credential.tenantId, credential.userId, 'totp');
    await mfa
      .verifier(credential.tenantId, credential.userId)
      .remove(credential.tenantId, credential.userId, 'totp');
    await this.revokeOtherMemberships(tenantId, userId, 'mfa-changed');
    await this.security.revocation.revokeOtherSessions(
      tenantId,
      userId,
      principal.sessionId,
      'mfa-changed',
    );
    await this.security.reauthentication.clear(tenantId, principal.sessionId);
    await this.audit(tenantId, userId, context, 'auth.mfa.removed', 'success', { method: 'totp' });
    return ok(null);
  }

  public async status(principal: Principal): Promise<{
    readonly available: boolean;
    readonly enrolled: boolean;
    readonly required: boolean;
    readonly recoveryCodesRemaining: number;
    readonly reauthenticated: boolean;
  }> {
    const { tenantId, userId } = principal;
    const mfa = this.security.mfa;
    const credential = (await this.credential(tenantId, userId)) ?? { tenantId, userId };
    const enrolled =
      mfa === undefined
        ? false
        : await mfa
            .verifier(credential.tenantId, credential.userId)
            .isEnrolled(credential.tenantId, credential.userId);
    return {
      available: mfa !== undefined,
      enrolled,
      required: await this.requiredAnywhere(tenantId, userId),
      recoveryCodesRemaining:
        mfa === undefined || !enrolled
          ? 0
          : await mfa.store.remainingRecoveryCodes(credential.tenantId, credential.userId),
      reauthenticated: await this.recentlyReauthenticated(principal),
    };
  }

  // -----------------------------------------------------------------------------------------------

  /**
   * The account whose factor (and wrong-answer budget) this account uses: itself, or for a linked
   * membership its person's home (ADR-0010). `undefined`: the account or its home is gone.
   */
  private credential(
    tenantId: TenantId,
    userId: UserId,
  ): Promise<{ readonly tenantId: TenantId; readonly userId: UserId } | undefined> {
    return this.security.homes.home(tenantId, userId);
  }

  /** Whether any organisation this person belongs to requires a second factor of them. */
  private async requiredAnywhere(tenantId: TenantId, userId: UserId): Promise<boolean> {
    if (await this.security.mfaPolicy.requires(tenantId, userId)) return true;
    for (const membership of await this.security.homes.memberships(tenantId, userId)) {
      if (membership.tenantId === tenantId) continue;
      if (await this.security.mfaPolicy.requires(membership.tenantId, membership.accountId)) {
        return true;
      }
    }
    return false;
  }

  /**
   * End every session of the person in their **other** organisations after their factor changed:
   * each was established with the factor as it was. This organisation's own sessions are the
   * caller's to handle (it keeps the one that made the change).
   */
  private async revokeOtherMemberships(
    tenantId: TenantId,
    userId: UserId,
    reason: 'mfa-changed',
  ): Promise<void> {
    for (const membership of await this.security.homes.memberships(tenantId, userId)) {
      if (membership.tenantId === tenantId) continue;
      await this.security.revocation.revokeAllForUser(
        membership.tenantId,
        membership.accountId,
        reason,
      );
    }
  }

  /** Check a TOTP or a recovery code against the active factor. Returns the method that passed. */
  private async checkFactor(
    mfa: IdentityMfa,
    tenantId: TenantId,
    userId: UserId,
    answer: { readonly code?: string | undefined; readonly recoveryCode?: string | undefined },
  ): Promise<Extract<AuthMethod, 'totp' | 'recovery-code'> | undefined> {
    const verifier = mfa.verifier(tenantId, userId);
    if (answer.code !== undefined && answer.code.trim() !== '') {
      const code = normaliseTotp(answer.code);
      if (!/^\d{6}$/.test(code)) return undefined;
      return (await verifier.verifyTotpCode(tenantId, userId, code)) ? 'totp' : undefined;
    }
    if (answer.recoveryCode !== undefined && answer.recoveryCode.trim() !== '') {
      return (await verifier.verifyRecoveryCode(
        tenantId,
        userId,
        normaliseRecoveryCode(answer.recoveryCode),
      ))
        ? 'recovery-code'
        : undefined;
    }
    return undefined;
  }

  /**
   * Reserve one second-factor check, for the account and (when there is one) the challenge, before
   * the answer is looked at. Both counters are `INCR`ed first, so N concurrent answers are N
   * increments and only those within the limits are ever checked; the rest are refused unchecked.
   * A correct answer clears the account counter; a wrong one leaves its reservation as the failure.
   */
  private async reserve(
    tenantId: TenantId,
    userId: UserId,
    challenge?: { readonly token: string; readonly record: ChallengeRecord },
  ): Promise<Outcome<{ readonly last: boolean }>> {
    const account = await this.security.mfaFailures.reserve(tenantId, userId);
    if (account === undefined) return refuse('locked');
    if (challenge === undefined) return ok({ last: account.last });
    const attempt = await this.security.mfaChallenges.reserveAttempt(
      challenge.token,
      challenge.record,
    );
    if (attempt === undefined) return refuse('locked');
    return ok({ last: account.last || attempt.last });
  }

  /**
   * A wrong answer on a reserved attempt: audit it, and say `locked` if that was the last one. The
   * challenge is not deleted here: a concurrent correct answer may still be redeeming it, and the
   * next reservation past the limit deletes it anyway.
   */
  private async failed<T>(
    tenantId: TenantId,
    userId: UserId,
    context: RequestContext,
    stage: 'sign-in' | 'enrollment' | 'reauthentication',
    reserved: { readonly last: boolean },
  ): Promise<Outcome<T>> {
    await this.audit(tenantId, userId, context, 'auth.mfa.failed', 'failure', { stage });
    return refuse(reserved.last ? 'locked' : 'invalid');
  }

  /** A chained audit record. Never a code, a secret or a token; reported, never fatal. */
  private async audit(
    tenantId: TenantId,
    userId: UserId,
    context: RequestContext,
    name: SecurityEventName,
    outcome: 'success' | 'failure',
    payload: Readonly<Record<string, unknown>>,
  ): Promise<void> {
    await this.security.audit
      .write(
        anonymousAuditEvent(tenantId, toCorrelationId(context.correlationId), {
          name,
          outcome,
          actor: { kind: 'user', id: userId },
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
        process.stderr.write(`[identity] mfa audit write failed: ${String(error)}\n`);
      });
  }
}

const subjectOf = (actor: Actor): { tenantId: TenantId; userId: UserId } =>
  actor.via === 'session'
    ? { tenantId: actor.principal.tenantId, userId: actor.principal.userId }
    : { tenantId: actor.record.tenantId, userId: actor.record.userId };
