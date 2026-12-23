import { anonymousAuditEvent, type AuditService } from '@munaxa/audit';
import {
  PasswordResetService,
  type DeliverResetInput,
  type PasswordPolicyService,
  type PasswordResetServiceOptions,
} from '@munaxa/auth';
import { createHmac, randomInt, timingSafeEqual } from 'node:crypto';

import { prefixedId, sha256Hex, type PasswordHasher } from '@munaxa/crypto';
import type {
  NotificationMessage,
  ResetTokenStorePort,
  UserDirectoryPort,
} from '@munaxa/interfaces';
import { addressSubject } from '../security/auth-edge-limits.js';
import { RateLimiter, type RateLimitDecision, type RateLimitTarget } from '@munaxa/security';
import type { CachePort } from '@munaxa/interfaces';
import {
  PlatformError,
  ROOT_TENANT_ID,
  isPlatformError,
  toCorrelationId,
  type CorrelationId,
  type SecurityEventName,
  type TenantId,
  type UserId,
} from '@munaxa/types';

import { sendEmail, type EmailTransport } from '../delivery/email.js';
import {
  employeeLoginNoticeEmail,
  invitationEmail,
  joinInvitationEmail,
  passwordChangedEmail,
  twoStepResetEmail,
  passkeyAddedEmail,
  productAccessEmail,
  passwordResetCodeEmail,
  passwordResetEmail,
  type EmailLocale,
  type InvitingProduct,
  type RenderedEmail,
} from '../delivery/messages.js';
import type { PrismaService } from '../persistence/prisma.service.js';
import { unusedInvitation } from '../account/account-invitations.js';
import { isWithoutEmail } from '../account/employee-numbers.js';
import type { CredentialHomes } from '../account/credential-homes.js';

/**
 * Password recovery: Platform's `PasswordResetService`, made safe to run on a real deployment.
 *
 * Nothing here re-implements the reset rules. Token generation, hashing at rest, the single-use
 * claim, the binding to the password in force at issue time, policy and breach checks, and the
 * hashing of the new password are all Platform's, called unchanged. What Identity adds is what
 * Platform cannot know:
 *
 * 1. **Atomic completion.** Platform's `complete` claims the token, writes the password, bumps the
 *    token version, revokes the other reset tokens and then calls `onReset` — five separate port
 *    calls. On their own they can stop half-way: a crash after the claim leaves a consumed link and
 *    an unchanged password; a crash after the password write leaves the attacker's sessions alive
 *    under the new password. Here the whole call runs inside one PostgreSQL transaction
 *    (`PrismaService.unitOfWork`) that every adapter joins, together with the session and refresh
 *    revocation `onReset` performs, so it commits as one thing or not at all. The account row is
 *    locked first, so a concurrent password change cannot interleave.
 * 2. **No enumeration, including by timing.** The request endpoint answers before any account is
 *    looked up. The lookup, the token and the email happen afterwards, off the request path, so a
 *    known address and an unknown one return the same status, the same body and the same latency.
 * 3. **Delivery that fails closed.** No transport means recovery reports itself unavailable and
 *    writes nothing. A transport that refuses a message gets the token it was carrying revoked
 *    straight away, so a failed email never leaves a live credential behind.
 * 4. **Links from configuration.** The URL in the email comes from `IDENTITY_PASSWORD_RESET_URL`,
 *    never from a request header.
 * 5. **Shared abuse limits** on the request, per client address and per (organisation, identifier),
 *    in the shared cache, failing closed when that cache cannot be reached.
 */

export type RecoveryAvailability = 'available' | 'unavailable' | 'disabled';

export interface PasswordRecoveryOptions {
  readonly prisma: PrismaService;
  readonly store: ResetTokenStorePort;
  readonly directory: UserDirectoryPort;
  readonly hasher: PasswordHasher;
  readonly policy: PasswordPolicyService;
  readonly tenants: { idForKey(key: string): Promise<TenantId | undefined> };
  /**
   * One account per person (ADR-0010): where a linked membership's password lives, and where an
   * address's credential is when no organisation is named. Absent: every account is its own.
   */
  readonly homes?: Pick<CredentialHomes, 'home' | 'signInHome' | 'join' | 'memberships'>;
  /** Revoke every session and refresh lineage of the user. Must only touch this database. */
  readonly revokeCredentials: (tenantId: TenantId, userId: UserId) => Promise<void>;
  readonly limiter: Pick<RateLimiter, 'check'>;
  readonly audit: AuditService;
  readonly transport: EmailTransport | undefined;
  readonly enabled: boolean;
  readonly resetUrl: string;
  readonly ttl: number;
  /** Lifetime of an invitation link (`invite`). Defaults to 72 hours. */
  readonly inviteTtl?: number;
  readonly from: string;
  readonly pepper: string;
  /** Operational log. Called with an event name and safe fields only — never a token or address. */
  readonly log?: (
    level: 'info' | 'warn' | 'error',
    event: string,
    fields: Record<string, unknown>,
  ) => void;
  /** At most this many background request jobs at once; beyond it requests are dropped (and logged). */
  readonly maxInFlight?: number;
  /** For tests: delivery retry pacing. */
  readonly retryDelayMs?: number;
  /**
   * The shared cache, for reset codes typed in a native app (`requestCode`, `redeemCode`). Absent:
   * the apps' in-app reset answers `unavailable` and only links are sent.
   */
  readonly codes?: CachePort;
}

/**
 * How a reset reaches the person. A link (the web page), or a short code they type in Munaxa's own
 * app, which keeps the whole reset on the app's screens (owner request, 1 Dec 2026).
 */
export type ResetDelivery =
  | { readonly kind: 'link' }
  | { readonly kind: 'code'; readonly clientId: string };

/** What typing a reset code did (`redeemCode`). Only `redeemed` carries a reset token. */
export type RedeemCodeOutcome =
  | {
      readonly kind: 'redeemed';
      readonly token: string;
      readonly organisation: string;
      readonly expiresInSeconds: number;
    }
  /** Wrong code, no code for that address, a used or expired code: one answer. */
  | { readonly kind: 'invalid-code' }
  /** Too many wrong codes for this request: the code is gone, ask for a new one. */
  | { readonly kind: 'locked' }
  | { readonly kind: 'unavailable' }
  | { readonly kind: 'disabled' };

/** Eight digits: what a person can read from an email and type on a phone. */
export const RESET_CODE_DIGITS = 8;
/** Wrong guesses one code survives. With 3 requests an hour per address, at most 15 guesses an hour. */
export const RESET_CODE_MAX_ATTEMPTS = 5;
const RESET_CODE = /^\d{8}$/;
/** How long an administrator's setup code lives (ADR-0015): long enough to reach a shift worker. */
export const SETUP_CODE_TTL_MS = 72 * 60 * 60 * 1_000;
/** Wrong answers one setup code survives; the administrator asks for a new one after that. */
export const SETUP_CODE_MAX_ATTEMPTS = 5;

interface ResetCodeRecord {
  readonly v: 1;
  readonly tenantId: TenantId;
  readonly userId: UserId;
  /** The organisation key the code resets a password in (the credential's home). */
  readonly organisation: string;
  /** HMAC-SHA256(pepper, handle || code): the code itself is never stored. */
  readonly mac: string;
  readonly expiresAt: number;
}

export type RequestOutcome =
  | { readonly kind: 'accepted' }
  | { readonly kind: 'rate-limited'; readonly retryAfterSeconds: number }
  | { readonly kind: 'unavailable' }
  | { readonly kind: 'disabled' };

/** What `invite` did. `sent` is the only outcome in which a link exists. */
export type InviteOutcome = 'sent' | 'no-account' | 'unavailable' | 'delivery-failed';

export type CompleteOutcome =
  | { readonly kind: 'completed' }
  | { readonly kind: 'invalid-token' }
  /**
   * The link is an invitation and its address already has a Munaxa account: it joins that account
   * (`join`) instead of setting a second password. Testing B-4: this used to answer as a dead link.
   */
  | { readonly kind: 'join-required' }
  /**
   * The person's organisation asks them to sign in with a passkey (owner rule 3, ADR-0018): an
   * email does not bring a password back. Not while a setup code's window is open.
   */
  | { readonly kind: 'passkey-required' }
  | {
      readonly kind: 'password-rejected';
      readonly code: string;
      readonly violations: readonly string[];
    }
  | { readonly kind: 'unavailable' }
  | { readonly kind: 'disabled' };

/** Thrown inside `complete`'s unit of work when the organisation asks for a passkey (ADR-0018). */
class PasskeyRequired extends Error {
  public constructor() {
    super('the organisation asks this person for a passkey');
    this.name = 'PasskeyRequired';
  }
}

export interface PasskeyRuleHooks {
  /** `token`: the reset token about to set the password. */
  readonly passwordMaySet: (tenantId: TenantId, userId: UserId, token: string) => Promise<boolean>;
  /** `token`: the reset token the setup code was exchanged for; only it opens the window. */
  readonly setupCodeRedeemed: (tenantId: TenantId, userId: UserId, token: string) => Promise<void>;
  /**
   * The password was set with `token`. When that token came from an emailed link (not a setup
   * code), every passkey of the person goes (owner, 14 Dec 2026: whoever read the mailbox may also
   * have added one). Answers how many were removed, for the notice email.
   */
  readonly passwordReset: (
    tenantId: TenantId,
    userId: UserId,
    token: string,
    correlationId: CorrelationId,
  ) => Promise<number>;
}

/** Thrown inside `complete`'s unit of work to roll it back when the link must join instead. */
class JoinRequired extends Error {
  public constructor() {
    super('invitation joins an existing account');
    this.name = 'JoinRequired';
  }
}

/** What using an invitation link to join an existing account did (`join`). */
export type JoinOutcome =
  | { readonly kind: 'joined' }
  | { readonly kind: 'invalid-token' }
  /** The address has no account elsewhere any more: the link sets a password instead. */
  | { readonly kind: 'no-account' }
  /** The existing account cannot be joined here (disabled, company sign-in, or not yet merged). */
  | { readonly kind: 'cannot-join' }
  | { readonly kind: 'unavailable' }
  | { readonly kind: 'disabled' };

/** Generous for any real address or password; small enough that nothing expensive runs on junk. */
const MAX_IDENTIFIER = 320;
const MAX_PASSWORD = 1_024;
/** `secureToken(32)` is 43 base64url characters; anything far outside that is not a token. */
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{20,128}$/;
const ORGANISATION_SHAPE = /^[A-Za-z0-9._-]{1,100}$/;
const EMAIL = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;

/** Reset requests one client address may make per hour; see `resetRequestRules`. */
export const DEFAULT_RESET_REQUESTS_PER_IP = 30;

/**
 * The request limits, in the order they are charged.
 *
 * Per (organisation, identifier) first, so a refusal for one address book entry stops before the
 * client address is charged: one person asking again and again from a school network cannot spend
 * the whole school's allowance. The address limit is sized for a shared NAT address (a school, an
 * office), not for one person: 5 an hour, the old value, refused the sixth pupil to forget a
 * password within the hour. Neither rule is adaptive: in the published Platform limiter (2.4.1) an
 * adaptive rule restarts its count after each refusal.
 */
export const resetRequestRules = (perIp: number = DEFAULT_RESET_REQUESTS_PER_IP) => [
  {
    // Keyed by a digest of (organisation, identifier) whether or not the account exists, so the
    // limit itself says nothing about which addresses are real. It also bounds how often anybody
    // can invalidate someone else's outstanding link by asking for a new one.
    id: 'password-forgot-per-identifier',
    dimension: 'user' as const,
    limit: 3,
    window: 60 * 60 * 1_000,
  },
  {
    id: 'password-forgot-per-ip',
    dimension: 'ip' as const,
    limit: perIp,
    window: 60 * 60 * 1_000,
  },
];

/**
 * The request limiter, on the shared cache. One limiter per rule, so a store failure on either is
 * reported (`degraded`) rather than hidden behind the other's numbers, and the request refused.
 */
export class ResetRequestLimiter {
  private readonly limiters: readonly RateLimiter[];

  public constructor(cache: CachePort, perIp: number = DEFAULT_RESET_REQUESTS_PER_IP) {
    this.limiters = resetRequestRules(perIp).map(
      (rule) => new RateLimiter({ cache, rules: [rule] }),
    );
  }

  public async check(target: RateLimitTarget): Promise<RateLimitDecision> {
    let last: RateLimitDecision | undefined;
    for (const limiter of this.limiters) {
      last = await limiter.check(target);
      if (last.degraded === true || !last.allowed) return last;
    }
    return last!;
  }
}

export const createResetLimiter = (
  cache: CachePort,
  perIp: number = DEFAULT_RESET_REQUESTS_PER_IP,
): ResetRequestLimiter => new ResetRequestLimiter(cache, perIp);

export class PasswordRecovery {
  readonly #options: PasswordRecoveryOptions;
  readonly #reset: PasswordResetService;
  readonly #inFlight = new Set<Promise<void>>();
  readonly #maxInFlight: number;

  public constructor(options: PasswordRecoveryOptions) {
    this.#options = options;
    this.#maxInFlight = options.maxInFlight ?? 64;
    // The shared instance inspects, completes and revokes; it never delivers. Requests get their
    // own instance in `#process`.
    this.#reset = this.#service();
  }

  public get availability(): RecoveryAvailability {
    if (!this.#options.enabled) return 'disabled';
    if (this.#options.transport === undefined || this.#options.resetUrl === '')
      return 'unavailable';
    return 'available';
  }

  /** Resolves when every background request job started so far has finished. For tests and shutdown. */
  public async idle(): Promise<void> {
    while (this.#inFlight.size > 0) await Promise.allSettled([...this.#inFlight]);
  }

  /**
   * Ask for a reset link.
   *
   * Everything that decides the response happens before any account is looked up: availability,
   * input shape, and the rate limits — which are keyed by address and by a digest of what was
   * typed, never by an account. So the response cannot depend on whether the account exists.
   */
  public async request(input: {
    readonly organisation: string;
    readonly identifier: string;
    readonly ipAddress?: string | undefined;
    readonly correlationId: CorrelationId;
    /** The language the request was made in; the account's own language wins (L-4). */
    readonly language?: EmailLocale | undefined;
    /** A link (default) or a code for a native app's own reset screens. */
    readonly delivery?: ResetDelivery | undefined;
  }): Promise<RequestOutcome> {
    const availability = this.availability;
    if (availability !== 'available') return { kind: availability };
    const delivery: ResetDelivery = input.delivery ?? { kind: 'link' };
    if (delivery.kind === 'code' && this.#options.codes === undefined)
      return { kind: 'unavailable' };

    const organisation = input.organisation.trim();
    const identifier = input.identifier.trim();
    // Malformed input gets the same answer as well-formed input. It is simply not processed.
    // No organisation (and no default): the address finds its own credential (ADR-0010).
    // A login with no email address resets with its administrator's setup code only (ADR-0015,
    // review L-1): its placeholder identifier is never processed here.
    const processable =
      (organisation === '' || ORGANISATION_SHAPE.test(organisation)) &&
      identifier.length > 0 &&
      identifier.length <= MAX_IDENTIFIER &&
      !isWithoutEmail(identifier);

    const decision = await this.#options.limiter.check({
      method: 'POST',
      path: '/auth/password/forgot',
      tenantId: ROOT_TENANT_ID,
      userId: sha256Hex(`${organisation.toLowerCase()}\u0000${identifier.toLowerCase()}`),
      ...(input.ipAddress === undefined ? {} : { ipAddress: addressSubject(input.ipAddress) }),
    });
    if (decision.degraded === true) {
      // The shared counter store is unreachable. Platform's limiter allows on failure; recovery
      // does not, because an unlimited reset endpoint is a mail cannon pointed at our own users.
      this.#log('error', 'auth.password_reset.limiter_unavailable', {
        correlationId: input.correlationId,
      });
      return { kind: 'unavailable' };
    }
    if (!decision.allowed) {
      return { kind: 'rate-limited', retryAfterSeconds: Math.max(1, decision.retryAfterSeconds) };
    }

    if (processable) {
      this.#schedule(() =>
        this.#process(
          organisation,
          identifier,
          input.ipAddress,
          input.correlationId,
          input.language,
          delivery,
        ),
      );
    }
    return { kind: 'accepted' };
  }

  /**
   * A reset code typed in a native app, for the address (and organisation) typed when it was asked
   * for. Right: the code is spent and a reset token is issued for the app to set the new password
   * with (`complete`, exactly as a link's token). The token is Platform's ordinary one: hashed at
   * rest, single use, bound to the password in force, and it lives the reset TTL.
   *
   * Every wrong guess counts before the code is compared (as two-step answers do), and the fifth
   * ends the code. No code, a spent one and a wrong one are the same answer, so this says nothing
   * about which addresses have accounts.
   */
  public async redeemCode(input: {
    readonly clientId: string;
    readonly organisation: string;
    readonly identifier: string;
    readonly code: string;
    readonly correlationId: CorrelationId;
  }): Promise<RedeemCodeOutcome> {
    const availability = this.availability;
    if (availability !== 'available') return { kind: availability };
    const cache = this.#options.codes;
    if (cache === undefined) return { kind: 'unavailable' };
    const code = input.code.replaceAll(/\s/g, '');
    const identifier = input.identifier.trim();
    if (
      !RESET_CODE.test(code) ||
      identifier.length === 0 ||
      identifier.length > MAX_IDENTIFIER ||
      isWithoutEmail(identifier) ||
      (input.organisation.trim() !== '' && !ORGANISATION_SHAPE.test(input.organisation.trim()))
    ) {
      return { kind: 'invalid-code' };
    }
    const handle = this.#codeHandle(input.clientId, input.organisation, identifier);
    const attempts = await cache.increment(this.#codeKey('attempts', handle), 1, {
      ttl: this.#options.ttl,
    });
    if (attempts > RESET_CODE_MAX_ATTEMPTS) {
      await cache.delete(this.#codeKey('code', handle)).catch(() => false);
      return { kind: 'locked' };
    }
    const record = await cache.get<ResetCodeRecord>(this.#codeKey('code', handle));
    const live = record?.v === 1 && Date.now() < record.expiresAt;
    const given = Buffer.from(this.#codeMac(handle, code), 'hex');
    const expected = live ? Buffer.from(record.mac, 'hex') : given;
    const right = live && expected.length === given.length && timingSafeEqual(expected, given);
    if (!live || !right) {
      // The fifth wrong guess ends the code whether or not there was one, so the answers to five
      // guesses are the same for an address with an account and one without (review M1).
      if (attempts >= RESET_CODE_MAX_ATTEMPTS) {
        await cache.delete(this.#codeKey('code', handle)).catch(() => false);
        return { kind: 'locked' };
      }
      return { kind: 'invalid-code' };
    }
    // Spent before anything is issued, by exactly one of any concurrent right answers.
    if (!(await cache.delete(this.#codeKey('code', handle)))) return { kind: 'invalid-code' };
    await cache.delete(this.#codeKey('attempts', handle)).catch(() => false);

    const account = await this.#options.directory.findById(record.tenantId, record.userId);
    if (account === undefined || account.status === 'disabled' || account.passwordHash === null) {
      return { kind: 'invalid-code' };
    }
    // A fresh Platform token for the app: never emailed, never logged, handed over once.
    let token: string | undefined;
    const issuer = this.#service(async (delivery) => {
      if (delivery.userId === record.userId) token = delivery.token;
    });
    try {
      await issuer.request(record.tenantId, account.identifier);
    } catch (error) {
      this.#log('error', 'auth.password_reset.code_issue_failed', {
        correlationId: input.correlationId,
        error: (error as Error).name,
      });
      return { kind: 'unavailable' };
    }
    if (token === undefined) return { kind: 'invalid-code' };
    await this.#audit(
      record.tenantId,
      input.correlationId,
      'auth.password.reset.requested',
      'success',
      record.userId,
      { kind: 'app-code-confirmed', client: input.clientId },
    );
    return {
      kind: 'redeemed',
      token,
      organisation: record.organisation,
      expiresInSeconds: Math.floor(this.#options.ttl / 1_000),
    };
  }

  /**
   * A setup code for a login with no email address (ADR-0015): the person's administrator asked for
   * it, hands it to the person, and the person types it with their organisation and employee
   * number to choose their own password. Nobody but the person ever knows the password.
   *
   * Eight digits, at most `SETUP_CODE_MAX_ATTEMPTS` wrong answers, then it is gone; one live code
   * per person (a new one replaces the last); `SETUP_CODE_TTL_MS` to use it. Only its MAC is kept,
   * in the shared cache, under a digest of the organisation and number.
   */
  public async issueSetupCode(input: {
    readonly tenantId: TenantId;
    readonly userId: UserId;
    readonly organisation: string;
    readonly employeeNumber: string;
  }): Promise<{ readonly code: string; readonly expiresAt: number } | undefined> {
    const cache = this.#options.codes;
    if (this.availability !== 'available' || cache === undefined) return undefined;
    const handle = this.#setupHandle(input.organisation, input.employeeNumber);
    const code = String(randomInt(0, 10 ** RESET_CODE_DIGITS)).padStart(RESET_CODE_DIGITS, '0');
    const expiresAt = Date.now() + SETUP_CODE_TTL_MS;
    await cache.set(
      this.#setupKey('code', handle),
      {
        v: 1,
        tenantId: input.tenantId,
        userId: input.userId,
        organisation: input.organisation.trim().toLowerCase(),
        mac: this.#codeMac(handle, code),
        expiresAt,
      } satisfies ResetCodeRecord,
      { ttl: SETUP_CODE_TTL_MS },
    );
    // A new code starts with a full set of answers.
    await cache.delete(this.#setupKey('attempts', handle)).catch(() => false);
    return { code, expiresAt };
  }

  #privileged: ((tenantId: TenantId, userId: UserId) => Promise<boolean>) | undefined;

  /**
   * Whether an account is an administrator, holds a privileged role, or lost one recently
   * (`privilegedAccount`, wired by `OrganisationTwoStepService`): such an account's setup code is
   * refused at redemption (ADR-0015, review M-1). Until it is wired, every setup code is refused.
   */
  public usePrivilegedCheck(check: (tenantId: TenantId, userId: UserId) => Promise<boolean>): void {
    this.#privileged = check;
  }

  #passkeyRule: PasskeyRuleHooks | undefined;

  /**
   * The passkey rule's two hooks (ADR-0018, wired by `PasskeyService`): whether a new password may
   * be set for this account (refused when an organisation asks them for a passkey and no setup
   * code's window is open), and the window a redeemed setup code opens. Unwired: no rule.
   */
  public usePasskeyRule(hooks: PasskeyRuleHooks): void {
    this.#passkeyRule = hooks;
  }

  /**
   * The setup code typed with the organisation and employee number. Right: the code is spent and a
   * reset token is issued (as for an app's reset code), with which the new password is set
   * (`complete`). Wrong, unknown organisation, unknown number, no code, a spent or expired one: one
   * answer, and every guess counts against the number typed, whether or not anybody has it.
   */
  public async redeemSetupCode(input: {
    readonly organisation: string;
    readonly employeeNumber: string;
    readonly code: string;
    readonly via: string;
    readonly correlationId: CorrelationId;
  }): Promise<RedeemCodeOutcome> {
    const availability = this.availability;
    if (availability !== 'available') return { kind: availability };
    const cache = this.#options.codes;
    if (cache === undefined) return { kind: 'unavailable' };
    const code = input.code.replaceAll(/[\s-]/g, '');
    const organisation = input.organisation.trim();
    const number = input.employeeNumber.trim();
    if (
      !RESET_CODE.test(code) ||
      !ORGANISATION_SHAPE.test(organisation) ||
      number.length === 0 ||
      number.length > 64
    ) {
      return { kind: 'invalid-code' };
    }
    const handle = this.#setupHandle(organisation, number);
    const attempts = await cache.increment(this.#setupKey('attempts', handle), 1, {
      ttl: SETUP_CODE_TTL_MS,
    });
    if (attempts > SETUP_CODE_MAX_ATTEMPTS) {
      await cache.delete(this.#setupKey('code', handle)).catch(() => false);
      return { kind: 'locked' };
    }
    const record = await cache.get<ResetCodeRecord>(this.#setupKey('code', handle));
    const live = record?.v === 1 && Date.now() < record.expiresAt;
    const given = Buffer.from(this.#codeMac(handle, code), 'hex');
    const expected = live ? Buffer.from(record.mac, 'hex') : given;
    const right = live && expected.length === given.length && timingSafeEqual(expected, given);
    if (!live || !right) {
      if (attempts >= SETUP_CODE_MAX_ATTEMPTS) {
        await cache.delete(this.#setupKey('code', handle)).catch(() => false);
        return { kind: 'locked' };
      }
      return { kind: 'invalid-code' };
    }
    if (!(await cache.delete(this.#setupKey('code', handle)))) return { kind: 'invalid-code' };
    await cache.delete(this.#setupKey('attempts', handle)).catch(() => false);

    // Still this organisation's login with no address, still holding this number, still usable.
    const account = await this.#options.directory.findById(record.tenantId, record.userId);
    const current = await this.#options.prisma.withTenant(record.tenantId, (tx) =>
      tx.identityAccount.findFirst({
        where: { tenantId: record.tenantId, id: record.userId },
        select: { employeeNumberNormalized: true, identifier: true },
      }),
    );
    if (
      account === undefined ||
      account.status !== 'active' ||
      account.passwordHash === null ||
      current === null ||
      current.employeeNumberNormalized !== number.toLowerCase() ||
      current.identifier.includes('@')
    ) {
      return { kind: 'invalid-code' };
    }
    // Made an administrator, or given a privileged role, since the code was issued (review M-1):
    // the code no longer works. Fails closed when the check is not wired.
    const privileged = this.#privileged;
    if (privileged === undefined || (await privileged(record.tenantId, record.userId))) {
      this.#log('warn', 'auth.setup_code.privileged', { correlationId: input.correlationId });
      return { kind: 'invalid-code' };
    }
    let token: string | undefined;
    const issuer = this.#service(async (delivery) => {
      if (delivery.userId === record.userId) token = delivery.token;
    });
    try {
      await issuer.request(record.tenantId, account.identifier);
    } catch (error) {
      this.#log('error', 'auth.setup_code.issue_failed', {
        correlationId: input.correlationId,
        error: (error as Error).name,
      });
      return { kind: 'unavailable' };
    }
    if (token === undefined) return { kind: 'invalid-code' };
    await this.#audit(
      record.tenantId,
      input.correlationId,
      'auth.password.reset.requested',
      'success',
      record.userId,
      { kind: 'setup-code-confirmed', via: input.via },
    );
    // A lost phone (owner rule 3): the new password may sign in once, for a while, to add a passkey.
    await this.#passkeyRule?.setupCodeRedeemed(record.tenantId, record.userId, token);
    return {
      kind: 'redeemed',
      token,
      organisation: record.organisation,
      expiresInSeconds: Math.floor(this.#options.ttl / 1_000),
    };
  }

  #setupHandle(organisation: string, employeeNumber: string): string {
    return sha256Hex(
      `setup-code\u0000${organisation.trim().toLowerCase()}\u0000${employeeNumber
        .trim()
        .toLowerCase()}`,
    );
  }

  #setupKey(kind: 'code' | 'attempts', handle: string): string {
    return `identity:setup-code-${kind}:${handle}`;
  }

  /** What the app typed, folded as the directory folds it, for this client only. */
  #codeHandle(clientId: string, organisation: string, identifier: string): string {
    return sha256Hex(
      `native-reset\u0000${clientId}\u0000${organisation.trim().toLowerCase()}\u0000${identifier
        .trim()
        .toLowerCase()}`,
    );
  }

  #codeKey(kind: 'code' | 'attempts', handle: string): string {
    return `identity:native-reset-${kind}:${handle}`;
  }

  #codeMac(handle: string, code: string): string {
    return createHmac('sha256', this.#options.pepper)
      .update(`reset-code\u0000${handle}\u0000${code}`)
      .digest('hex');
  }

  /**
   * Whether a link is still usable. Read-only: it never consumes, so a mail scanner or a link
   * preview that fetches the page changes nothing.
   */
  public async inspect(input: {
    readonly organisation: string;
    readonly token: string;
  }): Promise<'valid' | 'join' | 'invalid' | 'unavailable' | 'disabled'> {
    const availability = this.availability;
    if (availability !== 'available') return availability;
    if (!ORGANISATION_SHAPE.test(input.organisation) || !TOKEN_SHAPE.test(input.token)) {
      return 'invalid';
    }
    const tenantId = await this.#options.tenants.idForKey(input.organisation);
    if (tenantId === undefined) return 'invalid';
    const ticket = await this.#reset.inspect(tenantId, input.token);
    if (ticket === undefined) return 'invalid';
    // An invitation for an address that already signs in elsewhere joins that account (ADR-0010):
    // the page offers "join" rather than a second password.
    return (await this.#claimedElsewhere(tenantId, ticket.userId)) ? 'join' : 'valid';
  }

  /**
   * Use an invitation link to join the account this address already has (ADR-0010).
   *
   * The link proves the address is the person's; using it is their consent to join this
   * organisation. One transaction: the invitation row is locked, the link re-checked under the lock,
   * the row becomes a linked membership of the existing account (no password, no factor of its own,
   * address checked; `identity_join_organisation`, which finds that account from the row's own
   * address only), and every link for the row is revoked, so this one cannot be used again. Nothing
   * about the existing account changes: not its password, factor, sessions or other organisations.
   */
  public async join(input: {
    readonly organisation: string;
    readonly token: string;
    readonly ipAddress?: string | undefined;
    readonly correlationId: CorrelationId;
  }): Promise<JoinOutcome> {
    const availability = this.availability;
    if (availability !== 'available') return { kind: availability };
    const homes = this.#options.homes;
    if (homes === undefined) return { kind: 'unavailable' };
    if (!ORGANISATION_SHAPE.test(input.organisation) || !TOKEN_SHAPE.test(input.token)) {
      return { kind: 'invalid-token' };
    }
    const tenantId = await this.#options.tenants.idForKey(input.organisation);
    if (tenantId === undefined) return { kind: 'invalid-token' };
    const ticket = await this.#reset.inspect(tenantId, input.token);
    if (ticket === undefined) return { kind: 'invalid-token' };

    let result: Awaited<ReturnType<NonNullable<PasswordRecoveryOptions['homes']>['join']>>;
    try {
      result = await this.#options.prisma.unitOfWork(tenantId, async () => {
        await this.#lockAccount(tenantId, ticket.userId);
        const again = await this.#reset.inspect(tenantId, input.token);
        if (again === undefined || again.userId !== ticket.userId) return 'not-invitation';
        const joined = await this.#options.prisma.withTenant(tenantId, (tx) =>
          homes.join(tx, tenantId, ticket.userId, 'invitation-link'),
        );
        if (joined === 'joined') await this.#reset.revokeAll(tenantId, ticket.userId);
        return joined;
      });
    } catch (error) {
      this.#log('error', 'auth.invitation.join_failed', {
        correlationId: input.correlationId,
        error: (error as Error).name,
      });
      return { kind: 'unavailable' };
    }

    await this.#audit(
      tenantId,
      input.correlationId,
      'auth.password.reset.completed',
      result === 'joined' ? 'success' : 'failure',
      ticket.userId,
      { kind: 'invitation-join', result },
    );
    switch (result) {
      case 'joined':
        return { kind: 'joined' };
      case 'no-account':
        return { kind: 'no-account' };
      case 'ambiguous':
      case 'unavailable':
        return { kind: 'cannot-join' };
      default:
        return { kind: 'invalid-token' };
    }
  }

  /**
   * Use a link to set a new password.
   *
   * One transaction: the account row lock, Platform's checks and claim, the password write, the
   * token-version bump, the revocation of every other reset token, and the revocation of every
   * session and refresh lineage. A failure anywhere — including the process dying — rolls all of
   * it back and leaves the link usable for another try.
   */
  public async complete(input: {
    readonly organisation: string;
    readonly token: string;
    readonly password: string;
    readonly ipAddress?: string | undefined;
    readonly correlationId: CorrelationId;
  }): Promise<CompleteOutcome> {
    const availability = this.availability;
    if (availability !== 'available') return { kind: availability };
    if (!ORGANISATION_SHAPE.test(input.organisation) || !TOKEN_SHAPE.test(input.token)) {
      return { kind: 'invalid-token' };
    }
    if (input.password.length === 0 || input.password.length > MAX_PASSWORD) {
      return { kind: 'password-rejected', code: 'AUTH_PASSWORD_POLICY', violations: ['length'] };
    }

    const tenantId = await this.#options.tenants.idForKey(input.organisation);
    if (tenantId === undefined) return { kind: 'invalid-token' };

    // Read-only, outside the transaction: only to learn whose row to lock. Everything is checked
    // again under the lock by Platform's `complete`.
    const ticket = await this.#reset.inspect(tenantId, input.token);
    if (ticket === undefined) {
      await this.#audit(
        tenantId,
        input.correlationId,
        'auth.password.reset.completed',
        'failure',
        undefined,
        { reason: 'token-invalid' },
      );
      return { kind: 'invalid-token' };
    }

    try {
      await this.#options.prisma.unitOfWork(tenantId, async () => {
        await this.#lockAccount(tenantId, ticket.userId);
        // Platform's `complete` checks that the account exists, not that it may be used. A link
        // issued before an administrator disabled the account must not bring it back to life.
        const account = await this.#options.directory.findById(tenantId, ticket.userId);
        // A link issued before the account became a company sign-in account must not set a
        // password on it either (see `#process`).
        if (
          account === undefined ||
          account.status === 'disabled' ||
          account.passwordHash === null
        ) {
          throw new PlatformError('Account cannot be recovered', {
            code: 'AUTH_RESET_TOKEN_INVALID',
          });
        }
        // An invitation's first use while its address already signs in to another organisation:
        // no second password for one person. The link joins that account instead (`join`,
        // ADR-0010), and says so, rather than reading as a dead link (Testing B-4).
        if (await this.#claimedElsewhere(tenantId, ticket.userId)) {
          throw new JoinRequired();
        }
        if (
          this.#passkeyRule !== undefined &&
          !(await this.#passkeyRule.passwordMaySet(tenantId, ticket.userId, input.token))
        ) {
          throw new PasskeyRequired();
        }
        await this.#reset.complete(tenantId, input.token, input.password);
        // The link reached this person's mailbox and came back: the address is theirs. Docs and
        // School find their user by it, so the id token may now say it is checked.
        // A login with no email address (ADR-0015) has no address to check.
        await this.#options.prisma.withTenant(tenantId, (tx) =>
          tx.identityAccount.updateMany({
            where: {
              tenantId,
              id: ticket.userId,
              emailVerifiedAt: null,
              identifierNormalized: { contains: '@' },
            },
            data: { emailVerifiedAt: new Date() },
          }),
        );
      });
    } catch (error) {
      if (error instanceof JoinRequired) return { kind: 'join-required' };
      if (error instanceof PasskeyRequired) {
        await this.#audit(
          tenantId,
          input.correlationId,
          'auth.password.reset.completed',
          'failure',
          ticket.userId,
          { reason: 'passkey-required' },
        );
        return { kind: 'passkey-required' };
      }
      if (isPlatformError(error) && error.code === 'AUTH_RESET_TOKEN_INVALID') {
        await this.#audit(
          tenantId,
          input.correlationId,
          'auth.password.reset.completed',
          'failure',
          ticket.userId,
          { reason: 'token-invalid' },
        );
        return { kind: 'invalid-token' };
      }
      if (
        isPlatformError(error) &&
        (error.code === 'AUTH_PASSWORD_POLICY' ||
          error.code === 'AUTH_PASSWORD_BREACHED' ||
          error.code === 'AUTH_PASSWORD_REUSED')
      ) {
        const violations =
          (error.details as { violations?: readonly string[] } | undefined)?.violations ?? [];
        await this.#audit(
          tenantId,
          input.correlationId,
          'auth.password.policy.rejected',
          'failure',
          ticket.userId,
          { violations: [...violations] },
        );
        return { kind: 'password-rejected', code: error.code, violations };
      }
      this.#log('error', 'auth.password_reset.complete_failed', {
        correlationId: input.correlationId,
        error: (error as Error).name,
      });
      return { kind: 'unavailable' };
    }

    // The reset ended every session in this organisation inside the transaction above. A person's
    // sessions in the other organisations they belong to (ADR-0010) end too, as a password change
    // does (`PasswordChange`): a phone holds its session for years (owner, 13 Dec 2026), so one
    // left in a membership organisation would outlive the reset (security review M-1).
    await this.#revokeMemberships(tenantId, ticket.userId);
    const passkeysRemoved = await this.#removePasskeys(
      tenantId,
      ticket.userId,
      input.token,
      input.correlationId,
    );
    await this.#audit(
      tenantId,
      input.correlationId,
      'auth.password.reset.completed',
      'success',
      ticket.userId,
    );
    this.#schedule(() =>
      this.#notifyChanged(tenantId, ticket.userId, input.correlationId, passkeysRemoved),
    );
    return { kind: 'completed' };
  }

  /** Ends the person's sessions in every organisation they belong to other than `tenantId`. */
  async #revokeMemberships(tenantId: TenantId, userId: UserId): Promise<void> {
    const memberships = await this.#options.homes
      ?.memberships(tenantId, userId)
      .catch(() => undefined);
    for (const membership of memberships ?? []) {
      if (membership.tenantId === tenantId) continue;
      await this.#options
        .revokeCredentials(membership.tenantId, membership.accountId)
        .catch((error: unknown) => {
          this.#log('error', 'auth.password_reset.membership_revoke_failed', {
            error: error instanceof Error ? error.name : 'unknown',
          });
        });
    }
  }

  /**
   * Email an invitation: a recovery link for an account somebody else created, with the
   * invitation's longer lifetime and its own wording. Using it is what sets the person's first
   * password and marks the address checked, exactly as `complete` does for any link.
   *
   * Unlike `request` this is not anonymous: the caller is an authenticated OIDC client inviting
   * into its own organisation, so it runs inline and reports what happened. A link whose email did
   * not leave is revoked at once, as in `#process`. Any earlier link for the account is revoked by
   * Platform before the new one is issued.
   */
  public async invite(input: {
    readonly tenantId: TenantId;
    readonly organisation: string;
    readonly identifier: string;
    readonly invitedBy: string;
    readonly correlationId: CorrelationId;
    /** Which product the invitation is for; only the name in the message changes. */
    readonly product?: InvitingProduct | undefined;
    /** The language to write in when the account has none of its own. */
    readonly locale?: EmailLocale | undefined;
  }): Promise<InviteOutcome> {
    if (this.availability !== 'available') return 'unavailable';
    const options = this.#options;
    let recipient: UserId | undefined;
    // An address that already signs in elsewhere is invited to join with that account (ADR-0010):
    // the same link, different words. Asked once here, for every inviter.
    const joining = await this.#inUseElsewhere(input.tenantId, input.identifier);
    const service = new PasswordResetService({
      store: options.store,
      directory: options.directory,
      hasher: options.hasher,
      policy: options.policy,
      ttl: options.inviteTtl ?? 72 * 60 * 60 * 1_000,
      pepper: options.pepper,
      deliver: async (delivery) => {
        recipient = delivery.userId;
        await this.#deliverInvitation({ ...input, joining }, delivery);
      },
      onReset: (tenantId, userId) => options.revokeCredentials(tenantId, userId),
    });
    try {
      await service.request(input.tenantId, input.identifier);
    } catch (error) {
      if (recipient !== undefined) {
        await service.revokeAll(input.tenantId, recipient).catch(() => 0);
        await this.#audit(
          input.tenantId,
          input.correlationId,
          'auth.password.reset.requested',
          'failure',
          recipient,
          { reason: 'delivery-failed', kind: 'invitation', invitedBy: input.invitedBy },
        );
      }
      this.#log('error', 'auth.invitation.delivery_failed', {
        correlationId: input.correlationId,
        error: (error as Error).name,
      });
      return 'delivery-failed';
    }
    if (recipient === undefined) return 'no-account';
    await this.#audit(
      input.tenantId,
      input.correlationId,
      'auth.password.reset.requested',
      'success',
      recipient,
      { kind: 'invitation', invitedBy: input.invitedBy },
    );
    return 'sent';
  }

  /** Whether this address signs in to an organisation other than `tenantId`. One boolean. */
  async #inUseElsewhere(tenantId: TenantId, identifier: string): Promise<boolean> {
    const rows = await this.#options.prisma.$queryRaw<{ elsewhere: boolean }[]>`
      select identity_identifier_elsewhere(${tenantId}, ${identifier.trim().toLowerCase()}) as elsewhere`;
    return rows[0]?.elsewhere === true;
  }

  /** Whether this account is an unused invitation whose address is in use in another organisation. */
  async #claimedElsewhere(tenantId: TenantId, userId: UserId): Promise<boolean> {
    return this.#options.prisma.withTenant(tenantId, async (tx) => {
      const row = await tx.identityAccount.findFirst({
        where: { tenantId, id: userId },
        select: {
          id: true,
          status: true,
          identitySource: true,
          passwordHash: true,
          emailVerifiedAt: true,
          createdBy: true,
          passwordUpdatedAt: true,
          createdAt: true,
          displayName: true,
          locale: true,
          identifierNormalized: true,
        },
      });
      if (row === null || !unusedInvitation({ ...row, id: row.id as UserId })) return false;
      // First use of an address is serialised across organisations (review 02 Addendum 1, A1-2):
      // two invitations for one address used at the same moment would otherwise each see the
      // other as unused and both commit. The second waits here until the first commits, then
      // sees the address in use and is refused. Held until this unit of work ends.
      const key = `identity:first-use:${row.identifierNormalized}`;
      await tx.$executeRaw`select pg_advisory_xact_lock(hashtextextended(${key}::text, 0))`;
      const answer = await tx.$queryRaw<{ elsewhere: boolean }[]>`
        select identity_identifier_elsewhere(${tenantId}, ${row.identifierNormalized}) as elsewhere`;
      return answer[0]?.elsewhere === true;
    });
  }

  /** Revoke outstanding links after a password change by any other route. Joins a unit of work. */
  public revokeOutstanding(tenantId: TenantId, userId: UserId): Promise<number> {
    return this.#reset.revokeAll(tenantId, userId);
  }

  // ---------------------------------------------------------------------------------------------

  async #process(
    organisation: string,
    identifier: string,
    ipAddress: string | undefined,
    correlationId: CorrelationId,
    language: EmailLocale | undefined,
    delivery: ResetDelivery = { kind: 'link' },
  ): Promise<void> {
    const typedOrganisation = organisation;
    const homes = this.#options.homes;
    let tenantId: TenantId | undefined;
    if (organisation === '') {
      // No organisation named: the address's own credential, wherever it is (ADR-0010).
      tenantId = (await homes?.signInHome(identifier))?.tenantId;
    } else {
      tenantId = await this.#options.tenants.idForKey(organisation);
    }
    if (tenantId === undefined) return;

    let holder = await this.#options.directory.findByIdentifier(tenantId, identifier);
    // A linked membership's password is its person's home's: the link resets that one.
    const home =
      holder === undefined || homes === undefined
        ? undefined
        : await homes.home(tenantId, holder.userId);
    if (home?.linked === true) {
      tenantId = home.tenantId;
      holder = await this.#options.directory.findById(home.tenantId, home.userId);
    }
    if (tenantId !== undefined && (organisation === '' || home?.linked === true)) {
      organisation =
        (
          await this.#options.prisma.identityTenant.findUnique({
            where: { id: tenantId },
            select: { key: true },
          })
        )?.key ?? organisation;
    }

    // Codes are counted per account too, whichever way its organisation was spelled (blank or its
    // key), so one account never gets more than 3 codes (15 guesses) an hour (review L2). Off the
    // request path: the caller already had the uniform answer.
    if (delivery.kind === 'code' && holder !== undefined) {
      const perAccount = await this.#options.limiter.check({
        method: 'POST',
        path: '/auth/password/forgot/app-code',
        tenantId: ROOT_TENANT_ID,
        userId: sha256Hex(`${tenantId}\u0000${holder.userId}`),
      });
      if (perAccount.degraded === true || !perAccount.allowed) return;
    }

    // An account with no password signs in through its company's directory, and its password is
    // the company's to reset. Issuing a link would let a mailbox set a Munaxa password on it, which
    // is a way round the company's own controls (and the database refuses a federated row with a
    // password anyway). The answer to the caller was already the uniform "accepted"; nothing is sent.
    if (holder !== undefined && holder.passwordHash === null) return;

    // A service per request, so the delivery callback knows which organisation the link is for and
    // who it went to. Construction is free; every rule still lives in Platform.
    let recipient: UserId | undefined;
    const reset = this.#service(async (issued) => {
      recipient = issued.userId;
      if (delivery.kind === 'code') {
        await this.#deliverCode(
          this.#codeHandle(delivery.clientId, typedOrganisation, identifier),
          organisation,
          issued,
          language,
        );
        return;
      }
      await this.#deliver(organisation, issued, language);
    });

    try {
      await reset.request(tenantId, identifier, {
        ...(ipAddress === undefined ? {} : { ipAddress }),
      });
      if (recipient !== undefined && delivery.kind === 'code') {
        // The link token Platform issued alongside was never sent anywhere: the code stands in for
        // it, and a token is issued only when the right code comes back (`redeemCode`).
        await reset.revokeAll(tenantId, recipient);
      }
      if (recipient !== undefined) {
        await this.#audit(
          tenantId,
          correlationId,
          'auth.password.reset.requested',
          'success',
          recipient,
          delivery.kind === 'code' ? { kind: 'app-code', client: delivery.clientId } : undefined,
        );
      }
    } catch (error) {
      // The token Platform just saved is unreachable — its email never left. Revoke it, so a failed
      // delivery cannot leave a live credential in the table.
      if (recipient !== undefined) {
        await reset.revokeAll(tenantId, recipient).catch(() => 0);
        await this.#audit(
          tenantId,
          correlationId,
          'auth.password.reset.requested',
          'failure',
          recipient,
          { reason: 'delivery-failed' },
        );
      }
      this.#log('error', 'auth.password_reset.request_failed', {
        correlationId,
        error: (error as Error).name,
      });
    }
  }

  #service(deliver?: PasswordResetServiceOptions['deliver']): PasswordResetService {
    const options = this.#options;
    return new PasswordResetService({
      store: options.store,
      directory: options.directory,
      hasher: options.hasher,
      policy: options.policy,
      ttl: options.ttl,
      pepper: options.pepper,
      ...(deliver === undefined ? {} : { deliver }),
      onReset: (tenantId, userId) => options.revokeCredentials(tenantId, userId),
    });
  }

  async #deliver(
    organisation: string,
    input: DeliverResetInput,
    language: EmailLocale | undefined,
  ): Promise<void> {
    const transport = this.#options.transport;
    if (transport === undefined) {
      throw new Error('no delivery transport');
    }
    if (!EMAIL.test(input.identifier)) {
      // An account whose identifier is not an address has nowhere to receive a link.
      throw new Error('identifier is not an email address');
    }
    const locale = (await this.#localeOf(input.tenantId, input.userId)) ?? language ?? 'en';
    const minutes = Math.max(1, Math.round((input.expiresAt - Date.now()) / 60_000));
    // Platform's `security.password-reset-requested` wording. No password, no code: one link.
    const rendered = passwordResetEmail({
      locale,
      link: this.#link(organisation, input.token, locale),
      minutes,
    });
    await this.#send(transport, input, rendered, 'security.password-reset-requested');
  }

  /**
   * A reset code for a native app: eight digits, kept only as an HMAC in the shared cache under what
   * the app typed, with a fresh attempt budget. A new request replaces an earlier code.
   */
  async #deliverCode(
    handle: string,
    organisation: string,
    input: DeliverResetInput,
    language: EmailLocale | undefined,
  ): Promise<void> {
    const transport = this.#options.transport;
    const cache = this.#options.codes;
    if (transport === undefined || cache === undefined) throw new Error('no delivery transport');
    if (!EMAIL.test(input.identifier)) throw new Error('identifier is not an email address');
    const code = String(randomInt(0, 10 ** RESET_CODE_DIGITS)).padStart(RESET_CODE_DIGITS, '0');
    const record: ResetCodeRecord = {
      v: 1,
      tenantId: input.tenantId,
      userId: input.userId,
      organisation,
      mac: this.#codeMac(handle, code),
      expiresAt: input.expiresAt,
    };
    const ttl = Math.max(1_000, input.expiresAt - Date.now());
    await cache.set(this.#codeKey('code', handle), record, { ttl });
    await cache.delete(this.#codeKey('attempts', handle)).catch(() => false);
    const locale = (await this.#localeOf(input.tenantId, input.userId)) ?? language ?? 'en';
    const minutes = Math.max(1, Math.round(ttl / 60_000));
    try {
      await this.#send(
        transport,
        input,
        passwordResetCodeEmail({ locale, code, minutes }),
        'security.password-reset-requested',
      );
    } catch (error) {
      await cache.delete(this.#codeKey('code', handle)).catch(() => false);
      throw error;
    }
  }

  /**
   * An invitation. Fixed wording: nothing the inviting person or product typed reaches the
   * message. `invitedBy` goes to the audit trail only.
   */
  async #deliverInvitation(
    invitation: {
      readonly organisation: string;
      readonly product?: InvitingProduct | undefined;
      readonly locale?: EmailLocale | undefined;
      readonly joining?: boolean;
    },
    input: DeliverResetInput,
  ): Promise<void> {
    const transport = this.#options.transport;
    if (transport === undefined) throw new Error('no delivery transport');
    if (!EMAIL.test(input.identifier)) throw new Error('identifier is not an email address');
    const locale =
      (await this.#localeOf(input.tenantId, input.userId)) ?? invitation.locale ?? 'en';
    const days = Math.max(1, Math.round((input.expiresAt - Date.now()) / 86_400_000));
    // The inviting organisation by the name Munaxa recorded for it (an operator typed it, not the
    // inviting administrator), so the person can tell who is asking (Work security review 02, S2-1).
    const organisation = await this.#options.prisma.identityTenant.findUnique({
      where: { id: input.tenantId },
      select: { name: true },
    });
    const rendered = (invitation.joining === true ? joinInvitationEmail : invitationEmail)({
      locale,
      link: this.#link(invitation.organisation, input.token, locale, invitation.product),
      days,
      product: invitation.product,
      organisationName: organisation?.name,
    });
    await this.#send(transport, input, rendered, 'security.account-invitation');
  }

  /** The link in a reset or invitation email: configuration's URL, never a request header. */
  #link(
    organisation: string,
    token: string,
    locale: EmailLocale,
    product?: InvitingProduct,
  ): string {
    const link = new URL(this.#options.resetUrl);
    link.searchParams.set('org', organisation);
    link.searchParams.set('token', token);
    link.searchParams.set('lang', locale);
    if (product !== undefined) link.searchParams.set('product', product);
    return link.toString();
  }

  async #send(
    transport: EmailTransport,
    input: { readonly tenantId: TenantId; readonly userId: UserId; readonly identifier: string },
    rendered: RenderedEmail,
    templateId: string,
  ): Promise<void> {
    const message: NotificationMessage = {
      id: prefixedId('mail'),
      tenantId: input.tenantId,
      channel: 'email',
      recipient: { userId: input.userId, email: input.identifier },
      subject: rendered.subject,
      body: rendered.text,
      html: rendered.html,
      templateId,
      priority: 'critical',
      metadata: { from: this.#options.from },
    };
    await sendEmail(transport, message, {
      ...(this.#options.retryDelayMs === undefined
        ? {}
        : { retryDelayMs: this.#options.retryDelayMs }),
    });
  }

  /** The account's own language, when it has one. */
  async #localeOf(tenantId: TenantId, userId: UserId): Promise<EmailLocale | undefined> {
    const row = await this.#options.prisma.withTenant(tenantId, (tx) =>
      tx.identityAccount.findFirst({ where: { tenantId, id: userId }, select: { locale: true } }),
    );
    return row?.locale === 'ar' || row?.locale === 'en' ? row.locale : undefined;
  }

  /** Whether a security notice can be emailed at all on this deployment (a transport exists). */
  public get canNotify(): boolean {
    return this.#options.transport !== undefined && this.#options.resetUrl !== '';
  }

  /**
   * Tell a person their two-step sign-in was reset by their organisation's administrator. Sent to
   * the account's own address, in its own language; `false` when it could not be sent (no
   * transport, an address that is not an email, or a delivery failure). Never throws: the reset
   * has already happened, and the caller reports whether the person was told.
   */
  public async notifyTwoStepReset(
    tenantId: TenantId,
    userId: UserId,
    correlationId: CorrelationId,
    stage: 'done' | 'requested' = 'done',
  ): Promise<boolean> {
    const transport = this.#options.transport;
    if (transport === undefined) return false;
    try {
      const account = await this.#options.directory.findById(tenantId, userId);
      if (account === undefined || !EMAIL.test(account.identifier)) return false;
      const locale = (await this.#localeOf(tenantId, userId)) ?? 'en';
      const forgot = new URL('/api/auth/password/forgot', new URL(this.#options.resetUrl).origin);
      forgot.searchParams.set('lang', locale);
      await this.#send(
        transport,
        { tenantId, userId, identifier: account.identifier },
        twoStepResetEmail({ locale, when: new Date(), forgotUrl: forgot.toString(), stage }),
        stage === 'done' ? 'security.two-step-reset' : 'security.two-step-reset-requested',
      );
      return true;
    } catch (error) {
      this.#log('warn', 'auth.two_step_reset.notice_failed', {
        correlationId,
        error: (error as Error).name,
      });
      return false;
    }
  }

  /**
   * Tell a person a passkey was added to their account (ADR-0018, security review M-1), at their
   * own address, in their own language. `false` when it could not be sent (no transport, a login
   * with no email address, a delivery failure). Never throws: the passkey is added either way.
   */
  public async notifyPasskeyAdded(
    tenantId: TenantId,
    userId: UserId,
    correlationId: CorrelationId,
    passkey: { readonly name: string },
  ): Promise<boolean> {
    const transport = this.#options.transport;
    if (transport === undefined) return false;
    try {
      const account = await this.#options.directory.findById(tenantId, userId);
      if (account === undefined || !EMAIL.test(account.identifier)) return false;
      const locale = (await this.#localeOf(tenantId, userId)) ?? 'en';
      const manage = new URL('/api/auth/passkeys', new URL(this.#options.resetUrl).origin);
      manage.searchParams.set('lang', locale);
      await this.#send(
        transport,
        { tenantId, userId, identifier: account.identifier },
        passkeyAddedEmail({
          locale,
          when: new Date(),
          passkey: passkey.name,
          manageUrl: manage.toString(),
        }),
        'security.passkey-added',
      );
      return true;
    } catch (error) {
      this.#log('warn', 'auth.passkey_added.notice_failed', {
        correlationId,
        error: (error as Error).name,
      });
      return false;
    }
  }

  /**
   * Tell a person who already has an account in the organisation that a product was added for them
   * (owner test of 23 Dec 2026), at their own address, in their own language. `link` is the
   * product's own address from configuration, never from a request. `false` when it could not be
   * sent. Never throws: the access is given either way.
   */
  public async notifyProductAccess(
    tenantId: TenantId,
    userId: UserId,
    correlationId: CorrelationId,
    access: { readonly product: InvitingProduct; readonly link: string },
  ): Promise<boolean> {
    const transport = this.#options.transport;
    if (transport === undefined) return false;
    try {
      const account = await this.#options.directory.findById(tenantId, userId);
      if (account === undefined || !EMAIL.test(account.identifier)) return false;
      const locale = (await this.#localeOf(tenantId, userId)) ?? 'en';
      const organisation = await this.#options.prisma.identityTenant.findUnique({
        where: { id: tenantId },
        select: { name: true },
      });
      await this.#send(
        transport,
        { tenantId, userId, identifier: account.identifier },
        productAccessEmail({
          locale,
          link: access.link,
          product: access.product,
          organisationName: organisation?.name,
        }),
        'security.product-access',
      );
      return true;
    } catch (error) {
      this.#log('warn', 'auth.product_access.notice_failed', {
        correlationId,
        error: (error as Error).name,
      });
      return false;
    }
  }

  /**
   * Tell each of an organisation's administrators that somebody who is not one gave a login or a
   * setup code (ADR-0016, owner decisions of 2 Dec 2026). Each in their own language, to their own
   * address; how many were told. Never throws: the login or code has been given either way.
   */
  public async notifyAdministrators(
    tenantId: TenantId,
    administrators: readonly UserId[],
    notice: {
      readonly action: 'login' | 'setup-code';
      readonly by: string;
      readonly login: string;
      readonly job?: string | undefined;
    },
    correlationId: CorrelationId,
  ): Promise<number> {
    const transport = this.#options.transport;
    if (transport === undefined) return 0;
    let told = 0;
    for (const userId of administrators) {
      try {
        const account = await this.#options.directory.findById(tenantId, userId);
        if (account === undefined || !EMAIL.test(account.identifier)) continue;
        const locale = (await this.#localeOf(tenantId, userId)) ?? 'en';
        await this.#send(
          transport,
          { tenantId, userId, identifier: account.identifier },
          employeeLoginNoticeEmail({ locale, when: new Date(), ...notice }),
          notice.action === 'login' ? 'security.employee-login-given' : 'security.setup-code-given',
        );
        told += 1;
      } catch (error) {
        this.#log('warn', 'auth.employee_login.admin_notice_failed', {
          correlationId,
          action: notice.action,
          error: (error as Error).name,
        });
      }
    }
    return told;
  }

  /** The passkeys an emailed reset removes (`PasskeyRuleHooks.passwordReset`); never fails it. */
  async #removePasskeys(
    tenantId: TenantId,
    userId: UserId,
    token: string,
    correlationId: CorrelationId,
  ): Promise<number> {
    const hooks = this.#passkeyRule;
    if (hooks === undefined) return 0;
    try {
      return await hooks.passwordReset(tenantId, userId, token, correlationId);
    } catch (error) {
      // The password is already set and every session ended; a passkey left behind is reported
      // as an operational event, never by undoing the reset.
      this.#log('error', 'auth.password_reset.passkeys_not_removed', {
        correlationId,
        error: (error as Error).name,
      });
      return 0;
    }
  }

  async #notifyChanged(
    tenantId: TenantId,
    userId: UserId,
    correlationId: CorrelationId,
    passkeysRemoved = 0,
  ): Promise<void> {
    const transport = this.#options.transport;
    if (transport === undefined) return;
    const account = await this.#options.directory.findById(tenantId, userId);
    if (account === undefined || !EMAIL.test(account.identifier)) return;
    try {
      const locale = (await this.#localeOf(tenantId, userId)) ?? 'en';
      const forgot = new URL('/api/auth/password/forgot', new URL(this.#options.resetUrl).origin);
      forgot.searchParams.set('lang', locale);
      await this.#send(
        transport,
        { tenantId, userId, identifier: account.identifier },
        passwordChangedEmail({
          locale,
          when: new Date(),
          forgotUrl: forgot.toString(),
          passkeysRemoved,
        }),
        'security.password-changed',
      );
    } catch (error) {
      // The password change has already happened; the notice is best effort and its failure is
      // an operational event, not a reason to undo anything.
      this.#log('warn', 'auth.password_changed.notice_failed', {
        correlationId,
        error: (error as Error).name,
      });
    }
  }

  async #lockAccount(tenantId: TenantId, userId: UserId): Promise<void> {
    await this.#options.prisma.withTenant(
      tenantId,
      (tx) =>
        tx.$queryRaw`select id from identity_account where tenant_id = ${tenantId} and id = ${userId} for update`,
    );
  }

  #schedule(job: () => Promise<void>): void {
    if (this.#inFlight.size >= this.#maxInFlight) {
      this.#log('warn', 'auth.password_reset.backlog_full', { inFlight: this.#inFlight.size });
      return;
    }
    const running: Promise<void> = job()
      .catch((error: unknown) => {
        this.#log('error', 'auth.password_reset.job_failed', { error: (error as Error).name });
      })
      .finally(() => {
        this.#inFlight.delete(running);
      });
    this.#inFlight.add(running);
  }

  async #audit(
    tenantId: TenantId,
    correlationId: CorrelationId,
    name: SecurityEventName,
    outcome: 'success' | 'failure',
    userId?: UserId,
    payload?: Readonly<Record<string, unknown>>,
  ): Promise<void> {
    await this.#options.audit
      .write(
        anonymousAuditEvent(tenantId, correlationId ?? toCorrelationId(prefixedId('corr')), {
          name,
          outcome,
          ...(userId === undefined ? {} : { actor: { kind: 'user' as const, id: userId } }),
          ...(payload === undefined ? {} : { payload }),
        }),
      )
      // Reported, never fatal, and never carrying the token or the address.
      .catch((error: unknown) => {
        this.#log('error', 'auth.password_reset.audit_failed', {
          event: name,
          error: (error as Error).name,
        });
      });
  }

  #log(level: 'info' | 'warn' | 'error', event: string, fields: Record<string, unknown>): void {
    this.#options.log?.(level, event, fields);
  }
}
