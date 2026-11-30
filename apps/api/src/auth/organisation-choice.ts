import { secureToken, sha256Hex } from '@munaxa/crypto';
import type { CachePort } from '@munaxa/interfaces';
import { cacheKey, type AuthMethod, type TenantId, type UserId } from '@munaxa/types';

import { userAgentDigest } from '../mfa/mfa-challenges.js';

/**
 * "Which organisation?" after a sign-in that named none (ADR-0010).
 *
 * The password was right and the person belongs to more than one organisation, so they pick one
 * before any session exists. What sits between the two steps is this record, built exactly like an
 * MFA challenge (`MfaChallenges`): a 256-bit random token in an `httpOnly` cookie, held in the shared
 * cache under its SHA-256 only, bound to the browser's user agent, short-lived, and spent by one
 * `DEL` that exactly one request wins.
 *
 * It says only that this home credential's password was proven, and whether a second factor is
 * still owed. It is not a session and grants nothing on its own: the chosen organisation must be one
 * of the person's live memberships when the choice is made, and its own second-factor rule is
 * applied then (`AuthService.continueAs`).
 */
export interface OrganisationChoiceRecord {
  readonly v: 1;
  readonly homeTenantId: TenantId;
  readonly homeUserId: UserId;
  /** The home credential's token version when the password was proven. */
  readonly homeTokenVersion: number;
  /** `true` when the password check already said a second factor is owed. */
  readonly mfaOwed: boolean;
  readonly authMethods: readonly AuthMethod[];
  readonly userAgentDigest: string;
  readonly expiresAt: number;
}

/** Long enough to read a list and click; a choice is a click, not a form. */
export const ORGANISATION_CHOICE_TTL_MS = 5 * 60 * 1_000;

const TOKEN_SHAPE = /^[A-Za-z0-9_-]{40,64}$/;

export class OrganisationChoices {
  public constructor(
    private readonly cache: CachePort,
    private readonly now: () => number = Date.now,
  ) {}

  public async issue(
    input: Omit<OrganisationChoiceRecord, 'v' | 'userAgentDigest' | 'expiresAt'> & {
      readonly userAgent?: string | undefined;
    },
  ): Promise<{ readonly token: string; readonly ttlMs: number }> {
    const token = secureToken(32);
    const record: OrganisationChoiceRecord = {
      v: 1,
      homeTenantId: input.homeTenantId,
      homeUserId: input.homeUserId,
      homeTokenVersion: input.homeTokenVersion,
      mfaOwed: input.mfaOwed,
      authMethods: [...input.authMethods],
      userAgentDigest: userAgentDigest(input.userAgent),
      expiresAt: this.now() + ORGANISATION_CHOICE_TTL_MS,
    };
    await this.cache.set(this.#key(token), record, { ttl: ORGANISATION_CHOICE_TTL_MS });
    return { token, ttlMs: ORGANISATION_CHOICE_TTL_MS };
  }

  /** Read without spending: for drawing the list again. */
  public async peek(
    token: string | undefined,
    userAgent: string | undefined,
  ): Promise<OrganisationChoiceRecord | undefined> {
    if (token === undefined || !TOKEN_SHAPE.test(token)) return undefined;
    const record = await this.cache.get<OrganisationChoiceRecord>(this.#key(token));
    if (record?.v !== 1) return undefined;
    if (this.now() >= record.expiresAt) return undefined;
    if (record.userAgentDigest !== userAgentDigest(userAgent)) return undefined;
    return record;
  }

  /** Spend it. Exactly one caller across the fleet gets the record. */
  public async take(
    token: string | undefined,
    userAgent: string | undefined,
  ): Promise<OrganisationChoiceRecord | undefined> {
    const record = await this.peek(token, userAgent);
    if (record === undefined || token === undefined) return undefined;
    return (await this.cache.delete(this.#key(token))) ? record : undefined;
  }

  #key(token: string): string {
    return cacheKey('auth', 'organisation-choice', sha256Hex(token));
  }
}
