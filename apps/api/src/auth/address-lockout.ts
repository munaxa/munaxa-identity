import { sha256Hex } from '@munaxa/crypto';
import type { CachePort } from '@munaxa/interfaces';
import { cacheKey } from '@munaxa/types';

/**
 * The lockout an attacker sees, for the two sign-ins whose password is checked somewhere else than
 * the organisation the request named (ADR-0010, review R-1 and R-2).
 *
 * Platform's `LoginService` keeps a failure counter per (organisation, address) and checks the
 * password where the credential lives: for a linked membership, at the person's **home**. Left at
 * that, the answer leaked two things:
 *
 * - R-1: a sign-in naming no organisation reached a lockout only for an address that has an account
 *   somewhere, so "429 after ten tries" meant "this address is a Munaxa user".
 * - R-2: once the home was locked, every organisation the person belongs to answered 429 at once
 *   while every other organisation answered 401, which listed the person's organisations.
 *
 * So these two paths answer from a counter of their own, kept for the **scope the request named**
 * (the named organisation, or one shared scope for "no organisation") and counted the same way for
 * every address, known or not. Platform's own counter at the home still runs underneath and still
 * stops the password check; its lockout is reported as a wrong password here, never as 429. A
 * person locked at home who tries through another organisation is told the password is wrong,
 * which is the price of not telling anybody else where they belong.
 */
export const NO_ORGANISATION_SCOPE = '~no-organisation';

export class AddressLockout {
  public constructor(
    private readonly cache: CachePort | undefined,
    private readonly maxAttempts: number,
    private readonly lockoutMs: number,
    private readonly windowMs: number = 15 * 60 * 1_000,
  ) {}

  /** Seconds until the lock ends, or `undefined` when this scope may try. */
  public async locked(scope: string, identifier: string): Promise<number | undefined> {
    if (this.cache === undefined) return undefined;
    return (await this.cache.has(this.#lockKey(scope, identifier)))
      ? Math.ceil(this.lockoutMs / 1_000)
      : undefined;
  }

  public async recordFailure(scope: string, identifier: string): Promise<void> {
    if (this.cache === undefined) return;
    const failures = await this.cache.increment(this.#failureKey(scope, identifier), 1, {
      ttl: this.windowMs,
    });
    if (failures >= this.maxAttempts) {
      await this.cache.set(this.#lockKey(scope, identifier), Date.now(), { ttl: this.lockoutMs });
    }
  }

  public async clear(scope: string, identifier: string): Promise<void> {
    await this.cache?.delete(this.#failureKey(scope, identifier));
    await this.cache?.delete(this.#lockKey(scope, identifier));
  }

  #failureKey(scope: string, identifier: string): string {
    return cacheKey('auth', 'address-failures', scope, digest(identifier));
  }

  #lockKey(scope: string, identifier: string): string {
    return cacheKey('auth', 'address-lock', scope, digest(identifier));
  }
}

const digest = (identifier: string): string =>
  sha256Hex(identifier.trim().toLowerCase()).slice(0, 32);
