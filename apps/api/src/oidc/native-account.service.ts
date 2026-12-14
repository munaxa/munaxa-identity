import { Inject, Injectable } from '@nestjs/common';
import type { IdentityEnvironment, NativeClient } from '@identity/config';
import { toCorrelationId } from '@munaxa/types';
import type { Logger } from 'pino';

import { AccountSessionsService } from '../account/account-sessions.service.js';
import { resolvePrincipal, type Principal } from '../auth/principal.js';
import type { EmailLocale } from '../delivery/messages.js';
import { MfaFlowService, type MfaRefusal } from '../mfa/mfa-flow.service.js';
import type { SecurityStack } from '../platform/security.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from '../tokens.js';
import type { OidcRequestContext } from './oidc-provider.service.js';
import { NativeSignInService, type NativeFormOutcome } from './native-sign-in.service.js';

/**
 * What a person does from Munaxa's own app, on the app's own screens (owner request, 1 Dec 2026,
 * ADR-0014): turn two-step sign-in on or off, make new recovery codes, and reset a forgotten
 * password with a code from their email.
 *
 * Two-step settings (the device's own session, `Authorization: Bearer <access token>`):
 *
 *     GET  /api/auth/native/account/two-step?client_id=          on? required? codes left?
 *     POST /api/auth/native/account/confirm                       password (+ code when on)
 *     POST /api/auth/native/account/two-step/setup                a new secret for the authenticator
 *     POST /api/auth/native/account/two-step/confirm              the first code; recovery codes
 *     POST /api/auth/native/account/two-step/off                  turn it off
 *     POST /api/auth/native/account/two-step/recovery-codes       a new set
 *
 * These are a second door onto the very flows the web pages use (`MfaFlowService`): the same
 * step-up window, the same attempt budgets and lock, the same revocation of every other session
 * when the factor changes, and the same rule that a factor the policy requires cannot be turned
 * off. What they add: the caller is the bearer of a live access token whose session was made for
 * **this** native client (bound at sign-in, `NativeSignInService`), so a browser session's token is
 * refused here, and no cookie is read or set.
 *
 * The person's own account, from the same app session (owner request, 2 Dec 2026):
 *
 *     GET  /api/auth/native/account/sessions?client_id=          where I am signed in
 *     POST /api/auth/native/account/sessions/sign-out-others      sign out every other device
 *     POST /api/auth/native/account/password                      current + new password
 *
 * Again a second door onto what the web uses: the device list is `AccountSessionsService`'s (the
 * same allow-listed view, a coarse device name and never an address), and the password change is
 * `PasswordChange`'s (the current password proved, the policy and breach check, the step-up when
 * two-step is on, five guesses per account per quarter hour, and every session ended, this one
 * included, so the app signs in again with the new password).
 *
 * Password reset by code (no session):
 *
 *     POST /api/auth/native/password-reset                 email a code      200 whatever the address
 *     POST /api/auth/native/password-reset/code            the code          a reset token, once
 *     POST /api/auth/native/password-reset/new-password    token + password  set it, sign out everywhere
 *
 * The code is `PasswordRecovery`'s: kept as an HMAC, five wrong guesses end it, and a right one is
 * exchanged for Platform's ordinary reset token, which the last step spends exactly as the web page
 * spends a link's.
 */

const STEP_CODE = /^\d{6}$/;
const RECOVERY = /^[A-Za-z0-9 -]{8,40}$/;
const RESET_TOKEN = /^[A-Za-z0-9_-]{20,128}$/;
const ORGANISATION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const IDENTIFIER_MAX = 320;
const PASSWORD_MAX = 1024;

/** What the app reads for each refusal of a two-step change. */
const REFUSALS: Record<MfaRefusal, { status: NativeFormOutcome['status']; error: string }> = {
  unauthenticated: { status: 401, error: 'invalid_token' },
  expired: { status: 400, error: 'expired' },
  invalid: { status: 400, error: 'invalid_code' },
  locked: { status: 429, error: 'locked' },
  'reauth-required': { status: 403, error: 'confirm_required' },
  'not-enrolled': { status: 400, error: 'not_enabled' },
  'already-enrolled': { status: 400, error: 'already_enabled' },
  'required-by-policy': { status: 403, error: 'required_by_organization' },
  'session-too-large': { status: 503, error: 'temporarily_unavailable' },
  unavailable: { status: 503, error: 'temporarily_unavailable' },
};

const refused = (refusal: MfaRefusal): NativeFormOutcome => {
  const { status, error } = REFUSALS[refusal];
  return { status, body: { error }, ...(status === 429 ? { retryAfterSeconds: 900 } : {}) };
};

const INVALID: NativeFormOutcome = { status: 400, body: { error: 'invalid_request' } };
const UNAUTHENTICATED: NativeFormOutcome = { status: 401, body: { error: 'invalid_token' } };
const UNKNOWN_CLIENT: NativeFormOutcome = { status: 401, body: { error: 'invalid_client' } };

@Injectable()
export class NativeAccountService {
  public constructor(
    @Inject(SECURITY_STACK) private readonly security: SecurityStack,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
    @Inject(LOGGER) private readonly logger: Logger,
    private readonly flow: MfaFlowService,
    private readonly native: NativeSignInService,
    private readonly sessions: AccountSessionsService,
  ) {}

  public get enabled(): boolean {
    return this.native.enabled;
  }

  // -----------------------------------------------------------------------------------------------
  // Who is asking: a native client's own session
  // -----------------------------------------------------------------------------------------------

  /**
   * The bearer of a live access token whose session this client holds. Every refusal is the same
   * answer: which check failed is not the caller's business.
   */
  public async caller(
    authorization: string | undefined,
    clientId: unknown,
    context: OidcRequestContext,
  ): Promise<{ ok: true; principal: Principal } | { ok: false; outcome: NativeFormOutcome }> {
    const client = this.client(clientId, context);
    if (client === undefined) return { ok: false, outcome: UNKNOWN_CLIENT };
    const match = /^Bearer ([\x21-\x7e]{16,4096})$/.exec(authorization ?? '');
    if (match === null) return { ok: false, outcome: UNAUTHENTICATED };
    const resolved = await resolvePrincipal(this.security, match[1]);
    if (!resolved.ok) return { ok: false, outcome: UNAUTHENTICATED };
    if (
      !(await this.native.sessionHeldBy(
        resolved.principal.sessionId,
        client,
        resolved.principal.tenantId,
      ))
    ) {
      this.log('warn', 'native.account.refused', context, {
        client: client.clientId,
        reason: 'SESSION_NOT_THIS_CLIENT',
      });
      return { ok: false, outcome: UNAUTHENTICATED };
    }
    return { ok: true, principal: resolved.principal };
  }

  // -----------------------------------------------------------------------------------------------
  // Two-step settings
  // -----------------------------------------------------------------------------------------------

  public async twoStepStatus(principal: Principal): Promise<NativeFormOutcome> {
    const status = await this.flow.status(principal);
    return {
      status: 200,
      body: {
        available: status.available,
        enabled: status.enrolled,
        required: status.required,
        recovery_codes_left: status.recoveryCodesRemaining,
        confirmed: status.reauthenticated,
        has_password: await this.flow.hasPassword(principal),
      },
    };
  }

  /** "Confirm it's you": the password, and a code when two-step is on. Opens the step-up window. */
  public async confirm(
    principal: Principal,
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const password = body.password;
    if (typeof password !== 'string' || password === '' || password.length > PASSWORD_MAX) {
      return INVALID;
    }
    const answer = factorOf(body);
    if (answer === 'malformed') return INVALID;
    const outcome = await this.flow.reauthenticate(
      principal,
      { password, ...(answer ?? {}) },
      context,
    );
    if (!outcome.ok) {
      // A wrong password and a wrong code are one answer, as at sign-in.
      return outcome.refusal === 'invalid'
        ? { status: 400, body: { error: 'invalid_credentials' } }
        : refused(outcome.refusal);
    }
    return { status: 200, body: { ok: true, expires_in: outcome.value.expiresInSeconds } };
  }

  /** A new secret for the authenticator app, shown once. Needs a recent confirmation. */
  public async setup(
    principal: Principal,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const outcome = await this.flow.startEnrollment({ via: 'session', principal }, context);
    if (!outcome.ok) return refused(outcome.refusal);
    return { status: 200, body: { secret: outcome.value.secret, uri: outcome.value.uri } };
  }

  /** The first code from the authenticator: two-step is on, and the recovery codes, once. */
  public async confirmSetup(
    principal: Principal,
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const code = typeof body.code === 'string' ? body.code.replaceAll(/\s/g, '') : '';
    if (!STEP_CODE.test(code)) return INVALID;
    const outcome = await this.flow.confirmEnrollment({ via: 'session', principal }, code, context);
    if (!outcome.ok) return refused(outcome.refusal);
    this.log('info', 'native.account.two_step_on', context, {});
    return { status: 200, body: { recovery_codes: outcome.value.recoveryCodes } };
  }

  /** Turn two-step off. Needs a confirmation with a code; refused when the organisation requires it. */
  public async turnOff(
    principal: Principal,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const outcome = await this.flow.remove(principal, context);
    if (!outcome.ok) return refused(outcome.refusal);
    this.log('info', 'native.account.two_step_off', context, {});
    return { status: 200, body: { ok: true } };
  }

  public async newRecoveryCodes(
    principal: Principal,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const outcome = await this.flow.regenerateRecoveryCodes(principal, context);
    if (!outcome.ok) return refused(outcome.refusal);
    return { status: 200, body: { recovery_codes: outcome.value.recoveryCodes } };
  }

  // -----------------------------------------------------------------------------------------------
  // My devices and my password
  // -----------------------------------------------------------------------------------------------

  /**
   * Where this person is signed in: this device first, then the others by last use. Each entry is
   * the allow-listed view the web's "Your devices" shows, without the network prefix: a phone's
   * list has no need of one.
   */
  public async devices(accessToken: string): Promise<NativeFormOutcome> {
    const outcome = await this.sessions.list(accessToken);
    if (!outcome.ok) return UNAUTHENTICATED;
    const sessions = [...outcome.sessions]
      .sort(
        (left, right) =>
          Number(right.current) - Number(left.current) ||
          right.lastActiveAt.localeCompare(left.lastActiveAt),
      )
      .map((session) => ({
        id: session.id,
        current: session.current,
        device: session.device,
        signed_in_at: session.createdAt,
        last_active_at: session.lastActiveAt,
      }));
    return { status: 200, body: { sessions } };
  }

  /** Sign out every other device. No password: this is what a person does when they suspect one. */
  public async signOutOthers(
    accessToken: string,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const outcome = await this.sessions.revokeOthers(accessToken, context.correlationId);
    if (!outcome.ok) return UNAUTHENTICATED;
    this.log('info', 'native.account.signed_out_others', context, { sessions: outcome.revoked });
    return { status: 200, body: { ok: true, signed_out: outcome.revoked } };
  }

  /** Change the password: the current one, then the new one. Every session ends, this one too. */
  public async changePassword(
    accessToken: string,
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const { current_password: current, new_password: next } = body;
    if (
      typeof current !== 'string' ||
      current === '' ||
      current.length > PASSWORD_MAX ||
      typeof next !== 'string' ||
      next === '' ||
      next.length > PASSWORD_MAX
    ) {
      return INVALID;
    }
    const outcome = await this.security.passwordChange.change({
      accessToken,
      currentPassword: current,
      newPassword: next,
      correlationId: toCorrelationId(context.correlationId),
    });
    switch (outcome.kind) {
      case 'changed':
        this.log('info', 'native.account.password_changed', context, {});
        return { status: 200, body: { ok: true, signed_out: outcome.revokedSessions } };
      case 'unauthenticated':
        return UNAUTHENTICATED;
      case 'invalid-current-password':
        return { status: 400, body: { error: 'invalid_credentials' } };
      case 'reauthentication-required':
        // Two-step is on: the app confirms with a code first (`account/confirm`), then retries.
        return { status: 403, body: { error: 'confirm_required' } };
      case 'password-rejected':
        return {
          status: 400,
          body: {
            error: 'password_rejected',
            reason: outcome.code,
            violations: outcome.violations,
          },
        };
      case 'rate-limited':
        return {
          status: 429,
          body: { error: 'slow_down' },
          retryAfterSeconds: outcome.retryAfterSeconds,
        };
      default:
        return { status: 503, body: { error: 'temporarily_unavailable' }, retryAfterSeconds: 15 };
    }
  }

  // -----------------------------------------------------------------------------------------------
  // Forgotten password, by code
  // -----------------------------------------------------------------------------------------------

  /** Email a code. The same answer whether or not the address has an account. */
  public async resetRequest(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const client = this.client(body.client_id, context);
    if (client === undefined) return UNKNOWN_CLIENT;
    const typed = this.typed(body);
    if (typed === undefined) return INVALID;
    const outcome = await this.security.recovery.request({
      organisation: typed.organisation,
      identifier: typed.identifier,
      correlationId: toCorrelationId(context.correlationId),
      language: languageOf(body.lang),
      delivery: { kind: 'code', clientId: client.clientId },
      ...(context.ipAddress === undefined ? {} : { ipAddress: context.ipAddress }),
    });
    switch (outcome.kind) {
      case 'accepted':
        return {
          status: 200,
          body: {
            ok: true,
            expires_in: Math.floor(this.environment.IDENTITY_PASSWORD_RESET_TTL / 1_000),
          },
        };
      case 'rate-limited':
        return {
          status: 429,
          body: { error: 'slow_down' },
          retryAfterSeconds: outcome.retryAfterSeconds,
        };
      case 'disabled':
        return { status: 400, body: { error: 'reset_not_offered' } };
      default:
        return { status: 503, body: { error: 'temporarily_unavailable' } };
    }
  }

  /** The code from the email: a reset token for the new-password step, once. */
  public async resetCode(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const client = this.client(body.client_id, context);
    if (client === undefined) return UNKNOWN_CLIENT;
    const typed = this.typed(body);
    if (typed === undefined || typeof body.code !== 'string' || body.code.length > 32) {
      return INVALID;
    }
    const outcome = await this.security.recovery.redeemCode({
      clientId: client.clientId,
      organisation: typed.organisation,
      identifier: typed.identifier,
      code: body.code,
      correlationId: toCorrelationId(context.correlationId),
    });
    switch (outcome.kind) {
      case 'redeemed':
        return {
          status: 200,
          body: {
            reset_token: outcome.token,
            organization: outcome.organisation,
            expires_in: outcome.expiresInSeconds,
          },
        };
      case 'invalid-code':
        return { status: 400, body: { error: 'invalid_code' } };
      case 'locked':
        return { status: 400, body: { error: 'expired' } };
      case 'disabled':
        return { status: 400, body: { error: 'reset_not_offered' } };
      default:
        return { status: 503, body: { error: 'temporarily_unavailable' } };
    }
  }

  /**
   * A setup code from the person's administrator, with their organisation and employee number
   * (ADR-0015): a reset token for the new-password step, once. The same answers as an emailed code.
   */
  public async setupCode(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const client = this.client(body.client_id, context);
    if (client === undefined) return UNKNOWN_CLIENT;
    const { organization, employee_number: number, code } = body;
    if (
      typeof organization !== 'string' ||
      !ORGANISATION.test(organization.trim()) ||
      typeof number !== 'string' ||
      number.trim() === '' ||
      number.length > 64 ||
      typeof code !== 'string' ||
      code.length > 32
    ) {
      return INVALID;
    }
    const outcome = await this.security.recovery.redeemSetupCode({
      organisation: organization,
      employeeNumber: number,
      code,
      via: `native:${client.clientId}`,
      correlationId: toCorrelationId(context.correlationId),
    });
    switch (outcome.kind) {
      case 'redeemed':
        return {
          status: 200,
          body: {
            reset_token: outcome.token,
            organization: outcome.organisation,
            expires_in: outcome.expiresInSeconds,
          },
        };
      case 'invalid-code':
        return { status: 400, body: { error: 'invalid_code' } };
      case 'locked':
        return { status: 400, body: { error: 'expired' } };
      case 'disabled':
        return { status: 400, body: { error: 'reset_not_offered' } };
      default:
        return { status: 503, body: { error: 'temporarily_unavailable' } };
    }
  }

  /** The new password. Every session of the account ends, this device's included. */
  public async resetPassword(
    body: Readonly<Record<string, unknown>>,
    context: OidcRequestContext,
  ): Promise<NativeFormOutcome> {
    const client = this.client(body.client_id, context);
    if (client === undefined) return UNKNOWN_CLIENT;
    const { organization, reset_token: token, password } = body;
    if (
      typeof organization !== 'string' ||
      !ORGANISATION.test(organization) ||
      typeof token !== 'string' ||
      !RESET_TOKEN.test(token) ||
      typeof password !== 'string' ||
      password === '' ||
      password.length > PASSWORD_MAX
    ) {
      return INVALID;
    }
    const outcome = await this.security.recovery.complete({
      organisation: organization,
      token,
      password,
      correlationId: toCorrelationId(context.correlationId),
      ...(context.ipAddress === undefined ? {} : { ipAddress: context.ipAddress }),
    });
    switch (outcome.kind) {
      case 'completed':
        this.log('info', 'native.account.password_reset', context, { client: client.clientId });
        return { status: 200, body: { ok: true } };
      case 'password-rejected':
        return {
          status: 400,
          body: {
            error: 'password_rejected',
            reason: outcome.code,
            violations: outcome.violations,
          },
        };
      case 'invalid-token':
      case 'join-required':
        return { status: 400, body: { error: 'expired' } };
      case 'passkey-required':
        return { status: 403, body: { error: 'passkey_required' } };
      case 'disabled':
        return { status: 400, body: { error: 'reset_not_offered' } };
      default:
        return { status: 503, body: { error: 'temporarily_unavailable' } };
    }
  }

  // -----------------------------------------------------------------------------------------------

  private client(clientId: unknown, context: OidcRequestContext): NativeClient | undefined {
    const client = typeof clientId === 'string' ? this.native.client(clientId) : undefined;
    if (client === undefined) this.log('warn', 'native.account.client_refused', context, {});
    return client;
  }

  /** The address and organisation as typed, bounded; the organisation defaults as on the web. */
  private typed(
    body: Readonly<Record<string, unknown>>,
  ): { identifier: string; organisation: string } | undefined {
    const identifier = body.identifier;
    const organisation = body.organization;
    if (
      typeof identifier !== 'string' ||
      identifier.trim() === '' ||
      identifier.length > IDENTIFIER_MAX ||
      (organisation !== undefined &&
        (typeof organisation !== 'string' ||
          (organisation.trim() !== '' && !ORGANISATION.test(organisation.trim()))))
    ) {
      return undefined;
    }
    const named = typeof organisation === 'string' ? organisation.trim() : '';
    return {
      identifier: identifier.trim(),
      organisation: named === '' ? this.environment.IDENTITY_DEFAULT_ORGANISATION.trim() : named,
    };
  }

  /** Structured, and never a code, a token, a password or an address. */
  private log(
    level: 'info' | 'warn',
    event: string,
    context: OidcRequestContext,
    fields: Readonly<Record<string, unknown>>,
  ): void {
    this.logger[level]({ event, correlationId: context.correlationId, ...fields }, event);
  }
}

/** A six-digit code, or a recovery code, or neither; `malformed` when what was sent is junk. */
const factorOf = (
  body: Readonly<Record<string, unknown>>,
): { code: string } | { recoveryCode: string } | undefined | 'malformed' => {
  const code = body.code;
  const recovery = body.recovery_code;
  if (code !== undefined && code !== '') {
    if (typeof code !== 'string' || !STEP_CODE.test(code.replaceAll(/\s/g, ''))) return 'malformed';
    return { code: code.replaceAll(/\s/g, '') };
  }
  if (recovery !== undefined && recovery !== '') {
    if (typeof recovery !== 'string' || !RECOVERY.test(recovery.trim())) return 'malformed';
    return { recoveryCode: recovery.trim() };
  }
  return undefined;
};

const languageOf = (value: unknown): EmailLocale | undefined =>
  value === 'ar' ? 'ar' : value === 'en' ? 'en' : undefined;
