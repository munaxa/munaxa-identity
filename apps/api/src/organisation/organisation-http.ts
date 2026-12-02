import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import type { IdentityEnvironment } from '@identity/config';

import type { Administrator, RolesOutcome, RolesRefusal } from './organisation-roles.service.js';

/**
 * The HTTP edge of `/api/auth/organisation/products/:product/…`, shared by the role and the account
 * controllers so both refuse exactly the same requests the same way (ADR-0009, Work security
 * review M-4, I-1, N-1).
 */

/** Status and code per refusal. The codes are the contract a product's screen is built on. */
export const ROLES_STATUS: Record<RolesRefusal, readonly [number, string]> = {
  unauthenticated: [401, 'AUTH_UNAUTHENTICATED'],
  forbidden: [403, 'AUTH_FORBIDDEN'],
  'mfa-required': [403, 'AUTH_MFA_REQUIRED'],
  'unknown-product': [404, 'PRODUCT_NOT_FOUND'],
  'invalid-request': [400, 'INVALID_REQUEST'],
  'account-not-found': [404, 'ACCOUNT_NOT_FOUND'],
  'account-disabled': [409, 'ACCOUNT_DISABLED'],
  'role-not-found': [404, 'ROLE_NOT_FOUND'],
  'session-too-large': [422, 'ROLE_ASSIGNMENT_TOO_LARGE'],
  'last-administrator': [409, 'LAST_ADMINISTRATOR'],
  'self-assignment': [403, 'SELF_ASSIGNMENT'],
  'segregation-of-duties': [409, 'SEGREGATION_OF_DUTIES'],
  'reauthentication-required': [403, 'REAUTHENTICATION_REQUIRED'],
  'rate-limited': [429, 'RATE_LIMITED'],
  'invalid-email': [400, 'INVALID_EMAIL'],
  // One answer for: disabled here, signs in to another organisation, or a domain another
  // organisation's company sign-in owns. Which of them is not the administrator's to learn.
  'account-unavailable': [409, 'ACCOUNT_UNAVAILABLE'],
  'account-in-use': [409, 'ACCOUNT_IN_USE'],
  'invited-recently': [429, 'INVITED_RECENTLY'],
  'new-account-limit': [429, 'NEW_ACCOUNT_LIMIT'],
  'invitation-not-sent': [503, 'INVITATION_NOT_SENT'],
  'not-enrolled': [409, 'MFA_NOT_ENROLLED'],
  'self-reset': [403, 'SELF_RESET'],
  // The person's two-step protects another organisation too: theirs, or Munaxa's, to reset.
  'account-elsewhere': [409, 'ACCOUNT_ELSEWHERE'],
  'reset-limit': [429, 'RESET_DAILY_LIMIT'],
  'reset-unavailable': [503, 'TWO_STEP_RESET_UNAVAILABLE'],
  // The approving administrator was made one by the administrator who asked, or after the request.
  'second-administrator-required': [403, 'SECOND_ADMINISTRATOR_REQUIRED'],
  'invalid-employee-number': [400, 'INVALID_EMPLOYEE_NUMBER'],
  // Another sign-in of this organisation has the number.
  'employee-number-taken': [409, 'EMPLOYEE_NUMBER_TAKEN'],
  // A login with no email address signs in only by its number, so it keeps one.
  'employee-number-required': [409, 'EMPLOYEE_NUMBER_REQUIRED'],
  // A setup code is for a login with no email address; one with an address resets by email.
  'has-email': [409, 'ACCOUNT_HAS_EMAIL'],
  // Administrators and holders of privileged roles get their setup code from Munaxa.
  'privileged-account': [409, 'PRIVILEGED_ACCOUNT'],
  'setup-code-limit': [429, 'SETUP_CODE_DAILY_LIMIT'],
  'setup-code-unavailable': [503, 'SETUP_CODE_UNAVAILABLE'],
};

export const refuse = (response: Response, refusal: RolesRefusal): void => {
  const [status, code] = ROLES_STATUS[refusal];
  if (refusal === 'rate-limited') response.setHeader('retry-after', '60');
  if (refusal === 'invited-recently') response.setHeader('retry-after', '600');
  if (refusal === 'reset-limit' || refusal === 'setup-code-limit') {
    response.setHeader('retry-after', '3600');
  }
  response.status(status).json({ code });
};

const SESSION_COOKIE = /(?:^|;\s*)(?:__Host-)?mx_session=/;
export const PRODUCT_CREDENTIAL_HEADER = 'x-munaxa-product-credential';

/**
 * The product credentials this deployment accepts, by product key: the current one and, during a
 * rotation, the next (N-1). An empty list: none required.
 */
const credentialsOf = (
  environment: IdentityEnvironment,
): Readonly<Record<string, readonly (readonly ['current' | 'next', string])[]>> => ({
  work: (
    [
      ['current', environment.IDENTITY_PRODUCT_CREDENTIAL_WORK.trim()],
      ['next', (environment.IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT ?? '').trim()],
    ] as const
  ).filter(([, value]) => value !== ''),
});

const digest = (value: string): Buffer => createHash('sha256').update(value).digest();

/**
 * Which configured credential a presented value is: compared against every one in constant time
 * (no early exit), so timing says nothing about which matched or how close a guess was.
 */
const matchingCredential = (
  presented: string,
  accepted: readonly (readonly ['current' | 'next', string])[],
): 'current' | 'next' | undefined => {
  const offered = digest(presented);
  let matched: 'current' | 'next' | undefined;
  for (const [name, value] of accepted) {
    if (timingSafeEqual(offered, digest(value)) && matched === undefined) matched = name;
  }
  return matched;
};

/**
 * What is refused before the token is even read: the API switched off, a request from a browser
 * (I-1), and a caller that is not the product (M-4). `undefined` when none applies. `onMatch` is
 * told which credential matched, for the rotation's log line.
 */
export const gateOf = (
  request: Request,
  product: string,
  environment: IdentityEnvironment,
  onMatch?: (credential: 'current' | 'next') => void,
): readonly [number, string] | undefined => {
  if (environment.IDENTITY_ORGANISATION_API === 'disabled') {
    return [404, 'ORGANISATION_API_DISABLED'];
  }
  const cookie = request.headers.cookie;
  if (
    (typeof cookie === 'string' && SESSION_COOKIE.test(cookie)) ||
    request.headers.origin !== undefined ||
    request.headers['sec-fetch-site'] !== undefined
  ) {
    return [403, 'BROWSER_REQUEST_REFUSED'];
  }
  const accepted = credentialsOf(environment)[product] ?? [];
  if (accepted.length === 0) return undefined;
  const presented = request.headers[PRODUCT_CREDENTIAL_HEADER];
  const matched =
    typeof presented === 'string' ? matchingCredential(presented, accepted) : undefined;
  if (matched === undefined) return [401, 'PRODUCT_CREDENTIAL_REQUIRED'];
  onMatch?.(matched);
  return undefined;
};

/** `Authorization: Bearer <token>`, case-insensitive scheme, exactly one value. Never the cookie. */
export const bearerOf = (request: Request): string | undefined => {
  const raw = request.headers.authorization;
  if (typeof raw !== 'string') return undefined;
  const match = /^Bearer[ ]+([^\s]+)$/i.exec(raw.trim());
  return match?.[1];
};

/** Who is asking, for one request: the administrator (`administer`) or a member list reader. */
export type Caller = (
  token: string | undefined,
  product: string,
  correlationId: string,
) => Promise<RolesOutcome<Administrator>>;

/**
 * Gate, authorise, run and render one request: a refusal as its code, a dependency failure as a
 * bare 503. Every answer is `no-store`.
 */
export const answerOrganisation = async <T>(
  context: {
    readonly request: Request;
    readonly response: Response;
    readonly product: string;
    readonly environment: IdentityEnvironment;
    readonly logger: Logger;
    readonly caller: Caller;
    readonly status?: (value: T) => number;
  },
  work: (admin: Administrator) => Promise<RolesOutcome<T>>,
): Promise<void> => {
  const { request, response, product, logger } = context;
  response.setHeader('cache-control', 'no-store');
  const correlationId =
    (request as Request & { correlationId?: string }).correlationId ?? randomUUID();
  const gate = gateOf(request, product, context.environment, (credential) => {
    if (credential === 'next') {
      logger.info(
        { event: 'organisation.product_credential', credential, product, correlationId },
        'product credential matched the next value',
      );
    }
  });
  if (gate !== undefined) {
    const [status, code] = gate;
    response.status(status).json({ code });
    return;
  }
  try {
    const admin = await context.caller(bearerOf(request), product, correlationId);
    if (!admin.ok) {
      refuse(response, admin.refusal);
      return;
    }
    const outcome = await work(admin.value);
    if (!outcome.ok) {
      refuse(response, outcome.refusal);
      return;
    }
    response.status(context.status?.(outcome.value) ?? 200).json(outcome.value);
  } catch (error) {
    logger.error(
      {
        event: 'organisation.roles_unavailable',
        errorName: error instanceof Error ? error.name : 'unknown',
        correlationId,
      },
      'organisation administration dependency unavailable',
    );
    if (!response.headersSent) {
      response.status(503).setHeader('retry-after', '5').json({ code: 'AUTH_UNAVAILABLE' });
    }
  }
};
