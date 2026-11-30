import { Controller, Delete, Get, Inject, Param, Put, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import type { IdentityEnvironment } from '@identity/config';

import { ENVIRONMENT, LOGGER } from '../tokens.js';
import {
  OrganisationRolesService,
  type Administrator,
  type RolesOutcome,
  type RolesRefusal,
} from './organisation-roles.service.js';

/**
 * A product's roles in the caller's own organisation (ADR-0009). Contract:
 * `docs/runbooks/organisation-roles.md`.
 *
 *     GET    /api/auth/organisation/products/:product/roles
 *     GET    /api/auth/organisation/products/:product/members/:accountId/roles
 *     PUT    /api/auth/organisation/products/:product/members/:accountId/roles/:role
 *     DELETE /api/auth/organisation/products/:product/members/:accountId/roles/:role
 *
 * `Authorization: Bearer <the administrator's access token>` and nothing else: the session cookie
 * is deliberately not read, so these routes are called by a product's API on a person's behalf and
 * a browser on another site cannot ride an administrator's cookie into them. That is also why the
 * edge lets them through without an `Origin` (`SERVER_TO_SERVER_PREFIXES`). The invariant is
 * enforced, not only kept (Work security review I-1): a request that carries the session cookie, an
 * `Origin` or `Sec-Fetch-Site` came from a browser and is refused `BROWSER_REQUEST_REFUSED` before
 * anything else, so no future handler under this prefix can be reached from one.
 *
 * **The product proves it is the caller** (M-4): with `IDENTITY_PRODUCT_CREDENTIAL_<PRODUCT>`
 * configured, `x-munaxa-product-credential` must carry it (compared in constant time), or the
 * request is refused `PRODUCT_CREDENTIAL_REQUIRED`. With `IDENTITY_ORGANISATION_API=disabled` every
 * route answers 404 `ORGANISATION_API_DISABLED`.
 *
 * PUT and DELETE are idempotent: doing either twice answers `changed: false` the second time.
 * Every answer is `no-store`.
 */
@Controller('auth/organisation/products/:product')
export class OrganisationRolesController {
  public constructor(
    private readonly roles: OrganisationRolesService,
    @Inject(LOGGER) private readonly logger: Logger,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
  ) {}

  @Get('roles')
  public async list(
    @Param('product') product: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.answer(request, response, product, async (admin) => ({
      ok: true,
      value: { roles: await this.roles.roles(admin) },
    }));
  }

  @Get('members/:accountId/roles')
  public async member(
    @Param('product') product: string,
    @Param('accountId') accountId: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.answer(request, response, product, (admin) =>
      this.roles.memberRoles(admin, accountId),
    );
  }

  @Put('members/:accountId/roles/:role')
  public async assign(
    @Param('product') product: string,
    @Param('accountId') accountId: string,
    @Param('role') role: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.answer(request, response, product, (admin) =>
      this.roles.assign(admin, accountId, role),
    );
  }

  @Delete('members/:accountId/roles/:role')
  public async remove(
    @Param('product') product: string,
    @Param('accountId') accountId: string,
    @Param('role') role: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.answer(request, response, product, (admin) =>
      this.roles.remove(admin, accountId, role),
    );
  }

  /** Authorise, run, and render: a refusal as its code, a dependency failure as a bare 503. */
  private async answer<T>(
    request: Request,
    response: Response,
    product: string,
    work: (admin: Administrator) => Promise<RolesOutcome<T>>,
  ): Promise<void> {
    response.setHeader('cache-control', 'no-store');
    const correlationId =
      (request as Request & { correlationId?: string }).correlationId ?? randomUUID();
    const gate = gateOf(request, product, this.environment);
    if (gate !== undefined) {
      const [status, code] = gate;
      response.status(status).json({ code });
      return;
    }
    try {
      const admin = await this.roles.administrator(bearerOf(request), product, correlationId);
      if (!admin.ok) {
        refuse(response, admin.refusal);
        return;
      }
      const outcome = await work(admin.value);
      if (!outcome.ok) {
        refuse(response, outcome.refusal);
        return;
      }
      response.status(200).json(outcome.value);
    } catch (error) {
      this.logger.error(
        {
          event: 'organisation.roles_unavailable',
          errorName: error instanceof Error ? error.name : 'unknown',
          correlationId,
        },
        'organisation role administration dependency unavailable',
      );
      if (!response.headersSent) {
        response.status(503).setHeader('retry-after', '5').json({ code: 'AUTH_UNAVAILABLE' });
      }
    }
  }
}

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
};

const refuse = (response: Response, refusal: RolesRefusal): void => {
  const [status, code] = ROLES_STATUS[refusal];
  if (refusal === 'rate-limited') response.setHeader('retry-after', '60');
  response.status(status).json({ code });
};

const SESSION_COOKIE = /(?:^|;\s*)(?:__Host-)?mx_session=/;
export const PRODUCT_CREDENTIAL_HEADER = 'x-munaxa-product-credential';

/** The product credentials this deployment configured, by product key. Empty: none required. */
const credentialsOf = (environment: IdentityEnvironment): Readonly<Record<string, string>> => ({
  work: environment.IDENTITY_PRODUCT_CREDENTIAL_WORK.trim(),
});

const digest = (value: string): Buffer => createHash('sha256').update(value).digest();

/**
 * What is refused before the token is even read: the API switched off, a request from a browser
 * (I-1), and a caller that is not the product (M-4). `undefined` when none applies.
 */
export const gateOf = (
  request: Request,
  product: string,
  environment: IdentityEnvironment,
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
  const expected = credentialsOf(environment)[product] ?? '';
  if (expected === '') return undefined;
  const presented = request.headers[PRODUCT_CREDENTIAL_HEADER];
  if (typeof presented !== 'string' || !timingSafeEqual(digest(presented), digest(expected))) {
    return [401, 'PRODUCT_CREDENTIAL_REQUIRED'];
  }
  return undefined;
};

/** `Authorization: Bearer <token>`, case-insensitive scheme, exactly one value. Never the cookie. */
const bearerOf = (request: Request): string | undefined => {
  const raw = request.headers.authorization;
  if (typeof raw !== 'string') return undefined;
  const match = /^Bearer[ ]+([^\s]+)$/i.exec(raw.trim());
  return match?.[1];
};
