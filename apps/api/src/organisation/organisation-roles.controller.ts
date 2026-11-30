import { Controller, Delete, Get, Inject, Param, Put, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import type { IdentityEnvironment } from '@identity/config';

import { ENVIRONMENT, LOGGER } from '../tokens.js';
import {
  OrganisationRolesService,
  type Administrator,
  type RolesOutcome,
} from './organisation-roles.service.js';
import { answerOrganisation } from './organisation-http.js';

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

  private answer<T>(
    request: Request,
    response: Response,
    product: string,
    work: (admin: Administrator) => Promise<RolesOutcome<T>>,
  ): Promise<void> {
    return answerOrganisation(
      {
        request,
        response,
        product,
        environment: this.environment,
        logger: this.logger,
        caller: (token, key, correlationId) => this.roles.administrator(token, key, correlationId),
      },
      work,
    );
  }
}

/** Kept here as well as in `organisation-http.ts`, which owns them, for existing importers. */
export { PRODUCT_CREDENTIAL_HEADER, ROLES_STATUS, gateOf } from './organisation-http.js';
