import {
  Body,
  Controller,
  Delete,
  Get,
  Inject,
  Param,
  Post,
  Put,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import type { IdentityEnvironment } from '@identity/config';

import { ENVIRONMENT, LOGGER } from '../tokens.js';
import { OrganisationAccountsService, DIRECTORY_PAGE } from './organisation-accounts.service.js';
import {
  OrganisationRolesService,
  type Administrator,
  type RolesOutcome,
} from './organisation-roles.service.js';
import { answerOrganisation, type Caller } from './organisation-http.js';

/**
 * Sign-in accounts in the caller's own organisation, through a product (Work walkthrough C-1).
 * Contract: `docs/runbooks/organisation-roles.md` ("Accounts").
 *
 *     POST   /api/auth/organisation/products/:product/accounts
 *     GET    /api/auth/organisation/products/:product/accounts?ids=<id>,<id>
 *     POST   /api/auth/organisation/products/:product/accounts/:accountId/invitation
 *     DELETE /api/auth/organisation/products/:product/accounts/:accountId/invitation
 *     PUT    /api/auth/organisation/products/:product/accounts/:accountId/employee-number
 *
 * The same edge as the role routes (`organisation-http.ts`): no browser, the product's credential,
 * the administrator's own bearer token. Writes need the administration grant, or the narrower
 * employee-login grant (Work walkthrough F5: the employee role only, on accounts holding nothing
 * else), and a second factor; the directory read needs the product's membership read grant.
 */
@Controller('auth/organisation/products/:product/accounts')
export class OrganisationAccountsController {
  public constructor(
    private readonly accounts: OrganisationAccountsService,
    private readonly roles: OrganisationRolesService,
    @Inject(LOGGER) private readonly logger: Logger,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
  ) {}

  @Post()
  public async add(
    @Param('product') product: string,
    @Body() body: unknown,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const fields =
      typeof body === 'object' && body !== null && !Array.isArray(body)
        ? (body as Record<string, unknown>)
        : {};
    await this.answer(
      request,
      response,
      product,
      (admin) => this.accounts.add(admin, fields),
      this.administrator,
      (value: { readonly created: boolean }) => (value.created ? 201 : 200),
    );
  }

  @Get()
  public async directory(
    @Param('product') product: string,
    @Query('ids') ids: unknown,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const list =
      typeof ids === 'string'
        ? ids
            .split(',')
            .map((id) => id.trim())
            .slice(0, DIRECTORY_PAGE + 1)
        : [];
    await this.answer(
      request,
      response,
      product,
      (caller) => this.accounts.directory(caller.tenantId, list),
      this.reader,
    );
  }

  @Post(':accountId/invitation')
  public async resend(
    @Param('product') product: string,
    @Param('accountId') accountId: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.answer(
      request,
      response,
      product,
      (admin) => this.accounts.resend(admin, accountId),
      this.administrator,
    );
  }

  @Delete(':accountId/invitation')
  public async withdraw(
    @Param('product') product: string,
    @Param('accountId') accountId: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.answer(
      request,
      response,
      product,
      (admin) => this.accounts.withdraw(admin, accountId),
      this.administrator,
    );
  }

  /** `{ "employeeNumber": "EMP-2026-000123" }` to set or change it, `null` to remove it (ADR-0015). */
  @Put(':accountId/employee-number')
  public async employeeNumber(
    @Param('product') product: string,
    @Param('accountId') accountId: string,
    @Body() body: unknown,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const fields =
      typeof body === 'object' && body !== null && !Array.isArray(body)
        ? (body as Record<string, unknown>)
        : {};
    await this.answer(
      request,
      response,
      product,
      (admin) => this.accounts.setEmployeeNumber(admin, accountId, fields),
      this.administrator,
    );
  }

  /**
   * The writes: the product's administrator, or an employee-login caller (Work walkthrough F5),
   * whom the service holds to the employee role and to accounts holding nothing else.
   */
  private readonly administrator: Caller = (token, product, correlationId) =>
    this.roles.employeeLoginOfficer(token, product, correlationId);

  private readonly reader: Caller = (token, product, correlationId) =>
    this.roles.reader(token, product, correlationId);

  private answer<T>(
    request: Request,
    response: Response,
    product: string,
    work: (admin: Administrator) => Promise<RolesOutcome<T>>,
    caller: Caller,
    status?: (value: T) => number,
  ): Promise<void> {
    return answerOrganisation(
      {
        request,
        response,
        product,
        environment: this.environment,
        logger: this.logger,
        caller,
        ...(status === undefined ? {} : { status }),
      },
      work,
    );
  }
}
