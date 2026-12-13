import { Controller, Delete, Inject, Param, Post, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import type { IdentityEnvironment } from '@identity/config';

import { ENVIRONMENT, LOGGER } from '../tokens.js';
import { OrganisationRolesService, type Administrator } from './organisation-roles.service.js';
import {
  OrganisationSignInBlockService,
  type SignInBlockAnswer,
} from './organisation-sign-in-block.service.js';
import { answerOrganisation } from './organisation-http.js';
import type { RolesOutcome } from './organisation-roles.service.js';

/**
 * Stop a person signing in to this organisation and end their sign-ins, or let them in again
 * (`organisation-sign-in-block.service.ts`, owner decision of 13 Dec 2026).
 *
 *     POST   /api/auth/organisation/products/:product/accounts/:accountId/sign-in-block
 *     DELETE /api/auth/organisation/products/:product/accounts/:accountId/sign-in-block
 *
 * The same edge and callers as the setup code (`organisation-http.ts`).
 */
@Controller('auth/organisation/products/:product/accounts')
export class OrganisationSignInBlockController {
  public constructor(
    private readonly blocks: OrganisationSignInBlockService,
    private readonly roles: OrganisationRolesService,
    @Inject(LOGGER) private readonly logger: Logger,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
  ) {}

  @Post(':accountId/sign-in-block')
  public async block(
    @Param('product') product: string,
    @Param('accountId') accountId: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.answer(request, response, product, (admin) => this.blocks.block(admin, accountId));
  }

  @Delete(':accountId/sign-in-block')
  public async unblock(
    @Param('product') product: string,
    @Param('accountId') accountId: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.answer(request, response, product, (admin) => this.blocks.unblock(admin, accountId));
  }

  private answer(
    request: Request,
    response: Response,
    product: string,
    work: (admin: Administrator) => Promise<RolesOutcome<SignInBlockAnswer>>,
  ): Promise<void> {
    response.setHeader('cache-control', 'no-store');
    return answerOrganisation(
      {
        request,
        response,
        product,
        environment: this.environment,
        logger: this.logger,
        // An administrator, or HR for an employee-only login (ADR-0016).
        caller: (token, key, correlationId) =>
          this.roles.employeeLoginOfficer(token, key, correlationId),
      },
      work,
    );
  }
}
