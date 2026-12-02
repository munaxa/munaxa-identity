import { Controller, Inject, Param, Post, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import type { IdentityEnvironment } from '@identity/config';

import { ENVIRONMENT, LOGGER } from '../tokens.js';
import { OrganisationRolesService } from './organisation-roles.service.js';
import { OrganisationSetupCodeService } from './organisation-setup-code.service.js';
import { answerOrganisation } from './organisation-http.js';

/**
 * A setup code for a member with no email address, by their organisation's administrator, through
 * a product (`organisation-setup-code.service.ts`, ADR-0015). Contract:
 * `docs/runbooks/organisation-roles.md`, "Employee numbers and setup codes".
 *
 *     POST /api/auth/organisation/products/:product/accounts/:accountId/setup-code
 *
 * The same edge as the role, account and two-step routes (`organisation-http.ts`). The answer holds
 * the code: `cache-control: no-store`, and the product shows it once.
 */
@Controller('auth/organisation/products/:product/accounts')
export class OrganisationSetupCodeController {
  public constructor(
    private readonly setupCodes: OrganisationSetupCodeService,
    private readonly roles: OrganisationRolesService,
    @Inject(LOGGER) private readonly logger: Logger,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
  ) {}

  @Post(':accountId/setup-code')
  public async issue(
    @Param('product') product: string,
    @Param('accountId') accountId: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    response.setHeader('cache-control', 'no-store');
    await answerOrganisation(
      {
        request,
        response,
        product,
        environment: this.environment,
        logger: this.logger,
        // An administrator, or an employee-login caller for an employee's login only, and then
        // the administrators are emailed (ADR-0016, owner decision of 2 Dec 2026).
        caller: (token, key, correlationId) =>
          this.roles.employeeLoginOfficer(token, key, correlationId),
      },
      (admin) => this.setupCodes.issue(admin, accountId),
    );
  }
}
