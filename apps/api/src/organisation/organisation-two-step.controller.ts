import { Controller, Inject, Param, Post, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import type { IdentityEnvironment } from '@identity/config';

import { ENVIRONMENT, LOGGER } from '../tokens.js';
import { OrganisationRolesService } from './organisation-roles.service.js';
import { OrganisationTwoStepService } from './organisation-two-step.service.js';
import { answerOrganisation } from './organisation-http.js';

/**
 * Reset a member's two-step sign-in, by their organisation's administrator, through a product
 * (`organisation-two-step.service.ts`). Contract: `docs/runbooks/organisation-roles.md`,
 * "Two-step reset".
 *
 *     POST /api/auth/organisation/products/:product/accounts/:accountId/two-step-reset
 *
 * The same edge as the role and account routes (`organisation-http.ts`): no browser, the product's
 * credential, the administrator's own bearer token, the administration grant and a second factor.
 * `200 { result: "reset" }` when it happened, `202 { result: "approval-needed" }` when the person
 * is an administrator and a second administrator must make the same request.
 */
@Controller('auth/organisation/products/:product/accounts')
export class OrganisationTwoStepController {
  public constructor(
    private readonly twoStep: OrganisationTwoStepService,
    private readonly roles: OrganisationRolesService,
    @Inject(LOGGER) private readonly logger: Logger,
    @Inject(ENVIRONMENT) private readonly environment: IdentityEnvironment,
  ) {}

  @Post(':accountId/two-step-reset')
  public async reset(
    @Param('product') product: string,
    @Param('accountId') accountId: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await answerOrganisation(
      {
        request,
        response,
        product,
        environment: this.environment,
        logger: this.logger,
        caller: (token, key, correlationId) => this.roles.administrator(token, key, correlationId),
        status: (value: { readonly result: string }) =>
          value.result === 'approval-needed' ? 202 : 200,
      },
      (admin) => this.twoStep.reset(admin, accountId),
    );
  }
}
