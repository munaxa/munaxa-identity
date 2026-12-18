import {
  Module,
  type MiddlewareConsumer,
  type NestModule,
  type OnApplicationShutdown,
} from '@nestjs/common';
import { loadEnvironment, type IdentityEnvironment } from '@identity/config';

import type { Logger } from 'pino';

import { AccountSessionsController } from './account/account-sessions.controller.js';
import { AccountSessionsService } from './account/account-sessions.service.js';
import { AuthController } from './auth/auth.controller.js';
import { AuthService } from './auth/auth.service.js';
import { TokenIntrospectionController } from './auth/token-introspection.js';
import { MfaController } from './mfa/mfa.controller.js';
import { RecoveryCodesController } from './mfa/recovery-codes.controller.js';
import { MfaFlowService } from './mfa/mfa-flow.service.js';
import { HealthController } from './health/health.controller.js';
import { PasswordChangeController } from './password/password-change.controller.js';
import { PasswordRecoveryController } from './password/password-recovery.controller.js';
import { PrismaService } from './persistence/prisma.service.js';
import { buildSecurityStack, type SecurityStack } from './platform/security.js';
import { createLogger } from './observability/logger.js';
import { RequestLogMiddleware } from './observability/request-log.middleware.js';
import { EdgeMiddleware } from './security/edge.middleware.js';
import { OidcProviderController } from './oidc/oidc-provider.controller.js';
import { NativeAccountController } from './oidc/native-account.controller.js';
import { NativeAccountService } from './oidc/native-account.service.js';
import { NativeSignInController } from './oidc/native-sign-in.controller.js';
import { NativeExchangeService } from './oidc/native-exchange.service.js';
import { NativeSignInService } from './oidc/native-sign-in.service.js';
import { OidcAccountsService } from './oidc/oidc-accounts.service.js';
import { OidcSetupCodeService } from './oidc/oidc-setup-code.service.js';
import { OidcSignInRuleService } from './oidc/oidc-sign-in-rule.service.js';
import { OidcOrganisationsService } from './oidc/oidc-organisations.service.js';
import { OidcWorkOwnerService } from './oidc/oidc-work-owner.service.js';
import { OidcProviderService } from './oidc/oidc-provider.service.js';
import { SsoController } from './sso/sso.controller.js';
import { OrganisationAccountsController } from './organisation/organisation-accounts.controller.js';
import { OrganisationAccountsService } from './organisation/organisation-accounts.service.js';
import { OrganisationRolesController } from './organisation/organisation-roles.controller.js';
import { OrganisationRolesService } from './organisation/organisation-roles.service.js';
import { OrganisationSetupCodeController } from './organisation/organisation-setup-code.controller.js';
import { OrganisationSignInBlockController } from './organisation/organisation-sign-in-block.controller.js';
import { OrganisationSignInBlockService } from './organisation/organisation-sign-in-block.service.js';
import { OrganisationSetupCodeService } from './organisation/organisation-setup-code.service.js';
import { OrganisationTwoStepController } from './organisation/organisation-two-step.controller.js';
import { AssetLinksController } from './passkeys/asset-links.controller.js';
import { NativePasskeysController } from './passkeys/native-passkeys.controller.js';
import { OrganisationSignInRuleController } from './passkeys/organisation-sign-in-rule.controller.js';
import { PasskeyStore } from './passkeys/passkey-store.js';
import { PasskeyService } from './passkeys/passkey.service.js';
import { PasskeysController } from './passkeys/passkeys.controller.js';
import { SignInRules } from './passkeys/sign-in-rules.js';
import { OrganisationTwoStepService } from './organisation/organisation-two-step.service.js';
import { SsoService } from './sso/sso.service.js';
import { ENVIRONMENT, LOGGER, SECURITY_STACK } from './tokens.js';

/**
 * The application.
 *
 * The security stack is a single async provider rather than a dozen: every Platform service shares
 * a cache, a clock and a set of adapters, and constructing them apart would make it possible for
 * two of them to disagree about which store they are talking to.
 */
@Module({
  controllers: [
    AuthController,
    TokenIntrospectionController,
    AccountSessionsController,
    MfaController,
    RecoveryCodesController,
    HealthController,
    PasswordRecoveryController,
    PasswordChangeController,
    SsoController,
    OidcProviderController,
    NativeSignInController,
    NativeAccountController,
    OrganisationRolesController,
    OrganisationAccountsController,
    OrganisationTwoStepController,
    OrganisationSetupCodeController,
    OrganisationSignInBlockController,
    PasskeysController,
    NativePasskeysController,
    AssetLinksController,
    OrganisationSignInRuleController,
  ],
  providers: [
    PrismaService,
    AuthService,
    MfaFlowService,
    AccountSessionsService,
    SsoService,
    OidcProviderService,
    NativeSignInService,
    NativeAccountService,
    NativeExchangeService,
    OidcAccountsService,
    OidcSetupCodeService,
    OidcSignInRuleService,
    OidcOrganisationsService,
    OidcWorkOwnerService,
    OrganisationRolesService,
    OrganisationAccountsService,
    OrganisationTwoStepService,
    OrganisationSetupCodeService,
    OrganisationSignInBlockService,
    PasskeyStore,
    SignInRules,
    PasskeyService,
    EdgeMiddleware,
    RequestLogMiddleware,
    { provide: ENVIRONMENT, useFactory: (): IdentityEnvironment => loadEnvironment() },
    {
      provide: LOGGER,
      inject: [ENVIRONMENT],
      useFactory: (environment: IdentityEnvironment) => createLogger(environment),
    },
    {
      provide: SECURITY_STACK,
      inject: [ENVIRONMENT, PrismaService, LOGGER],
      useFactory: (
        environment: IdentityEnvironment,
        prisma: PrismaService,
        logger: Logger,
      ): Promise<SecurityStack> => buildSecurityStack(environment, prisma, logger),
    },
  ],
  exports: [ENVIRONMENT, LOGGER, SECURITY_STACK, PrismaService],
})
export class AppModule implements NestModule, OnApplicationShutdown {
  public constructor() {}

  public configure(consumer: MiddlewareConsumer): void {
    // Every route, without exception. A route added later is protected by default rather than by
    // somebody remembering to list it.
    // The edge first, so a request rejected there still carries the correlation id the log line
    // reports; then the log, so every request produces exactly one summary whatever the outcome.
    consumer.apply(EdgeMiddleware, RequestLogMiddleware).forRoutes('*');
  }

  public onApplicationShutdown(): void {
    // The cache client is closed by the stack's own `close`; Nest disposes the Prisma client.
  }
}
