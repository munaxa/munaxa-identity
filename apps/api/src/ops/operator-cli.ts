import { Pool } from 'pg';
import { loadEnvironment } from '@identity/config';

import { PrismaService } from '../persistence/prisma.service.js';
import { buildSecurityStack } from '../platform/security.js';
import {
  OperatorError,
  accountDisable,
  accountEmailVerified,
  mfaReencrypt,
  mfaReset,
  revokeUnsatisfiedSessions,
  roleAssign,
  type OperatorDeps,
} from './operator.js';
import {
  ssoAccountConvert,
  ssoAccountCreate,
  ssoConnectionAdd,
  ssoConnectionList,
  ssoConnectionSetEnabled,
} from './sso-operator.js';
import { roleRemove } from './role-operator.js';
import { workCustomerCreate } from './customer-operator.js';
import { personDuplicates, personMerge } from './person-operator.js';

/**
 * `node dist/ops/operator-cli.js <command> [--organisation key] [--account id] [--reference ref] [--apply]`
 *
 * Run as a one-off task of the Identity service definition, with its configuration and its
 * secrets, never with values typed on a command line (`docs/runbooks/mfa.md`). Commands:
 *
 *   mfa-reset                    remove a lost factor, end every session      --account-id --reference
 *   account-email-verified       record that an operator confirmed the address  --account-id --reference
 *   account-disable              disable an account, end every session        --account-id --reference
 *   sessions-revoke-unsatisfied  end pre-enforcement sessions of covered accounts       --reference
 *   mfa-reencrypt                re-seal TOTP secrets under the primary MFA key          --reference
 *   role-assign                  give an account a defined, non-privileged role  --account-id --role
 *   role-remove                  take a role away (any role); no restart needed   --account-id --role
 *
 * A new Munaxa Work customer (`customer-operator.ts`, `docs/runbooks/new-work-customer.md`):
 *
 *   work-customer-create  organisation, Work roles, owner invited with work-org-admin
 *                         --organisation --organisation-name --confirm-organisation --owner-email
 *                         [--owner-name] [--locale en|ar] [--existing-organisation] --reference
 *
 * Company sign-in (`sso-operator.ts`, `docs/runbooks/sso.md`):
 *
 *   sso-connection-add      add a disabled Microsoft or Google connection   --provider --directory --domains
 *   sso-connection-enable   turn a connection on                            --connection-id --reference
 *   sso-connection-disable  turn it off [--end-sessions]                    --connection-id --reference
 *   sso-connection-list     show connections (no changes, no --apply)
 *   sso-account-create      pre-create a company sign-in account [--role]   --connection-id --account
 *   sso-account-convert     move a password account to company sign-in      --connection-id --account-id
 *
 * One account per person (ADR-0010, `person-operator.ts`, `docs/runbooks/organisation-roles.md`):
 *
 *   person-duplicates  list addresses with an account in more than one organisation (no --apply)
 *   person-merge       make one of those accounts a linked membership of the other
 *                      --organisation --account-id (home) --link-organisation --link-account-id
 *                      --reference
 *
 * `--account-id` is preferred to `--account`: an identifier is an email address, and a task
 * override is recorded in CloudTrail.
 *
 * Without `--apply`, each reports what it would do and changes nothing.
 */

const USAGE =
  'usage: operator-cli <mfa-reset|account-disable|account-email-verified|sessions-revoke-unsatisfied|mfa-reencrypt|role-assign|role-remove|work-customer-create|' +
  'sso-connection-add|sso-connection-enable|sso-connection-disable|sso-connection-list|' +
  'sso-account-create|sso-account-convert|person-duplicates|person-merge> ' +
  '--organisation <key> [--account-id <id> | --account <identifier>] [--reference <ticket>] [--apply]';

/** Flags that take no value. Everything else is `--name value`. */
const SWITCHES: ReadonlySet<string> = new Set([
  '--apply',
  '--trust-provider-mfa',
  '--end-sessions',
  '--existing-organisation',
]);

export const parseArguments = (
  argv: readonly string[],
): {
  readonly command: string | undefined;
  readonly options: Readonly<Record<string, string | undefined>>;
  readonly apply: boolean;
  readonly switches: ReadonlySet<string>;
} => {
  const [command, ...rest] = argv;
  const options: Record<string, string | undefined> = {};
  const switches = new Set<string>();
  let apply = false;
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i]!;
    if (SWITCHES.has(flag)) {
      if (flag === '--apply') apply = true;
      switches.add(flag.slice(2));
      continue;
    }
    if (!flag.startsWith('--')) throw new OperatorError(`Unexpected argument. ${USAGE}`);
    options[flag.slice(2)] = rest[i + 1];
    i++;
  }
  return { command, options, apply, switches };
};

export const runCommand = async (deps: OperatorDeps, argv: readonly string[]): Promise<void> => {
  const { command, options, apply, switches } = parseArguments(argv);
  switch (command) {
    case 'mfa-reset':
      await mfaReset(deps, {
        organisation: options.organisation,
        account: options.account,
        accountId: options['account-id'],
        reference: options.reference,
        apply,
      });
      return;
    case 'account-email-verified':
      await accountEmailVerified(deps, {
        organisation: options.organisation,
        account: options.account,
        accountId: options['account-id'],
        reference: options.reference,
        apply,
      });
      return;
    case 'account-disable':
      await accountDisable(deps, {
        organisation: options.organisation,
        account: options.account,
        accountId: options['account-id'],
        reference: options.reference,
        apply,
      });
      return;
    case 'role-assign':
      await roleAssign(deps, {
        organisation: options.organisation,
        account: options.account,
        accountId: options['account-id'],
        role: options.role,
        reference: options.reference,
        apply,
      });
      return;
    case 'role-remove':
      await roleRemove(deps, {
        organisation: options.organisation,
        accountId: options['account-id'],
        role: options.role,
        reference: options.reference,
        apply,
      });
      return;
    case 'sessions-revoke-unsatisfied':
      await revokeUnsatisfiedSessions(deps, {
        organisation: options.organisation,
        reference: options.reference,
        apply,
      });
      return;
    case 'mfa-reencrypt':
      await mfaReencrypt(deps, {
        organisation: options.organisation,
        reference: options.reference,
        apply,
      });
      return;
    case 'sso-connection-add':
      await ssoConnectionAdd(deps, {
        organisation: options.organisation,
        provider: options.provider,
        directory: options.directory,
        domains: options.domains,
        trustProviderMfa: switches.has('trust-provider-mfa'),
        reference: options.reference,
        apply,
      });
      return;
    case 'sso-connection-enable':
    case 'sso-connection-disable':
      await ssoConnectionSetEnabled(deps, {
        organisation: options.organisation,
        connectionId: options['connection-id'],
        enabled: command === 'sso-connection-enable',
        endSessions: switches.has('end-sessions'),
        reference: options.reference,
        apply,
      });
      return;
    case 'sso-connection-list':
      await ssoConnectionList(deps, { organisation: options.organisation });
      return;
    case 'sso-account-create':
      await ssoAccountCreate(deps, {
        organisation: options.organisation,
        connectionId: options['connection-id'],
        account: options.account,
        role: options.role,
        reference: options.reference,
        apply,
      });
      return;
    case 'person-duplicates':
      await personDuplicates(deps);
      return;
    case 'person-merge':
      await personMerge(deps, {
        organisation: options.organisation,
        accountId: options['account-id'],
        linkOrganisation: options['link-organisation'],
        linkAccountId: options['link-account-id'],
        reference: options.reference,
        apply,
      });
      return;
    case 'sso-account-convert':
      await ssoAccountConvert(deps, {
        organisation: options.organisation,
        connectionId: options['connection-id'],
        account: options.account,
        accountId: options['account-id'],
        reference: options.reference,
        apply,
      });
      return;
    case 'work-customer-create':
      await workCustomerCreate(deps, {
        organisation: options.organisation,
        organisationName: options['organisation-name'],
        confirmOrganisation: options['confirm-organisation'],
        ownerEmail: options['owner-email'],
        ownerName: options['owner-name'],
        locale: options.locale,
        reference: options.reference,
        existingOrganisation: switches.has('existing-organisation'),
        apply,
      });
      return;
    default:
      throw new OperatorError(USAGE);
  }
};

const main = async (): Promise<void> => {
  const environment = loadEnvironment();
  const prisma = new PrismaService(environment);
  await prisma.$connect();
  const security = await buildSecurityStack(environment, prisma);
  // Read only here, and only by the CLI: the service never holds the operator role's URL.
  const operatorUrl = process.env['IDENTITY_OPERATOR_DATABASE_URL']?.trim() ?? '';
  const operator =
    operatorUrl === '' ? undefined : new Pool({ connectionString: operatorUrl, max: 1 });
  try {
    await runCommand(
      {
        security,
        prisma,
        environment,
        out: (line) => process.stdout.write(`${line}\n`),
        ...(operator === undefined ? {} : { operatorDatabase: operator }),
      },
      process.argv.slice(2),
    );
  } finally {
    await operator?.end();
    await security.close();
    await prisma.$disconnect();
  }
};

if (require.main === module) {
  main().catch((error: unknown) => {
    // An OperatorError is a refusal written for the operator. Anything else is reported by name
    // only: a driver error can carry a connection string.
    process.stderr.write(
      error instanceof OperatorError
        ? `${error.message}\n`
        : `operator command failed: ${error instanceof Error ? error.name : 'unknown error'}\n`,
    );
    process.exit(1);
  });
}
