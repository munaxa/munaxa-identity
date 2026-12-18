import { randomUUID } from 'node:crypto';

import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId, type TenantId } from '@munaxa/types';

import {
  AccountInvitations,
  displayNameOf,
  invitableAddress,
  localeOf,
} from '../account/account-invitations.js';
import {
  productionWorkRoles as sharedWorkRoles,
  setUpWorkOwner,
  WORK_OWNER_ROLE,
  WorkOwnerRefused,
  type WorkOwnerRefusal,
  type WorkOwnerResult,
  type WorkRoleDefinition,
} from '../account/work-owner.js';
import { OperatorError, type OperatorDeps } from './operator.js';

/**
 * `work-customer-create`: a new Munaxa Work customer, ready for its owner, in one guarded command
 * (Work walkthrough H-1). Runbook: `docs/runbooks/new-work-customer.md`.
 *
 * In order, each step skipped when it is already done, so a rerun after any failure finishes the
 * job and changes nothing that was right:
 *
 *   1. the customer's own organisation (`identity_create_customer_organisation`): a new key, or,
 *      only with `--existing-organisation`, the one a previous run made;
 *   2. the production Munaxa Work roles (`artifacts/work-roles.json`, exactly what
 *      `seed-work-roles.mjs` provisions, checked by `check:catalogue-drift`), through
 *      `RoleAdministration`, so nothing needs a restart;
 *   3. the owner's account, made the way every invitation makes one: a password nobody knows;
 *   4. `work-org-admin` for the owner, measured against the browser cookie like every assignment;
 *   5. the invitation email, in the owner's language: the owner chooses their own password, and
 *      the link marks the address checked.
 *
 * Then it prints the one Work command that binds the Work tenant to this organisation.
 *
 * **Guards.** A dry run unless `--apply`; `--confirm-organisation` must repeat the key; an
 * existing organisation is refused unless named with `--existing-organisation`; and it refuses an
 * organisation where anybody other than this owner already administers Munaxa Work, so it can
 * never be used to hand administration of a live customer to an address an operator typed. A
 * `--reference` (the ticket) is on every audit record. It prints ids, never the address.
 */

export interface WorkCustomerInput {
  readonly organisation?: string | undefined;
  readonly organisationName?: string | undefined;
  readonly confirmOrganisation?: string | undefined;
  readonly ownerEmail?: string | undefined;
  readonly ownerName?: string | undefined;
  readonly locale?: string | undefined;
  readonly reference?: string | undefined;
  readonly existingOrganisation: boolean;
  readonly apply: boolean;
}

export interface WorkCustomerResult {
  readonly applied: boolean;
  readonly tenantId?: string;
  readonly ownerAccountId?: string;
  readonly invitation?: 'sent' | 'already-sent' | 'not-needed' | 'not-sent';
}

const KEY = /^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/;
const REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$/;

const REFUSALS: Readonly<Record<WorkOwnerRefusal, string>> = {
  roles_unusable: 'artifacts/work-roles.json does not define usable Work roles',
  owner_disabled: 'The owner account is not active',
  owner_not_created: 'The owner account could not be created',
  administrator_exists:
    'This organisation already has a Munaxa Work administrator. Its administrators manage roles themselves; nothing more was changed.',
  session_too_large: "Refused: work-org-admin would not fit the owner's session cookie",
  busy: 'Another set-up of this organisation is running; try again in a minute',
};

/** The production Work roles, as an operator error when the artifact is unusable. */
export const productionWorkRoles = (path?: string): readonly WorkRoleDefinition[] => {
  try {
    return sharedWorkRoles(path);
  } catch (error) {
    if (error instanceof WorkOwnerRefused) {
      throw new OperatorError(REFUSALS.roles_unusable);
    }
    throw error;
  }
};

const checked = (input: WorkCustomerInput) => {
  const key = (input.organisation ?? '').trim().toLowerCase();
  if (!KEY.test(key)) {
    throw new OperatorError('--organisation <key>: 3-64 characters of a-z, 0-9 and -');
  }
  if ((input.confirmOrganisation ?? '').trim().toLowerCase() !== key) {
    throw new OperatorError('--confirm-organisation must repeat --organisation exactly');
  }
  const name = displayNameOf(input.organisationName);
  if (name === undefined) throw new OperatorError('--organisation-name <name> is required');
  const owner = invitableAddress(input.ownerEmail);
  if (owner === undefined) throw new OperatorError('--owner-email <address> is required');
  if (input.locale !== undefined && localeOf(input.locale) === undefined) {
    throw new OperatorError('--locale is en or ar');
  }
  return {
    key,
    name,
    owner,
    ownerName: displayNameOf(input.ownerName),
    locale: localeOf(input.locale),
  };
};

export const workCustomerCreate = async (
  deps: OperatorDeps,
  input: WorkCustomerInput,
): Promise<WorkCustomerResult> => {
  const environment = deps.environment;
  if (environment === undefined) {
    throw new OperatorError('work-customer-create needs the service environment; nothing changed');
  }
  const plan = checked(input);
  const roles = productionWorkRoles();
  const invitations = new AccountInvitations(deps.security, deps.prisma);
  const existingTenant = await deps.security.tenants.idForKey(plan.key);

  if (existingTenant !== undefined && !input.existingOrganisation) {
    throw new OperatorError(
      `Organisation ${plan.key} already exists. Rerun with --existing-organisation only if a previous run of this command made it; nothing changed.`,
    );
  }
  if (!input.apply) {
    const owner =
      existingTenant === undefined
        ? undefined
        : await invitations.find(existingTenant, plan.owner.email);
    deps.out(
      `dry run: organisation ${plan.key} ${existingTenant === undefined ? 'would be created' : `exists (${existingTenant})`}; ` +
        `${String(roles.length)} Work roles would be provisioned; owner account ${owner === undefined ? 'would be created' : `exists (${owner.id})`}; ` +
        `${WORK_OWNER_ROLE} would be given; invitation email ${invitations.deliverable ? 'would be sent' : 'CANNOT be sent (password recovery is not available)'}. ` +
        'Nothing changed (add --apply --reference <ticket>).',
    );
    return { applied: false };
  }
  const reference = (input.reference ?? '').trim();
  if (!REFERENCE.test(reference)) {
    throw new OperatorError('--reference <ticket> is required with --apply');
  }
  const correlationId = toCorrelationId(`corr-${randomUUID()}`);
  const tenantId = await organisationFor(deps, plan.key, plan.name, input.existingOrganisation);
  await audit(deps, tenantId, correlationId, reference, { change: 'organisation.ready' });

  let owner: WorkOwnerResult;
  try {
    owner = await setUpWorkOwner(
      { security: deps.security, prisma: deps.prisma, environment, out: deps.out },
      {
        tenantId,
        organisation: plan.key,
        owner: plan.owner,
        ownerName: plan.ownerName,
        locale: plan.locale,
        actor: `operator:${reference}`,
        createdBy: `operator-invite:${reference}`,
        correlationId,
        via: 'work-customer-create',
        reference,
      },
      roles,
    );
  } catch (error) {
    if (error instanceof WorkOwnerRefused) throw new OperatorError(REFUSALS[error.reason]);
    throw error;
  }
  const invitation = owner.invitation;
  if (invitation === 'not-sent') {
    deps.out(
      'invitation: not sent. If password recovery cannot deliver on this deployment, the owner can use "Forgot your password?" once it can.',
    );
  }

  deps.out(
    `\n  organisation  ${tenantId}  (${plan.key})\n  owner sub     ${owner.ownerAccountId}\n  invitation    ${invitation}\n\n` +
      'Now bind the Munaxa Work tenant (munaxa-work, as its database owner; docs/ADMINISTRATION.md "A new customer"):\n' +
      `  pnpm db:bootstrap --platform-user-id ${owner.ownerAccountId} --platform-tenant-id ${tenantId} \\\n` +
      `    --confirm-organisation ${tenantId} --issuer ${environment.MUNAXA_TOKEN_ISSUER} --dry-run\n` +
      'then the same without --dry-run. Then, in Munaxa Control: the customer, the tenant link and the subscription.',
  );
  return { applied: true, tenantId, ownerAccountId: owner.ownerAccountId, invitation };
};

const organisationFor = async (
  deps: OperatorDeps,
  key: string,
  name: string,
  existingAllowed: boolean,
): Promise<TenantId> => {
  if (deps.operatorDatabase === undefined) {
    throw new OperatorError(
      'work-customer-create opens an organisation as the operator role: set IDENTITY_OPERATOR_DATABASE_URL (a login role holding identity_operator). The runtime role cannot.',
    );
  }
  const { rows } = await deps.operatorDatabase.query<{ status: string; tenant_id: string | null }>(
    'select status, tenant_id from identity_create_customer_organisation($1, $2)',
    [key, name],
  );
  const outcome = rows[0];
  if (outcome?.status === 'created' && outcome.tenant_id !== null) {
    deps.out(`organisation: created ${key} (${outcome.tenant_id})`);
    return outcome.tenant_id as TenantId;
  }
  if (outcome?.status === 'exists' && outcome.tenant_id !== null && existingAllowed) {
    deps.out(`organisation: ${key} already exists (${outcome.tenant_id}); continuing`);
    return outcome.tenant_id as TenantId;
  }
  if (outcome?.status === 'exists') {
    throw new OperatorError(`Organisation ${key} was created a moment ago by somebody else`);
  }
  throw new OperatorError(
    outcome?.status === 'reserved'
      ? `${key} is reserved for Munaxa and is never a customer's organisation`
      : `Organisation ${key} could not be created (${outcome?.status ?? 'no answer'})`,
  );
};

const audit = async (
  deps: OperatorDeps,
  tenantId: TenantId,
  correlationId: ReturnType<typeof toCorrelationId>,
  reference: string,
  payload: Readonly<Record<string, unknown>>,
): Promise<void> => {
  await deps.security.audit.write(
    anonymousAuditEvent(tenantId, correlationId, {
      name: 'config.changed',
      outcome: 'success',
      actor: { kind: 'system', id: `operator:${reference}` },
      payload: { ...payload, reference, via: 'work-customer-create' },
    }),
  );
};
