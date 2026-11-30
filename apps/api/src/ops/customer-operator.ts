import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';

import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId, type TenantId, type UserId } from '@munaxa/types';

import {
  AccountInvitations,
  displayNameOf,
  invitableAddress,
  localeOf,
  unusedInvitation,
  type ExistingAccount,
} from '../account/account-invitations.js';
import { accountSessionFits } from '../auth/session-size.js';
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

interface WorkRoleDefinition {
  readonly key: string;
  readonly name: string;
  readonly description: string;
  readonly grants: readonly string[];
}

const KEY = /^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/;
const REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$/;
const OWNER_ROLE = 'work-org-admin';
const ADMINISTRATION_GRANT = 'work:identity:membership:manage';

/** The production Work roles, as the drift check guarantees `work-roles.mjs` builds them. */
export const productionWorkRoles = (
  path = resolve(__dirname, '../../../../artifacts/work-roles.json'),
): readonly WorkRoleDefinition[] => {
  const roles = JSON.parse(readFileSync(path, 'utf8')) as WorkRoleDefinition[];
  if (!Array.isArray(roles) || !roles.some((role) => role.key === OWNER_ROLE)) {
    throw new OperatorError(`artifacts/work-roles.json does not define ${OWNER_ROLE}`);
  }
  for (const role of roles) {
    if (!role.key.startsWith('work-') || role.grants.length === 0) {
      throw new OperatorError(`artifacts/work-roles.json: ${role.key} is not a usable Work role`);
    }
    if (role.grants.some((grant) => grant.includes('*') || !grant.startsWith('work:'))) {
      throw new OperatorError(`artifacts/work-roles.json: ${role.key} holds a refused grant`);
    }
  }
  return roles;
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
        `${OWNER_ROLE} would be given; invitation email ${invitations.deliverable ? 'would be sent' : 'CANNOT be sent (password recovery is not available)'}. ` +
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

  for (const role of roles) {
    await deps.security.roles.defineRole({
      tenantId,
      id: role.key,
      name: role.name,
      description: role.description,
      permissions: [...role.grants],
      system: true,
    });
  }
  deps.out(`roles: ${String(roles.length)} Munaxa Work roles provisioned in ${plan.key}`);

  const owner = await ownerAccount(deps, invitations, tenantId, plan, reference);
  await refuseOtherAdministrators(deps, tenantId, owner.id);
  await giveOwnerRole(deps, tenantId, owner.id, reference, correlationId);
  const invitation = await invite(deps, invitations, {
    tenantId,
    key: plan.key,
    owner,
    identifier: plan.owner.identifier,
    email: plan.owner.email,
    locale: plan.locale,
    reference,
  });

  deps.out(
    `\n  organisation  ${tenantId}  (${plan.key})\n  owner sub     ${owner.id}\n  invitation    ${invitation}\n\n` +
      'Now bind the Munaxa Work tenant (munaxa-work, as its database owner; docs/ADMINISTRATION.md "A new customer"):\n' +
      `  pnpm db:bootstrap --platform-user-id ${owner.id} --platform-tenant-id ${tenantId} \\\n` +
      `    --confirm-organisation ${tenantId} --issuer ${environment.MUNAXA_TOKEN_ISSUER} --dry-run\n` +
      'then the same without --dry-run. Then, in Munaxa Control: the customer, the tenant link and the subscription.',
  );
  return { applied: true, tenantId, ownerAccountId: owner.id, invitation };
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

const ownerAccount = async (
  deps: OperatorDeps,
  invitations: AccountInvitations,
  tenantId: TenantId,
  plan: ReturnType<typeof checked>,
  reference: string,
): Promise<ExistingAccount> => {
  const existing = await invitations.find(tenantId, plan.owner.email);
  if (existing !== undefined) {
    if (existing.status !== 'active') throw new OperatorError('The owner account is not active');
    deps.out(`owner: account ${existing.id} already exists; linked`);
    return existing;
  }
  if (await invitations.elsewhere(tenantId, plan.owner.email)) {
    // One account per person (ADR-0010): the owner's invitation link joins the account they have.
    deps.out('owner: this address already has a Munaxa account; the invitation joins with it');
  }
  const id = await invitations.createLocal({
    tenantId,
    address: plan.owner,
    createdBy: `operator-invite:${reference}`,
    displayName: plan.ownerName,
    locale: plan.locale,
  });
  const made = await invitations.find(tenantId, plan.owner.email);
  if (made === undefined) throw new OperatorError('The owner account could not be created');
  deps.out(`owner: account ${made.id} ${id === made.id ? 'created' : 'already existed'}`);
  return made;
};

/** Never hand administration of a live customer to an address an operator typed. */
const refuseOtherAdministrators = async (
  deps: OperatorDeps,
  tenantId: TenantId,
  ownerId: UserId,
): Promise<void> => {
  const administering = (await deps.security.roles.listRoles(tenantId))
    .filter((role) => role.permissions.includes(ADMINISTRATION_GRANT))
    .map((role) => role.id);
  const holders = await deps.prisma.withTenant(tenantId, (tx) =>
    tx.identityRoleAssignment.findMany({
      where: { tenantId, role: { key: { in: administering } }, accountId: { not: ownerId } },
      select: { accountId: true },
      take: 1,
    }),
  );
  if (holders.length > 0) {
    throw new OperatorError(
      'This organisation already has a Munaxa Work administrator. Its administrators manage roles themselves; nothing more was changed.',
    );
  }
};

const giveOwnerRole = async (
  deps: OperatorDeps,
  tenantId: TenantId,
  ownerId: UserId,
  reference: string,
  correlationId: ReturnType<typeof toCorrelationId>,
): Promise<void> => {
  const held = (await deps.security.roles.listAssignments(tenantId, ownerId)).some(
    (assignment) => assignment.roleId === OWNER_ROLE && (assignment.scope ?? '') === '',
  );
  if (held) {
    deps.out(`owner: already holds ${OWNER_ROLE}`);
    return;
  }
  await deps.security.roles.assign({
    tenantId,
    userId: ownerId,
    roleId: OWNER_ROLE,
    assignedAt: Date.now(),
    assignedBy: `operator:${reference}` as UserId,
  });
  if (deps.environment !== undefined) {
    const fits = await accountSessionFits(deps.security, deps.environment, {
      tenantId,
      userId: ownerId,
    });
    if (!fits) {
      await deps.security.roles.revoke(tenantId, ownerId, OWNER_ROLE);
      throw new OperatorError(`Refused: ${OWNER_ROLE} would not fit the owner's session cookie`);
    }
  }
  await deps.security.audit.write(
    anonymousAuditEvent(tenantId, correlationId, {
      name: 'authz.role.assigned',
      outcome: 'success',
      actor: { kind: 'system', id: `operator:${reference}` },
      target: { type: 'account', id: ownerId },
      payload: { role: OWNER_ROLE, scope: null, reference, via: 'work-customer-create' },
    }),
  );
  deps.out(`owner: given ${OWNER_ROLE}`);
};

const invite = async (
  deps: OperatorDeps,
  invitations: AccountInvitations,
  input: {
    readonly tenantId: TenantId;
    readonly key: string;
    readonly owner: ExistingAccount;
    readonly identifier: string;
    readonly email: string;
    readonly locale: 'en' | 'ar' | undefined;
    readonly reference: string;
  },
): Promise<'sent' | 'already-sent' | 'not-needed' | 'not-sent'> => {
  if (!unusedInvitation(input.owner)) return 'not-needed';
  if (!invitations.deliverable) {
    deps.out(
      'invitation: password recovery cannot deliver on this deployment. The owner can use "Forgot your password?" once it can.',
    );
    return 'not-sent';
  }
  if (!(await invitations.claimSend(input.tenantId, input.email))) return 'already-sent';
  const sent = await invitations.send({
    tenantId: input.tenantId,
    organisation: input.key,
    identifier: input.identifier,
    invitedBy: `operator:${input.reference}`,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
    product: 'work',
    locale: localeOf(input.owner.locale) ?? input.locale,
  });
  return sent === 'sent' ? 'sent' : 'not-sent';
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
