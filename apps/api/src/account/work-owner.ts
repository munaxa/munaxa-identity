import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';

import type { IdentityEnvironment } from '@identity/config';
import { anonymousAuditEvent } from '@munaxa/audit';
import {
  cacheKey,
  toCorrelationId,
  type CorrelationId,
  type TenantId,
  type UserId,
} from '@munaxa/types';

import { accountSessionFits } from '../auth/session-size.js';
import type { PrismaService } from '../persistence/prisma.service.js';
import type { SecurityStack } from '../platform/security.js';
import {
  AccountInvitations,
  localeOf,
  unusedInvitation,
  type ExistingAccount,
  type InvitedAddress,
} from './account-invitations.js';
import type { EmailLocale } from '../delivery/messages.js';

/**
 * The owner side of a new Munaxa Work customer, shared by the operator's `work-customer-create`
 * and by Work's own deployment when Munaxa Control asks it for a new cloud customer
 * (`OidcWorkOwnerService`, 17 Dec 2026). In order, each step skipped when it is already done:
 *
 *   1. the production Munaxa Work roles (`artifacts/work-roles.json`);
 *   2. the owner's account, made the way every invitation makes one: a password nobody knows;
 *   3. `work-org-admin` for the owner, measured against the browser cookie like every assignment;
 *   4. the invitation email: the owner chooses their own password, and the link checks the address.
 *
 * It refuses an organisation where anybody other than this owner already administers Munaxa Work,
 * so neither an operator nor a product can hand a live customer's administration to an address it
 * was given. It never changes an existing account's password, status or other roles.
 */

export const WORK_OWNER_ROLE = 'work-org-admin';
const ADMINISTRATION_GRANT = 'work:identity:membership:manage';

export interface WorkRoleDefinition {
  readonly key: string;
  readonly name: string;
  readonly description: string;
  readonly grants: readonly string[];
}

export type WorkOwnerRefusal =
  | 'roles_unusable'
  | 'owner_disabled'
  | 'owner_not_created'
  | 'administrator_exists'
  | 'session_too_large'
  | 'busy';

export class WorkOwnerRefused extends Error {
  public constructor(public readonly reason: WorkOwnerRefusal) {
    super(reason);
  }
}

/** The production Work roles, as the drift check guarantees `work-roles.mjs` builds them. */
export const productionWorkRoles = (
  path = resolve(__dirname, '../../../../artifacts/work-roles.json'),
): readonly WorkRoleDefinition[] => {
  const roles = JSON.parse(readFileSync(path, 'utf8')) as WorkRoleDefinition[];
  if (!Array.isArray(roles) || !roles.some((role) => role.key === WORK_OWNER_ROLE)) {
    throw new WorkOwnerRefused('roles_unusable');
  }
  for (const role of roles) {
    if (!role.key.startsWith('work-') || role.grants.length === 0) {
      throw new WorkOwnerRefused('roles_unusable');
    }
    if (role.grants.some((grant) => grant.includes('*') || !grant.startsWith('work:'))) {
      throw new WorkOwnerRefused('roles_unusable');
    }
  }
  return roles;
};

export type WorkOwnerInvitation = 'sent' | 'already-sent' | 'not-needed' | 'not-sent';

export interface WorkOwnerInput {
  readonly tenantId: TenantId;
  readonly organisation: string;
  readonly owner: InvitedAddress;
  readonly ownerName?: string | undefined;
  readonly locale?: EmailLocale | undefined;
  /** Who acts: `operator:<ticket>` or `oidc-client:<client id>`. On every audit record. */
  readonly actor: string;
  /** How a new account records its maker: `operator-invite:<ticket>` or `oidc-client:<id>`. */
  readonly createdBy: string;
  readonly correlationId?: CorrelationId;
  /** Shown in the audit payload: which way in made the change. */
  readonly via: string;
  readonly reference?: string;
  /**
   * Where Work opens, from the calling client's configuration. When given, an owner who already
   * has a Munaxa account is told Work was added (owner test of 23 Dec 2026).
   */
  readonly productHome?: string | undefined;
}

export interface WorkOwnerDeps {
  readonly security: SecurityStack;
  readonly prisma: PrismaService;
  readonly environment: Pick<
    IdentityEnvironment,
    'SESSION_COOKIE_MAX_AGE' | 'IDENTITY_TOKEN_PRODUCT_GRANTS'
  >;
  readonly out?: (line: string) => void;
}

export interface WorkOwnerResult {
  readonly ownerAccountId: UserId;
  readonly ownerCreated: boolean;
  readonly roleGiven: boolean;
  readonly invitation: WorkOwnerInvitation;
  /** Whether an owner with an account already was emailed that Work was added. */
  readonly accessNotice?: boolean;
}

export const setUpWorkOwner = async (
  deps: WorkOwnerDeps,
  input: WorkOwnerInput,
  roles: readonly WorkRoleDefinition[] = productionWorkRoles(),
): Promise<WorkOwnerResult> => {
  // One set-up per organisation at a time (review L-5): two calls racing for one organisation
  // could otherwise each pass the administrator check before either assigns the role.
  const lock = cacheKey('oidc', 'work-owner', input.tenantId);
  if (!(await deps.security.cache.setIfAbsent(lock, 1, { ttl: WORK_OWNER_LOCK_MS }))) {
    throw new WorkOwnerRefused('busy');
  }
  try {
    return await setUpLocked(deps, input, roles);
  } finally {
    await deps.security.cache.delete(lock);
  }
};

/** How long a set-up holds its organisation's lock at most, should the process die holding it. */
const WORK_OWNER_LOCK_MS = 60_000;

const setUpLocked = async (
  deps: WorkOwnerDeps,
  input: WorkOwnerInput,
  roles: readonly WorkRoleDefinition[],
): Promise<WorkOwnerResult> => {
  const out = deps.out ?? (() => undefined);
  const correlationId = input.correlationId ?? toCorrelationId(`corr-${randomUUID()}`);
  const invitations = new AccountInvitations(deps.security, deps.prisma);

  // Checked first, before any role or account is written (review L-5): an organisation somebody
  // else already administers is refused with nothing changed. Checked again below, once the
  // owner's account exists, for an account made in between.
  const known = await invitations.find(input.tenantId, input.owner.email);
  await refuseOtherAdministrators(deps, input.tenantId, known?.id);

  for (const role of roles) {
    await deps.security.roles.defineRole({
      tenantId: input.tenantId,
      id: role.key,
      name: role.name,
      description: role.description,
      permissions: [...role.grants],
      system: true,
    });
  }
  out(`roles: ${String(roles.length)} Munaxa Work roles provisioned in ${input.organisation}`);

  const { owner, created } = await ownerAccount(deps, invitations, input, out);
  await refuseOtherAdministrators(deps, input.tenantId, owner.id);
  const roleGiven = await giveOwnerRole(deps, input, owner.id, correlationId, out);
  const invitation = await invite(invitations, input, owner);
  // An owner who already has an account (one product's setup made it) hears no invitation for
  // Work; without this their only email names the first product (owner test of 23 Dec 2026).
  const accessNotice =
    invitation === 'not-needed' || invitation === 'already-sent'
      ? await invitations.notifyAccess(
          input.tenantId,
          owner,
          { product: 'work', link: input.productHome },
          correlationId,
        )
      : false;
  return { ownerAccountId: owner.id, ownerCreated: created, roleGiven, invitation, accessNotice };
};

const ownerAccount = async (
  deps: WorkOwnerDeps,
  invitations: AccountInvitations,
  input: WorkOwnerInput,
  out: (line: string) => void,
): Promise<{ owner: ExistingAccount; created: boolean }> => {
  const existing = await invitations.find(input.tenantId, input.owner.email);
  if (existing !== undefined) {
    if (existing.status !== 'active') throw new WorkOwnerRefused('owner_disabled');
    out(`owner: account ${existing.id} already exists; linked`);
    return { owner: existing, created: false };
  }
  if (await invitations.elsewhere(input.tenantId, input.owner.email)) {
    // One account per person (ADR-0010): the owner's invitation link joins the account they have.
    out('owner: this address already has a Munaxa account; the invitation joins with it');
  }
  const id = await invitations.createLocal({
    tenantId: input.tenantId,
    address: input.owner,
    createdBy: input.createdBy,
    displayName: input.ownerName,
    locale: input.locale,
  });
  const made = await invitations.find(input.tenantId, input.owner.email);
  if (made === undefined) throw new WorkOwnerRefused('owner_not_created');
  out(`owner: account ${made.id} ${id === made.id ? 'created' : 'already existed'}`);
  return { owner: made, created: id === made.id };
};

/** Never hand administration of a live customer to an address somebody else typed. */
const refuseOtherAdministrators = async (
  deps: WorkOwnerDeps,
  tenantId: TenantId,
  ownerId: UserId | undefined,
): Promise<void> => {
  const administering = (await deps.security.roles.listRoles(tenantId))
    .filter((role) => role.permissions.includes(ADMINISTRATION_GRANT))
    .map((role) => role.id);
  const holders = await deps.prisma.withTenant(tenantId, (tx) =>
    tx.identityRoleAssignment.findMany({
      where: {
        tenantId,
        role: { key: { in: administering } },
        ...(ownerId === undefined ? {} : { accountId: { not: ownerId } }),
      },
      select: { accountId: true },
      take: 1,
    }),
  );
  if (holders.length > 0) throw new WorkOwnerRefused('administrator_exists');
};

const giveOwnerRole = async (
  deps: WorkOwnerDeps,
  input: WorkOwnerInput,
  ownerId: UserId,
  correlationId: CorrelationId,
  out: (line: string) => void,
): Promise<boolean> => {
  const held = (await deps.security.roles.listAssignments(input.tenantId, ownerId)).some(
    (assignment) => assignment.roleId === WORK_OWNER_ROLE && (assignment.scope ?? '') === '',
  );
  if (held) {
    out(`owner: already holds ${WORK_OWNER_ROLE}`);
    return false;
  }
  await deps.security.roles.assign({
    tenantId: input.tenantId,
    userId: ownerId,
    roleId: WORK_OWNER_ROLE,
    assignedAt: Date.now(),
    assignedBy: input.actor as UserId,
  });
  const fits = await accountSessionFits(deps.security, deps.environment, {
    tenantId: input.tenantId,
    userId: ownerId,
  });
  if (!fits) {
    await deps.security.roles.revoke(input.tenantId, ownerId, WORK_OWNER_ROLE);
    throw new WorkOwnerRefused('session_too_large');
  }
  await deps.security.audit.write(
    anonymousAuditEvent(input.tenantId, correlationId, {
      name: 'authz.role.assigned',
      outcome: 'success',
      actor: { kind: 'system', id: input.actor },
      target: { type: 'account', id: ownerId },
      payload: {
        role: WORK_OWNER_ROLE,
        scope: null,
        via: input.via,
        ...(input.reference === undefined ? {} : { reference: input.reference }),
      },
    }),
  );
  out(`owner: given ${WORK_OWNER_ROLE}`);
  return true;
};

const invite = async (
  invitations: AccountInvitations,
  input: WorkOwnerInput,
  owner: ExistingAccount,
): Promise<WorkOwnerInvitation> => {
  if (!unusedInvitation(owner)) return 'not-needed';
  if (!invitations.deliverable) return 'not-sent';
  if (!(await invitations.claimSend(input.tenantId, input.owner.email))) return 'already-sent';
  const sent = await invitations.send({
    tenantId: input.tenantId,
    organisation: input.organisation,
    identifier: input.owner.identifier,
    invitedBy: input.actor,
    correlationId: toCorrelationId(`corr-${randomUUID()}`),
    product: 'work',
    locale: localeOf(owner.locale) ?? input.locale,
  });
  if (sent !== 'sent') return 'not-sent';
  // The invitation named Work: a retry inside the window is not told again that Work was added.
  await invitations.claimAccessNotice(input.tenantId, input.owner.email, 'work');
  return 'sent';
};
