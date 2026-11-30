import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId, type UserId } from '@munaxa/types';
import { randomUUID } from 'node:crypto';

import { OperatorError, type OperatorDeps } from './operator.js';

/**
 * `role-remove`: take a role away from an account (Munaxa Work L-2).
 *
 * The other half of `role-assign`, which the walkthrough of 29 Nov 2026 found missing: removing a
 * role took operator SQL, then an Identity restart for the in-process role graph, then a cache
 * flush. This goes through `RoleAdministration`, so the permission cache is invalidated with the
 * write, and a product that resolves its grants by introspection (Work, ADR-0009) sees the change
 * on its next session check with no restart at all.
 *
 * Unlike `role-assign` it accepts a privileged role: taking access away is the safe direction, and
 * an operator responding to an incident must be able to do it without the owner. Dry run unless
 * `--apply`; `--reference` is required to apply and is carried on the audit record. Output names
 * the account by id only.
 *
 * It ends no session. The access token carries no Work grant (ADR-0009), so Work stops honouring
 * the role within its session-check window. A product that still reads grants from the token
 * (`IDENTITY_TOKEN_PRODUCT_GRANTS=embed`, or Control) keeps them until that token expires or the
 * person refreshes; run `account-disable` or revoke the sessions too when that window matters.
 */
export const roleRemove = async (
  deps: OperatorDeps,
  input: {
    readonly organisation?: string | undefined;
    readonly accountId?: string | undefined;
    readonly role?: string | undefined;
    readonly reference?: string | undefined;
    readonly apply: boolean;
  },
): Promise<{ readonly accountId: UserId; readonly applied: boolean; readonly held: boolean }> => {
  const organisation = (input.organisation ?? '').trim();
  if (organisation === '') throw new OperatorError('--organisation is required');
  const tenantId = await deps.security.tenants.idForKey(organisation);
  if (tenantId === undefined) throw new OperatorError('No such organisation');

  const accountId = (input.accountId ?? '').trim();
  if (accountId === '') throw new OperatorError('--account-id is required');
  const account = await deps.security.directory.findById(tenantId, accountId as UserId);
  if (account === undefined) throw new OperatorError('No such account in that organisation');
  const userId = account.userId;

  const role = (input.role ?? '').trim();
  if (role === '') throw new OperatorError('--role is required');
  const held = (await deps.security.roles.listAssignments(tenantId, userId)).some(
    (assignment) => assignment.roleId === role && (assignment.scope ?? '') === '',
  );
  if (!input.apply) {
    deps.out(`dry run: account ${userId} role ${role} held=${held}; nothing changed (add --apply)`);
    return { accountId: userId, applied: false, held };
  }
  const reference = (input.reference ?? '').trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$/.test(reference)) {
    throw new OperatorError(
      '--reference is required: a ticket or incident id, 3-64 characters of letters, digits and . _ : -',
    );
  }
  if (!held) {
    deps.out(`unchanged: account ${userId} does not hold ${role}, reference ${reference}`);
    return { accountId: userId, applied: false, held };
  }

  await deps.security.roles.revoke(tenantId, userId, role);
  await deps.security.audit
    .write(
      anonymousAuditEvent(tenantId, toCorrelationId(randomUUID()), {
        name: 'authz.role.revoked',
        outcome: 'success',
        actor: { kind: 'system', id: `operator:${reference}` },
        target: { type: 'account', id: userId },
        payload: { role, scope: null, reference },
      }),
    )
    .catch((error: unknown) => {
      deps.out(`warning: the audit record could not be written: ${String(error)}`);
    });
  deps.out(`applied: account ${userId} no longer holds ${role}, reference ${reference}`);
  return { accountId: userId, applied: true, held };
};
