import { anonymousAuditEvent } from '@munaxa/audit';
import { toCorrelationId, type TenantId } from '@munaxa/types';
import { randomUUID } from 'node:crypto';

import { OperatorError, type OperatorDeps } from './operator.js';

/**
 * Accounts made before one person could belong to several organisations (ADR-0010).
 *
 * Until 30 Nov 2026 an address was used in one organisation at a time, but an operator could make
 * an account for an address already in use elsewhere, and two invitations used at once could each
 * become an account. Such a person has two passwords. These two commands find them and, on a ticket,
 * make one account a linked membership of the other: one password, one factor, both organisations.
 *
 *   person-duplicates  addresses with an account in use in more than one organisation (read only)
 *   person-merge       keep one account as the person's home; the other becomes a linked membership
 *                      --organisation --account-id (the home)
 *                      --link-organisation --link-account-id (becomes the membership) --reference
 *
 * Both run as the operator role (`IDENTITY_OPERATOR_DATABASE_URL`): the runtime role can execute
 * neither function (migration `20261202090000_identity_person_memberships`).
 *
 * The merged account keeps its id (the `sub` its products know), its roles and its status. Its own
 * password, second factor and recovery codes are deleted, its open reset links, sessions and refresh
 * lineages are revoked, and its token version moves: from then on it signs in with the home's
 * password and factor only. Choose the home with the person, on the ticket: it is the password they
 * keep.
 */

const requireOperatorDatabase = (deps: OperatorDeps) => {
  if (deps.operatorDatabase === undefined) {
    throw new OperatorError(
      'This command runs as the operator role: set IDENTITY_OPERATOR_DATABASE_URL (a login role holding identity_operator).',
    );
  }
  return deps.operatorDatabase;
};

export const personDuplicates = async (deps: OperatorDeps): Promise<number> => {
  const database = requireOperatorDatabase(deps);
  const { rows } = await database.query<{
    identifier: string;
    organisation_key: string;
    account_id: string;
    created_at: Date;
    email_verified: boolean;
    mfa_enrolled: boolean;
  }>('select * from identity_person_duplicates()', []);
  if (rows.length === 0) {
    deps.out('no address has an account in use in more than one organisation');
    return 0;
  }
  // The address is shown masked: the output lands in a task log.
  for (const row of rows) {
    deps.out(
      `${mask(row.identifier)}  ${row.organisation_key}  ${row.account_id}  created ${row.created_at.toISOString().slice(0, 10)}  checked=${row.email_verified}  mfa=${row.mfa_enrolled}`,
    );
  }
  return rows.length;
};

export const personMerge = async (
  deps: OperatorDeps,
  input: {
    readonly organisation?: string | undefined;
    readonly accountId?: string | undefined;
    readonly linkOrganisation?: string | undefined;
    readonly linkAccountId?: string | undefined;
    readonly reference?: string | undefined;
    readonly apply: boolean;
  },
): Promise<string> => {
  const keepTenant = await tenantIdOf(deps, input.organisation, '--organisation');
  const linkTenant = await tenantIdOf(deps, input.linkOrganisation, '--link-organisation');
  const keep = (input.accountId ?? '').trim();
  const link = (input.linkAccountId ?? '').trim();
  if (keep === '' || link === '') {
    throw new OperatorError('Give --account-id (the home) and --link-account-id (to be linked)');
  }
  const keepAccount = await deps.security.directory.findById(keepTenant, keep as never);
  const linkAccount = await deps.security.directory.findById(linkTenant, link as never);
  if (keepAccount === undefined || linkAccount === undefined) {
    throw new OperatorError('No such account in that organisation');
  }
  if (keepAccount.identifier.trim().toLowerCase() !== linkAccount.identifier.trim().toLowerCase()) {
    throw new OperatorError('The two accounts have different addresses: they are not one person');
  }
  if (!input.apply) {
    deps.out(
      `dry run: account ${link} would become a linked membership of ${keep}; its own password and factor would be deleted and its sessions ended. Nothing changed (add --apply).`,
    );
    return 'dry-run';
  }
  const reference = (input.reference ?? '').trim();
  if (!/^[A-Za-z0-9._:-]{3,64}$/.test(reference)) {
    throw new OperatorError('Give --reference <ticket> (3 to 64 letters, digits, . _ : -)');
  }
  const database = requireOperatorDatabase(deps);
  const { rows } = await database.query<{ result: string }>(
    'select identity_person_merge($1, $2, $3, $4, $5) as result',
    [keepTenant, keep, linkTenant, link, `operator:${reference}`],
  );
  const result = rows[0]?.result ?? 'unknown';
  if (result !== 'merged' && result !== 'same') {
    throw new OperatorError(`Not merged: ${result}`);
  }
  for (const [tenantId, accountId] of [
    [linkTenant, link],
    [keepTenant, keep],
  ] as const) {
    await deps.security.audit
      .write(
        anonymousAuditEvent(tenantId, toCorrelationId(randomUUID()), {
          name: 'config.changed',
          outcome: 'success',
          actor: { kind: 'system', id: `operator:${reference}` },
          payload: { change: 'person-merge', home: keep, linked: link, result, accountId },
        }),
      )
      .catch(() => undefined);
  }
  deps.out(`${result}: account ${link} signs in with the password and factor of ${keep}`);
  return result;
};

const tenantIdOf = async (
  deps: OperatorDeps,
  key: string | undefined,
  flag: string,
): Promise<TenantId> => {
  if (key === undefined || key.trim() === '') throw new OperatorError(`Give ${flag} <key>`);
  const tenantId = await deps.security.tenants.idForKey(key);
  if (tenantId === undefined) throw new OperatorError(`No active organisation ${key.trim()}`);
  return tenantId;
};

const mask = (address: string): string => {
  const [local = '', domain = ''] = address.split('@');
  return `${local.slice(0, 1)}***@${domain}`;
};
