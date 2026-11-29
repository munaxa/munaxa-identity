import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import pg from 'pg';
import { afterAll, describe, expect, it } from 'vitest';

import { OWNER_URL } from './index.js';

/**
 * `bootstrap-account.mjs --organisation-only`: a customer organisation with nobody in it, for a
 * product that then invites the customer's people (a school its administrator and staff), so no
 * password is ever chosen at Munaxa for them.
 */
const script = fileURLToPath(
  new URL('../../../apps/api/scripts/bootstrap-account.mjs', import.meta.url),
);
const KEY = 'bootstrap-org-only-test';

const run = (...args: string[]) =>
  spawnSync(process.execPath, [script, ...args], {
    encoding: 'utf8',
    env: { PATH: process.env['PATH'] ?? '', DIRECT_DATABASE_URL: OWNER_URL },
  });

describe('bootstrap-account --organisation-only', () => {
  const pool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  afterAll(async () => {
    await pool.query('delete from identity_tenant where key = $1', [KEY]);
    await pool.end();
  });

  it('creates the organisation once, with no account, and needs no address or password', async () => {
    const first = run(
      '--organisation',
      KEY.toUpperCase(),
      '--organisation-name',
      'Test School',
      '--organisation-only',
    );
    expect(first.status).toBe(0);
    expect(first.stdout).toContain(`Created organisation ${KEY} (Test School)`);

    const again = run(
      '--organisation',
      KEY,
      '--organisation-name',
      'Other name',
      '--organisation-only',
    );
    expect(again.status).toBe(0);
    expect(again.stdout).toContain('already exists (Test School, active)');

    const rows = await pool.query('select id, name from identity_tenant where key = $1', [KEY]);
    expect(rows.rows).toHaveLength(1);
    // Row-level security applies to the owner too: count inside the organisation's context.
    const client = await pool.connect();
    await client.query('begin');
    await client.query('select set_config($1, $2, true)', ['identity.tenant_id', rows.rows[0].id]);
    const accounts = await client.query(
      'select count(*)::int as n from identity_account where tenant_id = $1',
      [rows.rows[0].id],
    );
    await client.query('rollback');
    client.release();
    expect(accounts.rows[0].n).toBe(0);
  });

  it('refuses a role, which needs an account', () => {
    const refused = run('--organisation', KEY, '--organisation-only', '--role', 'any');
    expect(refused.status).toBe(1);
    expect(refused.stderr).toContain('cannot be given --role');
  });
});
