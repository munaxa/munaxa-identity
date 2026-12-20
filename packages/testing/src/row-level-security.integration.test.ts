import { readFileSync } from 'node:fs';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';

import {
  APPLICATION_URL,
  OWNER_URL,
  connect,
  createAccount,
  createOrganisation,
  truncateAll,
  type Connection,
} from './index.js';

/**
 * Row-level security, proved against a real PostgreSQL as the roles a deployment uses.
 *
 * Reading the generated SQL proves nothing here. Every property below is a property of a *role*
 * meeting a *policy* at runtime, and the two ways to get it wrong — a superuser connection, or an
 * owner connection without FORCE — both leave the schema looking identical and the isolation gone.
 * Munaxa Work shipped exactly that defect and its every gate passed (its ADR-0077), which is why
 * this suite connects as `identity_app` and checks what that role is before checking what it can
 * see.
 */

let app: Connection;
let ownerPool: pg.Pool;
let owner: pg.PoolClient;
let alpha: string;
let beta: string;
let alphaAccount: string;
let betaAccount: string;

beforeAll(async () => {
  ownerPool = new pg.Pool({ connectionString: OWNER_URL, max: 1 });
  owner = await ownerPool.connect();
  await truncateAll(owner);

  app = await connect(APPLICATION_URL);
  alpha = await createOrganisation(owner, 'alpha');
  beta = await createOrganisation(owner, 'beta');
  alphaAccount = await createAccount(app, alpha, 'someone@alpha.example');
  betaAccount = await createAccount(app, beta, 'someone@beta.example');
});

afterAll(async () => {
  await truncateAll(owner);
  await app.release();
  owner.release();
  await ownerPool.end();
});

describe('the role the service connects as', () => {
  it('is not a superuser and cannot bypass row-level security', async () => {
    const { rows } = await app.client.query(
      `select rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
         from pg_roles where rolname = current_user`,
    );

    expect(rows[0]).toEqual({
      rolsuper: false,
      rolbypassrls: false,
      rolcreatedb: false,
      rolcreaterole: false,
      rolreplication: false,
    });
  });

  it('cannot grant itself the bypass', async () => {
    await expect(app.client.query('alter role current_user with bypassrls')).rejects.toThrow();
  });

  it('cannot write an organisation, because provisioning is not the application’s to do', async () => {
    await expect(
      app.client.query(
        "insert into identity_tenant (id, key, name) values (gen_random_uuid(), 'x', 'x')",
      ),
    ).rejects.toThrow(/permission denied/i);
  });

  it('cannot rewrite or erase the audit trail', async () => {
    await expect(
      app.client.query('update identity_audit_event set hash = $1', ['x']),
    ).rejects.toThrow(/permission denied/i);
    await expect(app.client.query('delete from identity_audit_event')).rejects.toThrow(
      /permission denied/i,
    );
  });
});

describe('every table that carries a tenant', () => {
  it('has row-level security enabled and forced', async () => {
    const { rows } = await app.client.query(
      `select c.relname, c.relrowsecurity as enabled, c.relforcerowsecurity as forced
         from pg_class c join pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'public' and c.relkind = 'r' and c.relname <> 'identity_tenant'
        order by c.relname`,
    );

    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) {
      // Enabled without forced is the trap: it looks identical in a schema diff and exempts the
      // owner, so an application misconfigured to connect as the owner reads every organisation.
      expect([row.relname, row.enabled, row.forced]).toEqual([row.relname, true, true]);
    }
  });
});

describe('what a query can see', () => {
  it('sees nothing at all with no tenant context', async () => {
    const seen = await app.withoutTenant(async () =>
      app.client.query('select id from identity_account'),
    );

    // Not an error — no rows. The safe direction: a forgotten context returns nothing rather than
    // everything, and a bug reads as missing data rather than as a breach.
    expect(seen.rowCount).toBe(0);
  });

  it('sees its own organisation’s accounts', async () => {
    const seen = await app.withTenant(alpha, async () =>
      app.client.query('select id from identity_account'),
    );

    expect(seen.rows.map((row) => row.id)).toEqual([alphaAccount]);
  });

  it('sees the other organisation’s accounts when acting as it, and only those', async () => {
    const seen = await app.withTenant(beta, async () =>
      app.client.query('select id from identity_account'),
    );

    expect(seen.rows.map((row) => row.id)).toEqual([betaAccount]);
  });

  it('cannot read another organisation by naming its rows explicitly', async () => {
    const seen = await app.withTenant(alpha, async () =>
      app.client.query('select id from identity_account where id = $1', [betaAccount]),
    );

    expect(seen.rowCount).toBe(0);
  });

  it('cannot write into another organisation', async () => {
    await expect(
      app.withTenant(alpha, async () =>
        app.client.query(
          `insert into identity_account
             (id, tenant_id, identifier, identifier_normalized, status, token_version,
              mfa_enrolled, must_change_password, identity_source, created_at, updated_at, version)
           values (gen_random_uuid(), $1, 'smuggled@beta.example', 'smuggled@beta.example',
                   'active', 1, false, false, 'local', now(), now(), 1)`,
          [beta],
        ),
      ),
    ).rejects.toThrow(/row-level security/i);
  });

  it('cannot move a row into another organisation by updating its tenant', async () => {
    await expect(
      app.withTenant(alpha, async () =>
        app.client.query('update identity_account set tenant_id = $1 where id = $2', [
          beta,
          alphaAccount,
        ]),
      ),
    ).rejects.toThrow(/row-level security/i);
  });

  it('cannot delete another organisation’s rows', async () => {
    const deleted = await app.withTenant(alpha, async () =>
      app.client.query('delete from identity_account where id = $1', [betaAccount]),
    );

    // No error and no effect: the row is simply not visible to the statement.
    expect(deleted.rowCount).toBe(0);
  });
});

describe('the owner, whom FORCE also applies to', () => {
  it('reads nothing without a tenant context either', async () => {
    await owner.query('begin');
    const seen = await owner.query('select id from identity_account');
    await owner.query('commit');

    expect(seen.rowCount).toBe(0);
  });

  it('is not a superuser, so this suite is testing what a deployment has', async () => {
    const { rows } = await owner.query(
      'select rolsuper, rolbypassrls from pg_roles where rolname = current_user',
    );

    expect(rows[0]).toEqual({ rolsuper: false, rolbypassrls: false });
  });
});

describe('what Identity deliberately does not copy from Munaxa Work', () => {
  it('has no SECURITY DEFINER function that returns another organisation’s data', async () => {
    const { rows } = await app.client.query(
      `select p.proname from pg_proc p join pg_namespace n on n.oid = p.pronamespace
        where n.nspname = 'public' and p.prosecdef`,
    );

    // Work needs one to answer "which tenants may this person act in?" before a tenant exists.
    // Every Platform port method here takes a tenant as its first argument, so the question never
    // arises — and a mechanism added by analogy would be a hole opened for a problem we do not have.
    // The SECURITY DEFINER functions are two writers that only add a new organisation (walkthrough
    // H-1, migrations 20261129210000 and 20261130120000), so the runtime role needs no INSERT on
    // `identity_tenant`, and one question answered with a single boolean: whether an address
    // already signs in to another organisation (C-1), which returns no row, id or organisation.
    //
    // ADR-0010 (one account per person) adds the only functions that answer across organisations,
    // each about one person and only ever asked for the account that just proved its credential or
    // holds a live session: where its credential lives, which organisations it belongs to, where an
    // address signs in when no organisation is named, and joining by an invitation link. Plus a
    // trigger that keeps a linked membership naming only its own person, and two operator commands.
    expect(rows.map((row: { proname: string }) => row.proname).sort()).toEqual([
      'identity_account_linked_person_check',
      // A product removing the organisation it made, once Munaxa Control's 90 days after
      // cancelling ran out: it returns only an outcome and counts, never another organisation's data.
      'identity_close_organisation',
      'identity_create_customer_organisation',
      'identity_create_organisation',
      'identity_credential_home',
      'identity_identifier_elsewhere',
      'identity_join_organisation',
      // ADR-0018: a passkey sign-in starts with nothing but the passkey's id. One lookup answers
      // whose it is (only for a live organisation), and a trigger keeps its directory in step.
      'identity_passkey_directory_sync',
      'identity_passkey_owner',
      'identity_person_duplicates',
      'identity_person_memberships',
      'identity_person_merge',
      // Writes the lasting record of a close; only `identity_close_organisation` calls it.
      'identity_record_closure',
      'identity_sign_in_home',
      // ADR-0011: a product serves an existing organisation only with Munaxa Control's approval.
      'identity_use_organisation',
    ]);
    // The merge and its listing belong to the operator, not to the runtime role.
    for (const signature of [
      'identity_person_duplicates()',
      'identity_person_merge(text, text, text, text, text)',
      'identity_record_closure(text, text, text, text, text, integer, integer)',
    ]) {
      const { rows: allowed } = await app.client.query<{ allowed: boolean }>(
        `select has_function_privilege(current_user, $1, 'execute') as allowed`,
        [signature],
      );
      expect({ signature, allowed: allowed[0]?.allowed }).toEqual({ signature, allowed: false });
    }
    // And the runtime role cannot read the person table, even by setting the policy's switch.
    await expect(app.client.query('select * from identity_person')).rejects.toThrow(
      /permission denied/i,
    );
    // Nor the passkey directory: only `identity_passkey_owner` reads it, one id at a time.
    await expect(app.client.query('select * from identity_passkey_directory')).rejects.toThrow(
      /permission denied/i,
    );
    // Nor the record of closed organisations: only a close writes it.
    await expect(app.client.query('select * from identity_organisation_closure')).rejects.toThrow(
      /permission denied/i,
    );
    // The customer writer belongs to the operator, not to the runtime role (review 02, S2-11).
    const { rows: privilege } = await app.client.query<{ allowed: boolean }>(
      `select has_function_privilege(current_user,
         'identity_create_customer_organisation(text, text)', 'execute') as allowed`,
    );
    expect(privilege).toEqual([{ allowed: false }]);
  });

  it('answers "elsewhere" with one boolean, never for its own organisation, and restores context', async () => {
    const ask = async (tenant: string, identifier: string) => {
      await app.client.query('begin');
      try {
        await app.client.query("select set_config('identity.tenant_id', $1, true)", [tenant]);
        const answer = await app.client.query<{ elsewhere: boolean }>(
          'select identity_identifier_elsewhere($1, $2) as elsewhere',
          [tenant, identifier],
        );
        const context = await app.client.query<{ tenant: string }>(
          "select current_setting('identity.tenant_id', true) as tenant",
        );
        return { answer: answer.rows, context: context.rows[0]?.tenant };
      } finally {
        await app.client.query('rollback');
      }
    };
    expect(await ask(alpha, 'SOMEONE@beta.example')).toEqual({
      answer: [{ elsewhere: true }],
      context: alpha,
    });
    // Its own organisation's account is not "elsewhere", and an unknown address is not either.
    expect((await ask(beta, 'someone@beta.example')).answer).toEqual([{ elsewhere: false }]);
    expect((await ask(alpha, 'nobody@beta.example')).answer).toEqual([{ elsewhere: false }]);
  });
});

describe('the connection the service actually opens', () => {
  /**
   * Prisma resolves `env("DATABASE_URL")` itself and loads a `.env` file to do it. A client built
   * without an explicit datasource therefore connects to whatever `DATABASE_URL` is ambient — and
   * under the `*_FILE` secret convention that variable is deliberately unset, so a development
   * `.env` wins. The service starts, passes readiness, and answers every sign-in with a generic
   * 401 from the wrong database. This asserts the datasource is taken from configuration, which is
   * the only thing that stops it.
   */
  it('is the one the configuration names, not whatever DATABASE_URL happens to be', () => {
    const source = readFileSync(
      new URL('../../../apps/api/src/persistence/prisma.service.ts', import.meta.url),
      'utf8',
    );

    expect(source).toContain('datasources: { db: { url: environment.DATABASE_URL } }');
  });
});
