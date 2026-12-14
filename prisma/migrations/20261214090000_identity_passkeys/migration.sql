-- ADR-0018: passkeys (WebAuthn) and each organisation's rule for passwords.
--
-- 1. `identity_passkey`: one passkey of one person's credential, held on their home account
--    (ADR-0010), like the password. Only the public key is stored; the private key never leaves the
--    person's phone or password manager. Row-level security is the tenant isolation every other
--    tenant table carries.
--
-- 2. `identity_passkey_directory`: which organisation and account a passkey belongs to, by its
--    credential id. A passkey sign-in starts with nothing but that id (the person typed nothing),
--    so something must find its organisation before a tenant context exists. Like
--    `identity_person`, the runtime role holds no privilege on it at all: a trigger keeps it in step
--    with `identity_passkey`, and `identity_passkey_owner` is the only way to read it.
--
-- 3. `identity_organisation_sign_in`: an organisation's rule for passwords once a person has a
--    passkey (owner, 14 Dec 2026): `everyone` keeps their password (the default, also when there is
--    no row), `admins-and-hr` sign in with a passkey only, or `passkey-holders`: everyone who has
--    a passkey uses only it.
--
-- Additive only: no existing table, column or policy is altered.

CREATE TABLE "identity_passkey" (
    "id"             TEXT           NOT NULL,
    "tenant_id"      TEXT           NOT NULL,
    "account_id"     TEXT           NOT NULL,
    -- base64url, as WebAuthn hands it over. At most 1023 bytes by the specification.
    "credential_id"  VARCHAR(1400)  NOT NULL,
    -- The COSE public key, exactly as the authenticator sent it.
    "public_key"     BYTEA          NOT NULL,
    "sign_count"     BIGINT         NOT NULL DEFAULT 0,
    "transports"     TEXT[]         NOT NULL DEFAULT ARRAY[]::TEXT[],
    "aaguid"         VARCHAR(36),
    -- `multiDevice` (synced by iCloud Keychain, Google Password Manager…) or `singleDevice`.
    "device_type"    VARCHAR(16)    NOT NULL,
    "backed_up"      BOOLEAN        NOT NULL DEFAULT false,
    -- What the person sees in their list: the password manager's name, or one they gave it.
    "name"           VARCHAR(100)   NOT NULL,
    -- `web`, `app` or `setup-code`: where it was added. Shown to nobody; kept for the audit trail.
    "added_via"      VARCHAR(16)    NOT NULL,
    "created_at"     TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_used_at"   TIMESTAMPTZ(6),

    CONSTRAINT "identity_passkey_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "identity_passkey_account_id_fkey"
        FOREIGN KEY ("account_id") REFERENCES "identity_account"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "ck_identity_passkey_credential_id" CHECK ("credential_id" ~ '^[A-Za-z0-9_-]+$' AND char_length("credential_id") BETWEEN 16 AND 1400),
    CONSTRAINT "ck_identity_passkey_device_type" CHECK ("device_type" IN ('singleDevice', 'multiDevice')),
    CONSTRAINT "ck_identity_passkey_added_via" CHECK ("added_via" IN ('web', 'app', 'setup-code'))
);
CREATE INDEX "ix_identity_passkey_account" ON "identity_passkey"("tenant_id", "account_id");
CREATE UNIQUE INDEX "uq_identity_passkey_credential" ON "identity_passkey"("tenant_id", "credential_id");

CREATE TABLE "identity_passkey_directory" (
    "credential_id"  VARCHAR(1400)  NOT NULL,
    "tenant_id"      TEXT           NOT NULL,
    "account_id"     TEXT           NOT NULL,

    CONSTRAINT "identity_passkey_directory_pkey" PRIMARY KEY ("credential_id")
);

ALTER TABLE "identity_passkey_directory" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "identity_passkey_directory" FORCE ROW LEVEL SECURITY;
REVOKE ALL ON "identity_passkey_directory" FROM PUBLIC;
CREATE POLICY "identity_passkey_directory_functions_only" ON "identity_passkey_directory"
    USING (current_setting('identity.passkey_scope', true) = 'on')
    WITH CHECK (current_setting('identity.passkey_scope', true) = 'on');

-- Kept in step with `identity_passkey` by its owner. A credential id that some passkey anywhere
-- already uses is refused (unique violation), so one id can never name two accounts.
create or replace function identity_passkey_directory_sync()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
    perform set_config('identity.passkey_scope', 'on', true);
    if tg_op = 'INSERT' then
        insert into identity_passkey_directory (credential_id, tenant_id, account_id)
        values (new.credential_id, new.tenant_id, new.account_id);
    elsif tg_op = 'DELETE' then
        delete from identity_passkey_directory
         where credential_id = old.credential_id
           and tenant_id = old.tenant_id
           and account_id = old.account_id;
    end if;
    perform set_config('identity.passkey_scope', 'off', true);
    return null;
end;
$$;
revoke all on function identity_passkey_directory_sync() from public;

create trigger trg_identity_passkey_directory
    after insert or delete on identity_passkey
    for each row execute function identity_passkey_directory_sync();

-- An update may not move a passkey to another credential, organisation or account: the directory
-- would no longer say where it is.
create or replace function identity_passkey_immutable()
returns trigger
language plpgsql
as $$
begin
    if new.credential_id <> old.credential_id
       or new.tenant_id <> old.tenant_id
       or new.account_id <> old.account_id then
        raise exception 'identity_passkey: credential, organisation and account cannot change'
            using errcode = 'check_violation';
    end if;
    return new;
end;
$$;

create trigger trg_identity_passkey_immutable
    before update on identity_passkey
    for each row execute function identity_passkey_immutable();

-- ============================================================================
-- identity_passkey_owner(credential_id)
--
-- The organisation and account a passkey belongs to, or nothing. Reads only the directory, which
-- holds no key and no personal data: the public key itself is read afterwards inside that
-- organisation's tenant context, under its row-level security.
-- ============================================================================
create or replace function identity_passkey_owner(p_credential_id text)
returns table (tenant_id text, account_id text)
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
begin
    if p_credential_id is null or p_credential_id !~ '^[A-Za-z0-9_-]+$' or char_length(p_credential_id) not between 16 and 1400 then
        return;
    end if;
    perform set_config('identity.passkey_scope', 'on', true);
    return query
        select d.tenant_id, d.account_id
          from identity_passkey_directory d
          join identity_tenant t on t.id = d.tenant_id and t.status = 'active'
         where d.credential_id = p_credential_id;
    perform set_config('identity.passkey_scope', 'off', true);
end;
$$;
revoke all on function identity_passkey_owner(text) from public;

CREATE TABLE "identity_organisation_sign_in" (
    "tenant_id"      TEXT           NOT NULL,
    "password_rule"  VARCHAR(24)    NOT NULL DEFAULT 'everyone',
    "updated_at"     TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_by"     TEXT,

    CONSTRAINT "identity_organisation_sign_in_pkey" PRIMARY KEY ("tenant_id"),
    CONSTRAINT "identity_organisation_sign_in_tenant_id_fkey"
        FOREIGN KEY ("tenant_id") REFERENCES "identity_tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "ck_identity_organisation_sign_in_rule"
        CHECK ("password_rule" IN ('everyone', 'admins-and-hr', 'passkey-holders'))
);

-- ============================================================================
-- Grants and row-level security, as the baseline does it for every tenant table.
-- ============================================================================
grant select, insert, update, delete on identity_passkey to identity_app;
grant select, insert, update on identity_organisation_sign_in to identity_app;
grant execute on function identity_passkey_owner(text) to identity_app;

do $$
declare
  t text;
begin
  foreach t in array array['identity_passkey', 'identity_organisation_sign_in']
  loop
    execute format('alter table %I enable row level security', t);
    execute format('alter table %I force row level security', t);
    execute format(
      'create policy tenant_isolation on %I using (tenant_id = identity_current_tenant()) '
      'with check (tenant_id = identity_current_tenant())', t);
  end loop;
end
$$;
