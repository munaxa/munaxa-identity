-- A product's organisation administrator adds people's sign-in, and Munaxa opens a customer's
-- organisation for Munaxa Work, without an operator choosing anybody's password (Work walkthrough
-- C-1, H-1, L-4; 30 Nov 2026).
--
-- 1. Two columns on the account, both optional and neither a credential:
--    `display_name`  the name the inviting product knows the person by, so its administrator can
--                    tell who is who (an email address is not a name). Shown to that
--                    organisation's administrators only.
--    `locale`        the language Identity writes to this person in (`en` or `ar`): invitation,
--                    reset and password-changed emails. Null: the request's language, else English.
--
-- 2. `identity_identifier_elsewhere`: whether an address already signs in to *another*
--    organisation. Only an account **in use** counts (Work security review 02, S2-1): one with a
--    checked address, a company sign-in, an operator's making, or a password its person chose. An
--    unused invitation another organisation made does not, so one administrator cannot reserve an
--    address against every other organisation by inviting it; using a link is refused instead
--    while the address is in use elsewhere (`PasswordRecovery.complete`). An organisation
--    administrator adding a login for somebody who already has a
--    Munaxa sign-in elsewhere is refused (neutrally: the same refusal as a disabled account or a
--    domain another organisation's company sign-in owns), so one company cannot mint a second
--    account in a colleague's name at another company's address. It answers one boolean about one
--    address and reads nothing else: no row, id, organisation or count leaves it. SECURITY DEFINER
--    because no runtime query may read another organisation's accounts; it sets each other
--    organisation's context in turn so row-level security still decides what it can see.
--
-- 3. `identity_create_customer_organisation`: the operator's `work-customer-create` opens a new
--    customer's organisation. Executable by `identity_operator` only, never by the runtime role
--    `identity_app` (Work security review 02, S2-11): a compromised API cannot open organisations.
--    `identity_operator` (NOLOGIN) is created here when the migration role may create roles; the
--    owner gives a login role membership of it, or uses the migration owner, and the operator
--    command connects as that role (`IDENTITY_OPERATOR_DATABASE_URL`) for this one step.

ALTER TABLE "identity_account" ADD COLUMN "display_name" VARCHAR(200);
ALTER TABLE "identity_account" ADD COLUMN "locale" VARCHAR(8);
ALTER TABLE "identity_account" ADD CONSTRAINT "ck_identity_account_locale"
    CHECK ("locale" IS NULL OR "locale" IN ('en', 'ar'));
-- No control characters (a line break in a name is how a header or a log line is forged), and not
-- blank: absent is null.
ALTER TABLE "identity_account" ADD CONSTRAINT "ck_identity_account_display_name"
    CHECK ("display_name" IS NULL OR ("display_name" !~ '[[:cntrl:]]' AND btrim("display_name") <> ''));

create or replace function identity_identifier_elsewhere(p_tenant_id text, p_identifier text)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_identifier text := lower(btrim(coalesce(p_identifier, '')));
    v_ctx        text := current_setting('identity.tenant_id', true);
    v_other      text;
    v_found      boolean := false;
begin
    if v_identifier = '' or char_length(v_identifier) > 320 or coalesce(p_tenant_id, '') = '' then
        return false;
    end if;
    for v_other in select t.id from identity_tenant t where t.id <> p_tenant_id loop
        perform set_config('identity.tenant_id', v_other, true);
        if exists (
            select 1 from identity_account a
             where a.tenant_id = v_other and a.identifier_normalized = v_identifier
               and not coalesce(
                   -- An unused invitation: exactly `unusedInvitation` in account-invitations.ts.
                   -- Null (no inviter recorded) is an account in use, hence the coalesce.
                   (a.created_by like 'oidc-client:%' or a.created_by like 'organisation-api:%'
                     or a.created_by like 'operator-invite:%')
                   and a.identity_source = 'local'
                   and a.email_verified_at is null
                   and a.password_hash is not null
                   and (a.password_updated_at is null
                        or a.password_updated_at <= a.created_at + interval '60 seconds'),
                   false)
        ) then
            v_found := true;
            exit;
        end if;
    end loop;
    perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
    return v_found;
end
$$;

revoke all on function identity_identifier_elsewhere(text, text) from public;
grant execute on function identity_identifier_elsewhere(text, text) to identity_app;

-- created  a new, empty organisation with this key
-- exists   an organisation with this key already exists: nothing changed (the operator decides
--          whether a rerun may continue in it, with --existing-organisation)
-- invalid  the key or name is malformed
-- reserved Munaxa's own keys are never created for a customer
create or replace function identity_create_customer_organisation(p_key text, p_name text)
returns table (status text, tenant_id text)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_key  text := lower(btrim(coalesce(p_key, '')));
    v_name text := btrim(coalesce(p_name, ''));
    v_id   text;
begin
    if v_key !~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'
       or char_length(v_name) < 1 or char_length(v_name) > 200 or v_name ~ '[[:cntrl:]]' then
        return query select 'invalid'::text, null::text;
        return;
    end if;
    if v_key like 'munaxa%'
       or v_key in ('root', 'admin', 'administrator', 'system', 'identity', 'platform', 'control',
                    'support', 'operator', 'operators', 'internal', 'test', 'default') then
        return query select 'reserved'::text, null::text;
        return;
    end if;

    select t.id into v_id from identity_tenant t where lower(t.key) = v_key;
    if v_id is not null then
        return query select 'exists'::text, v_id;
        return;
    end if;

    v_id := gen_random_uuid()::text;
    begin
        insert into identity_tenant (id, key, name, status, created_at)
            values (v_id, v_key, v_name, 'active', now());
    exception when unique_violation then
        select t.id into v_id from identity_tenant t where lower(t.key) = v_key;
        return query select 'exists'::text, v_id;
        return;
    end;
    return query select 'created'::text, v_id;
end
$$;

revoke all on function identity_create_customer_organisation(text, text) from public;
revoke all on function identity_create_customer_organisation(text, text) from identity_app;

-- The role is made here when the migration role may make roles (the deployed owner has CREATEROLE);
-- otherwise whoever provisions the database makes it first. Without it the function stays
-- executable by its owner only, which is still not the runtime role.
do $$ begin
    if not exists (select 1 from pg_roles where rolname = 'identity_operator')
       and exists (select 1 from pg_roles where rolname = current_user and (rolcreaterole or rolsuper)) then
        create role identity_operator nologin nosuperuser nobypassrls nocreatedb nocreaterole noreplication;
    end if;
    if exists (select 1 from pg_roles where rolname = 'identity_operator') then
        grant execute on function identity_create_customer_organisation(text, text) to identity_operator;
    end if;
end $$;
