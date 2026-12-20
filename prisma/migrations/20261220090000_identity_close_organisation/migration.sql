-- A product removes the Identity organisation of a customer whose data it deleted (owner, 20 Dec
-- 2026: 90 days after a cloud subscription is cancelled, the customer's data is deleted).
--
-- Munaxa Control counts the 90 days and hands the deletion to the product (Docs, Work, School).
-- The product deletes its own copy, then asks Identity to remove the sign-in organisation it made
-- for that customer (`POST /api/auth/oidc/organisations/close`). This function is the one database
-- write that leads to. SECURITY DEFINER, like `identity_create_organisation`: the runtime role still
-- holds no write on `identity_tenant`, on the grants, or on `identity_person`.
--
--   left       the product only stops serving the organisation: its grant is removed, nothing else.
--              When Control approved this product for an organisation that already existed (an
--              approval row), or the caller says another client still names it (`p_shared`), the
--              organisation is the customer's, not this product's, and other products may still use it.
--   erased     the organisation was this product's alone, and every row of it is gone: accounts,
--              second factors, passkeys, sessions, tokens, roles, sign-in rules, company sign-in,
--              its audit trail, and the organisation itself.
--   closed     as erased, except that some people signed in to OTHER organisations with the
--              password kept here (their "home", ADR-0010). Those home accounts stay, so those people
--              are not locked out elsewhere, with no roles, no sessions and no employee number. The
--              organisation stays as a row only, status 'closed', its key and name replaced, so
--              nobody can sign in to it and its key is free for another customer.
--   gone       no such organisation (already erased): nothing to do.
--   not-served the organisation exists and another client serves it: nothing changed.
--   reserved   Munaxa's own keys: never.
--   invalid    malformed input.
--
-- Everything happens in one transaction: either all of it or none of it.

-- What was closed, kept after the organisation and its own audit trail are gone (security review
-- 20 Dec, L-3): which organisation, which product's client, which Control deletion, what happened,
-- how many accounts went and how many homes stayed. No names, emails or keys of people. Written only
-- by `identity_close_organisation`; the runtime role holds no right on it, and like
-- `identity_passkey_directory` only a function that sets its scope sees a row.
CREATE TABLE "identity_organisation_closure" (
    "id"               UUID          NOT NULL DEFAULT gen_random_uuid(),
    "organisation_id"  TEXT          NOT NULL,
    "organisation_key" TEXT          NOT NULL,
    "client_id"        TEXT          NOT NULL,
    "closed_by"        TEXT          NOT NULL,
    "result"           TEXT          NOT NULL,
    "accounts_removed" INTEGER       NOT NULL DEFAULT 0,
    "homes_kept"       INTEGER       NOT NULL DEFAULT 0,
    "closed_at"        TIMESTAMPTZ(6) NOT NULL DEFAULT now(),

    CONSTRAINT "identity_organisation_closure_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ck_identity_organisation_closure_result" CHECK ("result" IN ('left', 'erased', 'closed'))
);
CREATE INDEX "ix_identity_organisation_closure_organisation"
    ON "identity_organisation_closure"("organisation_id");

ALTER TABLE "identity_organisation_closure" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "identity_organisation_closure" FORCE ROW LEVEL SECURITY;
REVOKE ALL ON "identity_organisation_closure" FROM PUBLIC;
CREATE POLICY "identity_organisation_closure_functions_only" ON "identity_organisation_closure"
    USING (current_setting('identity.closure_scope', true) = 'on')
    WITH CHECK (current_setting('identity.closure_scope', true) = 'on');

-- The grant of a closing organisation is removed under that organisation's own context.
CREATE POLICY tenant_delete ON "identity_oidc_client_organisation" FOR DELETE
    USING (tenant_id = identity_current_tenant());

create or replace function identity_record_closure(
    p_id text, p_key text, p_client_id text, p_closed_by text, p_result text,
    p_removed integer, p_kept integer
) returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
    perform set_config('identity.closure_scope', 'on', true);
    insert into identity_organisation_closure
        (organisation_id, organisation_key, client_id, closed_by, result, accounts_removed, homes_kept)
    values (p_id, p_key, p_client_id, p_closed_by, p_result, p_removed, p_kept);
    perform set_config('identity.closure_scope', 'off', true);
end
$$;
revoke all on function identity_record_closure(text, text, text, text, text, integer, integer)
    from public;

create or replace function identity_close_organisation(
    p_key text, p_client_id text, p_closed_by text, p_shared boolean
) returns table (status text, tenant_id text, accounts_removed integer, homes_kept integer)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_key      text := lower(btrim(coalesce(p_key, '')));
    v_ctx      text := current_setting('identity.tenant_id', true);
    v_id       text;
    v_status   text;
    v_by       text;
    v_person   uuid;
    v_removed  integer := 0;
    v_n        integer;
    v_kept     integer;
begin
    if v_key !~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'
       or coalesce(p_client_id, '') !~ '^[a-z0-9][a-z0-9-]{2,63}$'
       or coalesce(p_closed_by, '') !~ '^cloud-deletion:[A-Za-z0-9-]{1,100}$' then
        return query select 'invalid'::text, null::text, 0, 0;
        return;
    end if;
    if v_key like 'munaxa%'
       or v_key in ('root', 'admin', 'administrator', 'system', 'identity', 'platform', 'control',
                    'support', 'operator', 'operators', 'internal', 'test', 'default') then
        return query select 'reserved'::text, null::text, 0, 0;
        return;
    end if;

    -- The same locks as creating or granting the organisation: a close never races a grant.
    perform pg_advisory_xact_lock(hashtext('identity_create_organisation:' || p_client_id));
    perform pg_advisory_xact_lock(hashtext('identity_use_organisation:' || v_key));

    select t.id, t.status into v_id, v_status from identity_tenant t where lower(t.key) = v_key;
    if v_id is null then
        return query select 'gone'::text, null::text, 0, 0;
        return;
    end if;
    if v_status <> 'active' then
        -- Only a closed organisation keeps its row, and its key was replaced: not reached by key.
        return query select 'not-served'::text, null::text, 0, 0;
        return;
    end if;
    select g.client_id into v_by from identity_oidc_client_organisation g where g.tenant_id = v_id;
    if v_by is distinct from p_client_id then
        return query select 'not-served'::text, null::text, 0, 0;
        return;
    end if;

    perform set_config('identity.tenant_id', v_id, true);
    perform set_config('identity.person_scope', 'on', true);

    -- The customer's organisation, which this product was only allowed into: leave it.
    if coalesce(p_shared, false)
       or exists (select 1 from identity_organisation_approval a
                   where a.tenant_id = v_id and a.client_id = p_client_id) then
        delete from identity_oidc_client_organisation g where g.tenant_id = v_id;
        perform set_config('identity.person_scope', 'off', true);
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        perform identity_record_closure(v_id, v_key, p_client_id, p_closed_by, 'left', 0, 0);
        return query select 'left'::text, v_id, 0, 0;
        return;
    end if;

    -- Nothing that signs anybody in to this organisation survives.
    delete from identity_session s where s.tenant_id = v_id;
    delete from identity_refresh_token r where r.tenant_id = v_id;
    delete from identity_reset_token r where r.tenant_id = v_id;
    delete from identity_role_assignment r where r.tenant_id = v_id;
    delete from identity_role r where r.tenant_id = v_id;
    delete from identity_organisation_sign_in s where s.tenant_id = v_id;
    delete from identity_sso_domain d where d.tenant_id = v_id;

    -- Memberships of people whose password lives in another organisation: theirs elsewhere is
    -- untouched.
    delete from identity_account a where a.tenant_id = v_id and a.linked_person_id is not null;
    get diagnostics v_n = row_count;
    v_removed := v_removed + v_n;

    -- People whose password lives here. Their person row goes when no other organisation links to
    -- it any more (its foreign keys refuse otherwise, whatever row-level security shows).
    for v_person in
        select p.id from identity_person p where p.home_tenant_id = v_id
    loop
        begin
            delete from identity_person p where p.id = v_person;
        exception when foreign_key_violation then
            null;
        end;
    end loop;

    -- Every other account here, with its second factors, recovery codes and passkeys (cascade),
    -- except the homes some person still signs in to elsewhere.
    delete from identity_account a
     where a.tenant_id = v_id
       and not exists (select 1 from identity_person p
                        where p.home_tenant_id = v_id and p.home_account_id = a.id);
    get diagnostics v_n = row_count;
    v_removed := v_removed + v_n;

    select count(*) into v_kept from identity_account a where a.tenant_id = v_id;

    delete from identity_sso_connection c
     where c.tenant_id = v_id
       and not exists (select 1 from identity_account a
                        where a.tenant_id = v_id and a.identity_provider_id = c.id);
    delete from identity_oidc_client_organisation g where g.tenant_id = v_id;
    delete from identity_organisation_approval a where a.tenant_id = v_id;
    delete from identity_audit_event e where e.tenant_id = v_id;

    if v_kept = 0 then
        perform set_config('identity.person_scope', 'off', true);
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        delete from identity_tenant t where t.id = v_id;
        perform identity_record_closure(v_id, v_key, p_client_id, p_closed_by, 'erased', v_removed, 0);
        return query select 'erased'::text, v_id, v_removed, 0;
        return;
    end if;

    -- The kept homes: a password and its factors, nothing that belonged to the customer.
    update identity_account a
       set employee_number = null,
           employee_number_normalized = null,
           token_version = a.token_version + 1,
           updated_at = now(),
           updated_by = p_closed_by
     where a.tenant_id = v_id;
    update identity_tenant t
       set status = 'closed',
           key = 'closed-' || replace(t.id, '-', ''),
           name = 'Closed organisation'
     where t.id = v_id;
    perform set_config('identity.person_scope', 'off', true);
    perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
    perform identity_record_closure(v_id, v_key, p_client_id, p_closed_by, 'closed', v_removed, v_kept);
    return query select 'closed'::text, v_id, v_removed, v_kept;
end
$$;

revoke all on function identity_close_organisation(text, text, text, boolean) from public;
grant execute on function identity_close_organisation(text, text, text, boolean) to identity_app;
