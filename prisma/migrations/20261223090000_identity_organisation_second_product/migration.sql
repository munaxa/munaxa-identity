-- A customer's second cloud product (Docs and Work both set up from Munaxa Control, 23 Dec 2026).
-- ADR-0011 kept one multi-organisation client per organisation, so the second of Docs and Work was
-- answered 'taken' even with Control's approval. Now, with that approval (checked by the caller,
-- each id used once), identity_use_organisation grants another product's client too. Closing one
-- product's organisation leaves it (removes only that client's grant) while another still serves it.

-- One grant per client and organisation (the primary key), no longer one per organisation.
DROP INDEX "uq_identity_oidc_client_organisation_tenant";
CREATE INDEX "ix_identity_oidc_client_organisation_tenant"
    ON "identity_oidc_client_organisation" ("tenant_id");

create or replace function identity_use_organisation(
    p_key text, p_name text, p_client_id text, p_created_by text, p_approval text
) returns table (status text, tenant_id text)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_key  text := lower(btrim(coalesce(p_key, '')));
    v_id   text;
    v_ctx  text := current_setting('identity.tenant_id', true);
begin
    if v_key !~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'
       or coalesce(p_client_id, '') !~ '^[a-z0-9][a-z0-9-]{2,63}$'
       or char_length(coalesce(p_created_by, '')) not between 1 and 200
       or char_length(coalesce(p_approval, '')) not between 8 and 128 then
        return query select 'invalid'::text, null::text;
        return;
    end if;
    if v_key like 'munaxa%'
       or v_key in ('root', 'admin', 'administrator', 'system', 'identity', 'platform', 'control',
                    'support', 'operator', 'operators', 'internal', 'test', 'default') then
        return query select 'reserved'::text, null::text;
        return;
    end if;

    -- One at a time per client (its hourly bound) and per organisation (two clients granting the
    -- same organisation at once: the second waits, then reads the first's grant).
    perform pg_advisory_xact_lock(hashtext('identity_create_organisation:' || p_client_id));
    perform pg_advisory_xact_lock(hashtext('identity_use_organisation:' || v_key));

    select t.id into v_id from identity_tenant t where lower(t.key) = v_key and t.status = 'active';
    if v_id is null then
        return query select * from identity_create_organisation(v_key, p_name, p_client_id, p_created_by);
        return;
    end if;

    if exists (select 1 from identity_oidc_client_organisation g
                where g.tenant_id = v_id and g.client_id = p_client_id) then
        return query select 'exists'::text, v_id;
        return;
    end if;
    -- Another product's client serving it already (the customer's Docs, and now its Work) is no
    -- longer 'taken': Control's approval, checked by the caller, lets this product in too.
    if (select count(*) from identity_oidc_client_organisation g
         where g.client_id = p_client_id and g.created_at > now() - interval '1 hour') >= 20 then
        return query select 'limited'::text, null::text;
        return;
    end if;

    perform set_config('identity.tenant_id', v_id, true);
    begin
        insert into identity_organisation_approval (id, tenant_id, client_id)
            values (p_approval, v_id, p_client_id);
    exception when unique_violation then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return query select 'replayed'::text, null::text;
        return;
    end;
    insert into identity_oidc_client_organisation (client_id, tenant_id, created_by)
        values (p_client_id, v_id, p_created_by);
    perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
    return query select 'granted'::text, v_id;
end
$$;
revoke all on function identity_use_organisation(text, text, text, text, text) from public;
grant execute on function identity_use_organisation(text, text, text, text, text) to identity_app;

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
    if not exists (select 1 from identity_oidc_client_organisation g
                    where g.tenant_id = v_id and g.client_id = p_client_id) then
        return query select 'not-served'::text, null::text, 0, 0;
        return;
    end if;

    perform set_config('identity.tenant_id', v_id, true);
    perform set_config('identity.person_scope', 'on', true);

    -- The customer's organisation, which this product was only allowed into: leave it.
    -- Or one another product's client still serves (the customer keeps its Docs while closing Work):
    -- only this product's grant goes, and the people stay for the other product.
    if coalesce(p_shared, false)
       or exists (select 1 from identity_organisation_approval a
                   where a.tenant_id = v_id and a.client_id = p_client_id)
       or exists (select 1 from identity_oidc_client_organisation g
                   where g.tenant_id = v_id and g.client_id <> p_client_id) then
        delete from identity_oidc_client_organisation g
         where g.tenant_id = v_id and g.client_id = p_client_id;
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
