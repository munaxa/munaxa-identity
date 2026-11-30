-- ADR-0011: one organisation per customer, School included.
--
-- A client allowed to create organisations (`IDENTITY_OIDC_ORGANISATION_CLIENTS`, a School
-- deployment) may also serve an organisation that already exists, but only after Identity checked
-- an approval Munaxa Control signed for that organisation (`apps/api/src/oidc/control-approval.ts`).
-- The check is in the application, which holds Control's public key; this function is the one
-- database write it leads to, and it still never hands over Munaxa's own organisations or one that
-- another multi-organisation client serves.
--
--   created   no such organisation: made, served by this client (as identity_create_organisation)
--   granted   the organisation existed; this client now serves it too
--   exists    this client already served it: nothing changed
--   taken     another multi-organisation client serves it (one such client per organisation)
--   reserved  Munaxa's own keys
--   invalid   malformed input
--   limited   as identity_create_organisation
create or replace function identity_use_organisation(
    p_key text, p_name text, p_client_id text, p_created_by text
) returns table (status text, tenant_id text)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_key  text := lower(btrim(coalesce(p_key, '')));
    v_id   text;
    v_by   text;
    v_ctx  text := current_setting('identity.tenant_id', true);
begin
    if v_key !~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'
       or coalesce(p_client_id, '') !~ '^[a-z0-9][a-z0-9-]{2,63}$'
       or char_length(coalesce(p_created_by, '')) not between 1 and 200 then
        return query select 'invalid'::text, null::text;
        return;
    end if;
    if v_key like 'munaxa%'
       or v_key in ('root', 'admin', 'administrator', 'system', 'identity', 'platform', 'control',
                    'support', 'operator', 'operators', 'internal', 'test', 'default') then
        return query select 'reserved'::text, null::text;
        return;
    end if;

    perform pg_advisory_xact_lock(hashtext('identity_create_organisation:' || p_client_id));

    select t.id into v_id from identity_tenant t where lower(t.key) = v_key and t.status = 'active';
    if v_id is null then
        return query select * from identity_create_organisation(v_key, p_name, p_client_id, p_created_by);
        return;
    end if;

    perform set_config('identity.tenant_id', v_id, true);
    select g.client_id into v_by from identity_oidc_client_organisation g where g.tenant_id = v_id;
    if v_by = p_client_id then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return query select 'exists'::text, v_id;
        return;
    end if;
    if v_by is not null then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return query select 'taken'::text, null::text;
        return;
    end if;
    insert into identity_oidc_client_organisation (client_id, tenant_id, created_by)
        values (p_client_id, v_id, p_created_by);
    perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
    return query select 'granted'::text, v_id;
end
$$;
revoke all on function identity_use_organisation(text, text, text, text) from public;
grant execute on function identity_use_organisation(text, text, text, text) to identity_app;
