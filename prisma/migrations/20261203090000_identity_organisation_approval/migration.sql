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
--   limited   as identity_create_organisation (grants count towards the same 20 an hour)
--   replayed  this approval (its `jti`) was already used for a grant
--
-- Each approval grants once: its id is recorded with the grant (`identity_organisation_approval`),
-- so a leaked or replayed approval cannot grant again, and every grant names the approval and so
-- the Control operator behind it (review finding 2/5/6).

create table identity_organisation_approval (
    id         text primary key,
    tenant_id  text not null references identity_tenant (id),
    client_id  text not null,
    used_at    timestamptz not null default now()
);
alter table identity_organisation_approval enable row level security;
alter table identity_organisation_approval force row level security;
create policy tenant_isolation on identity_organisation_approval
    using (tenant_id = current_setting('identity.tenant_id', true))
    with check (tenant_id = current_setting('identity.tenant_id', true));
-- Written only by identity_use_organisation below; the runtime role has no table privileges.
revoke all on identity_organisation_approval from public;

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
    v_by   text;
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
    -- same organisation at once: the second reads the first's grant and answers 'taken').
    perform pg_advisory_xact_lock(hashtext('identity_create_organisation:' || p_client_id));
    perform pg_advisory_xact_lock(hashtext('identity_use_organisation:' || v_key));

    select t.id into v_id from identity_tenant t where lower(t.key) = v_key and t.status = 'active';
    if v_id is null then
        return query select * from identity_create_organisation(v_key, p_name, p_client_id, p_created_by);
        return;
    end if;

    select g.client_id into v_by from identity_oidc_client_organisation g where g.tenant_id = v_id;
    if v_by = p_client_id then
        return query select 'exists'::text, v_id;
        return;
    end if;
    if v_by is not null then
        return query select 'taken'::text, null::text;
        return;
    end if;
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
