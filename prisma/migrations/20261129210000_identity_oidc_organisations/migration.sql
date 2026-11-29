-- Organisations created for a product, and which product client serves each (walkthrough H-1).
--
-- A new school used to need an operator to create its Identity organisation, add a sign-in client
-- for it to configuration and restart Identity and School. Now one product deployment has one
-- multi-organisation client (`IDENTITY_OIDC_CLIENTS` organisation `*`), and the organisations it
-- serves are rows here: adding a school adds a row, nothing restarts.
--
-- Holds no personal data and no credential (the client's secret stays deployment configuration),
-- and it is read before a tenant context exists (the authorize request names the organisation), so
-- reading needs no context, exactly like `identity_sso_domain`. Writing still needs the
-- organisation's own context, and the table is forced like every tenant table, so the owner is
-- bound too.

CREATE TABLE "identity_oidc_client_organisation" (
    "client_id"  TEXT         NOT NULL,
    "tenant_id"  TEXT         NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "created_by" TEXT         NOT NULL,

    CONSTRAINT "identity_oidc_client_organisation_pkey" PRIMARY KEY ("client_id", "tenant_id"),
    CONSTRAINT "identity_oidc_client_organisation_tenant_id_fkey"
        FOREIGN KEY ("tenant_id") REFERENCES "identity_tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE
);

-- An organisation is served by at most one multi-organisation client. Invitations make checked
-- accounts the whole organisation trusts, so no second product may ever share one through here.
CREATE UNIQUE INDEX "uq_identity_oidc_client_organisation_tenant"
    ON "identity_oidc_client_organisation"("tenant_id");
CREATE INDEX "ix_identity_oidc_client_organisation_created"
    ON "identity_oidc_client_organisation"("client_id", "created_at");

ALTER TABLE "identity_oidc_client_organisation" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "identity_oidc_client_organisation" FORCE ROW LEVEL SECURITY;
CREATE POLICY client_lookup ON "identity_oidc_client_organisation" FOR SELECT USING (true);
CREATE POLICY tenant_insert ON "identity_oidc_client_organisation" FOR INSERT
    WITH CHECK (tenant_id = identity_current_tenant());

-- The runtime role reads the grants. It never writes them, nor `identity_tenant`, directly: the one
-- way in is the function below, which can only ever add a new organisation, never change one.
grant select on identity_oidc_client_organisation to identity_app;

-- Creates a new organisation served by one client, or says why not. SECURITY DEFINER so that the
-- runtime role needs no INSERT on `identity_tenant`; everything it may do is in this body:
--
--   created   a new organisation with this key, served by this client
--   exists    the organisation already exists and this client serves it (a retry): nothing changed
--   taken     the key belongs to an organisation this client does not serve (never handed over)
--   invalid   the key, name or client id is malformed
--   reserved  Munaxa's own keys (`munaxa…`, and a few words) are never created for a customer
--   limited   this client created 20 organisations in the last hour
create or replace function identity_create_organisation(
    p_key text, p_name text, p_client_id text, p_created_by text
) returns table (status text, tenant_id text)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_key  text := lower(btrim(coalesce(p_key, '')));
    v_name text := btrim(coalesce(p_name, ''));
    v_id   text;
    v_by   text;
    v_ctx  text := current_setting('identity.tenant_id', true);
begin
    if v_key !~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'
       or char_length(v_name) < 1 or char_length(v_name) > 200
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

    -- One creation at a time per client, so the hourly limit below holds under concurrency.
    perform pg_advisory_xact_lock(hashtext('identity_create_organisation:' || p_client_id));

    select t.id into v_id from identity_tenant t where lower(t.key) = v_key;
    if v_id is not null then
        select g.client_id into v_by from identity_oidc_client_organisation g where g.tenant_id = v_id;
        if v_by = p_client_id then
            return query select 'exists'::text, v_id;
        else
            return query select 'taken'::text, null::text;
        end if;
        return;
    end if;

    if (select count(*) from identity_oidc_client_organisation g
         where g.client_id = p_client_id and g.created_at > now() - interval '1 hour') >= 20 then
        return query select 'limited'::text, null::text;
        return;
    end if;

    v_id := gen_random_uuid()::text;
    begin
        insert into identity_tenant (id, key, name, status, created_at)
            values (v_id, v_key, v_name, 'active', now());
        -- The grant is written in the new organisation's own context (its insert policy), and the
        -- caller's context is put back afterwards.
        perform set_config('identity.tenant_id', v_id, true);
        insert into identity_oidc_client_organisation (client_id, tenant_id, created_by)
            values (p_client_id, v_id, p_created_by);
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
    exception when unique_violation then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        -- Another request created the same key a moment ago: report it as it now stands, so a
        -- retry by the same client reads 'exists' rather than 'taken'.
        select t.id into v_id from identity_tenant t where lower(t.key) = v_key;
        select g.client_id into v_by from identity_oidc_client_organisation g where g.tenant_id = v_id;
        if v_id is not null and v_by = p_client_id then
            return query select 'exists'::text, v_id;
        else
            return query select 'taken'::text, null::text;
        end if;
        return;
    end;
    return query select 'created'::text, v_id;
end
$$;

revoke all on function identity_create_organisation(text, text, text, text) from public;
grant execute on function identity_create_organisation(text, text, text, text) to identity_app;
