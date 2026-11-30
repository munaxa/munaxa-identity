-- Which accounts reserve their address against every other organisation (Work security review 02,
-- Addendum 1, A1-3). Decided:
--
-- * An invitation a **product** made (an OIDC client, `oidc-client:`, or an organisation
--   administrator, `organisation-api:`) that nobody has used reserves nothing: one company cannot
--   block an address against every other (S2-1).
-- * Everything else reserves it: an account in use (a password its person chose, a checked address,
--   a company sign-in), an account with no recorded inviter, and an account **an operator made**,
--   including a new customer's owner (`operator-invite:`, `work-customer-create`). An operator has
--   checked that owner against a ticket, so another organisation's invitation must not overtake
--   the onboarding link.
-- * The account's status does not matter: a disabled account in use still reserves its address,
--   and a disabled product invitation nobody used still reserves nothing.
--
-- `reservesAddress` in apps/api/src/account/account-invitations.ts is the same rule, and the
-- integration suite checks the two agree. Only the inviter list changes here.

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
                   -- A product's invitation nobody has used: exactly `reservesAddress` negated.
                   -- Null (no inviter recorded) reserves, hence the coalesce.
                   (a.created_by like 'oidc-client:%' or a.created_by like 'organisation-api:%')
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
