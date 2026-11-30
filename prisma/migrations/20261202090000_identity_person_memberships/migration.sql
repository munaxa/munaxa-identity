-- One account per person, a member of several organisations (owner decision, 30 Nov 2026: the
-- Microsoft, Google and Slack model). See docs/adr/0010-one-account-many-organisations.md.
--
-- Until now an address signed in to one organisation: an account is a row in one organisation, and
-- `identity_identifier_elsewhere` kept a second organisation from adding an address already in use.
-- Now a person keeps ONE credential (password, second factor, recovery codes, checked address) in
-- one account, their **home**, and every other organisation they join holds a **linked membership**:
-- a row of its own in that organisation, with its own id (the `sub` products know it by), its own
-- roles and its own status, and no credential at all. Signing in to that organisation checks the
-- home's password and factor; the session and the token are the membership's.
--
-- Nothing existing changes. Every account today is its own home and keeps working exactly as before;
-- a person row is made the first time somebody joins a second organisation (`identity_join_organisation`).
--
-- 1. `identity_person`: one row per person who has joined more than one organisation: the address
--    and which account is the home. No grant to the runtime role at all: it is read and written only
--    by the SECURITY DEFINER functions below, so no runtime query can list people across
--    organisations.
-- 2. `identity_account.linked_person_id`: set on a linked membership, null everywhere else. A linked
--    membership has no password and no factor of its own (constraint), and may only name a person
--    with the same address (trigger), so no code path, buggy or not, can make one person's password
--    open another person's account.
-- 3. Functions, each answering one question and reading nothing else:
--      identity_credential_home   whose credential a membership uses, and that credential's state
--      identity_person_memberships the organisations one person belongs to (sign-in picker, switcher)
--      identity_sign_in_home      where an address's credential is, for a sign-in that names no
--                                 organisation
--      identity_join_organisation  turn an emailed invitation into a linked membership, when the
--                                 person uses its link and already has an account
--    and two for the operator only (never the runtime role), to merge accounts made before this:
--      identity_person_duplicates  addresses with an account in use in more than one organisation
--      identity_person_merge       make one of them a linked membership of the other

CREATE TABLE "identity_person" (
    "id"                    UUID           NOT NULL,
    "identifier_normalized" TEXT           NOT NULL,
    "home_tenant_id"        TEXT           NOT NULL,
    "home_account_id"       TEXT           NOT NULL,
    "created_at"            TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "created_by"            TEXT           NOT NULL,

    CONSTRAINT "identity_person_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "identity_person_home_tenant_id_fkey"
        FOREIGN KEY ("home_tenant_id") REFERENCES "identity_tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "uq_identity_person_identifier" ON "identity_person"("identifier_normalized");
CREATE UNIQUE INDEX "uq_identity_person_home" ON "identity_person"("home_tenant_id", "home_account_id");

-- Enabled and forced, like every other table: no role, the owner included, sees a row unless the
-- transaction went through one of the functions below, each of which sets `identity.person_scope`
-- (transaction-local) before it reads. The switch is not a secret and is not the control: the
-- runtime role has no privilege on the table at all, so setting it gains that role nothing. What it
-- stops is the owner's own connection reading the table by accident, the trap forced RLS exists for.
ALTER TABLE "identity_person" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "identity_person" FORCE ROW LEVEL SECURITY;
REVOKE ALL ON "identity_person" FROM PUBLIC;
CREATE POLICY "identity_person_functions_only" ON "identity_person"
    USING (current_setting('identity.person_scope', true) = 'on')
    WITH CHECK (current_setting('identity.person_scope', true) = 'on');

ALTER TABLE "identity_account" ADD COLUMN "linked_person_id" UUID;
ALTER TABLE "identity_account" ADD CONSTRAINT "identity_account_linked_person_id_fkey"
    FOREIGN KEY ("linked_person_id") REFERENCES "identity_person"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
CREATE INDEX "ix_identity_account_linked_person" ON "identity_account"("linked_person_id");

-- A linked membership holds no credential: no password, no factor flag, no company binding.
ALTER TABLE "identity_account" ADD CONSTRAINT "ck_identity_account_linked" CHECK (
    "linked_person_id" IS NULL
    OR ("password_hash" IS NULL AND "password_algorithm" IS NULL AND "mfa_enrolled" = false
        AND "identity_source" = 'local' AND "identity_provider_id" IS NULL)
);

-- The one rule that makes linking safe whatever code writes the row: a membership can only name the
-- person whose address it has, and that person's home is never itself a linked membership.
create or replace function identity_account_linked_person_check() returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_person identity_person%rowtype;
begin
    perform set_config('identity.person_scope', 'on', true);
    if new.linked_person_id is null then
        return new;
    end if;
    select * into v_person from identity_person p where p.id = new.linked_person_id;
    if not found or v_person.identifier_normalized <> new.identifier_normalized then
        raise exception 'linked membership must name the person with its own address'
            using errcode = 'check_violation';
    end if;
    if v_person.home_tenant_id = new.tenant_id then
        raise exception 'a person has one membership per organisation'
            using errcode = 'check_violation';
    end if;
    return new;
end
$$;
revoke all on function identity_account_linked_person_check() from public;

create trigger tg_identity_account_linked_person
    before insert or update of linked_person_id, identifier_normalized, tenant_id
    on identity_account
    for each row execute function identity_account_linked_person_check();

-- ============================================================================
-- identity_credential_home(tenant, account)
--
-- For a linked membership: its person's home account and the state of that credential. For any
-- other account: the account itself, `linked` false (the caller already has the row). No row: the
-- account does not exist, or its home is gone.
-- ============================================================================
create or replace function identity_credential_home(p_tenant_id text, p_account_id text)
returns table (
    home_tenant_id text, home_account_id text, linked boolean, status text, token_version integer,
    mfa_enrolled boolean, must_change_password boolean, email_verified_at timestamptz,
    password_updated_at timestamptz, identity_source text
)
language plpgsql

security definer
set search_path = public, pg_temp
as $$
declare
    v_ctx     text := current_setting('identity.tenant_id', true);
    v_person  uuid;
    v_exists  boolean;
    v_home_t  text;
    v_home_a  text;
begin
    perform set_config('identity.person_scope', 'on', true);
    if coalesce(p_tenant_id, '') = '' or coalesce(p_account_id, '') = '' then
        return;
    end if;
    perform set_config('identity.tenant_id', p_tenant_id, true);
    select a.linked_person_id, true into v_person, v_exists
      from identity_account a where a.tenant_id = p_tenant_id and a.id = p_account_id;
    if v_exists is null then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return;
    end if;
    if v_person is null then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return query select p_tenant_id, p_account_id, false, null::text, null::integer,
            null::boolean, null::boolean, null::timestamptz, null::timestamptz, null::text;
        return;
    end if;
    select p.home_tenant_id, p.home_account_id into v_home_t, v_home_a
      from identity_person p where p.id = v_person;
    perform set_config('identity.tenant_id', v_home_t, true);
    return query
        select a.tenant_id, a.id, true, a.status::text, a.token_version, a.mfa_enrolled,
               a.must_change_password, a.email_verified_at, a.password_updated_at,
               a.identity_source::text
          from identity_account a
         where a.tenant_id = v_home_t and a.id = v_home_a and a.linked_person_id is null;
    perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
end
$$;
revoke all on function identity_credential_home(text, text) from public;
grant execute on function identity_credential_home(text, text) to identity_app;

-- ============================================================================
-- identity_person_memberships(tenant, account)
--
-- Every organisation the person behind this account belongs to: the home first, then each linked
-- membership, with the organisation's key and name and the membership's own status. An account
-- nobody has linked to answers itself alone. Called only for an account that has just proved its
-- credential (sign-in) or holds a live session (switcher): it never says who else is anywhere.
-- ============================================================================
create or replace function identity_person_memberships(p_tenant_id text, p_account_id text)
returns table (
    tenant_id text, organisation_key text, organisation_name text, account_id text,
    status text, home boolean
)
language plpgsql

security definer
set search_path = public, pg_temp
as $$
declare
    v_ctx    text := current_setting('identity.tenant_id', true);
    v_person identity_person%rowtype;
    v_linked uuid;
    v_found  boolean;
    r        record;
begin
    perform set_config('identity.person_scope', 'on', true);
    if coalesce(p_tenant_id, '') = '' or coalesce(p_account_id, '') = '' then
        return;
    end if;
    perform set_config('identity.tenant_id', p_tenant_id, true);
    select a.linked_person_id, true into v_linked, v_found
      from identity_account a where a.tenant_id = p_tenant_id and a.id = p_account_id;
    if v_found is null then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return;
    end if;
    if v_linked is not null then
        select * into v_person from identity_person p where p.id = v_linked;
    else
        select * into v_person from identity_person p
         where p.home_tenant_id = p_tenant_id and p.home_account_id = p_account_id;
    end if;

    if v_person.id is null then
        -- Nobody has joined a second organisation: this account is the only membership.
        return query
            select a.tenant_id, t.key, t.name, a.id, a.status::text, true
              from identity_account a join identity_tenant t on t.id = a.tenant_id
             where a.tenant_id = p_tenant_id and a.id = p_account_id and t.status = 'active';
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return;
    end if;

    perform set_config('identity.tenant_id', v_person.home_tenant_id, true);
    return query
        select a.tenant_id, t.key, t.name, a.id, a.status::text, true
          from identity_account a join identity_tenant t on t.id = a.tenant_id
         where a.tenant_id = v_person.home_tenant_id and a.id = v_person.home_account_id
           and t.status = 'active';
    for r in select t.id, t.key, t.name from identity_tenant t
              where t.id <> v_person.home_tenant_id and t.status = 'active' order by t.name, t.key loop
        perform set_config('identity.tenant_id', r.id, true);
        return query
            select a.tenant_id, r.key::text, r.name::text, a.id, a.status::text, false
              from identity_account a
             where a.tenant_id = r.id and a.linked_person_id = v_person.id;
    end loop;
    perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
end
$$;
revoke all on function identity_person_memberships(text, text) from public;
grant execute on function identity_person_memberships(text, text) to identity_app;

-- ============================================================================
-- identity_sign_in_home(identifier)
--
-- Where this address's credential lives, for a sign-in that names no organisation: the person's
-- home when they have joined several, otherwise the one account that uses this address (a local
-- account with a password, not linked, in an active organisation). Two or more such accounts (made
-- before people could join a second organisation) answer nothing: that person names the
-- organisation, or an operator merges them (`identity_person_merge`). It reads every organisation
-- either way, so a known address and an unknown one cost the same.
-- ============================================================================
create or replace function identity_sign_in_home(p_identifier text)
returns table (home_tenant_id text, home_account_id text)
language plpgsql

security definer
set search_path = public, pg_temp
as $$
declare
    v_identifier text := lower(btrim(coalesce(p_identifier, '')));
    v_ctx        text := current_setting('identity.tenant_id', true);
    v_person     identity_person%rowtype;
    v_tenant     text;
    v_count      integer := 0;
    v_found_t    text;
    v_found_a    text;
    v_id         text;
begin
    perform set_config('identity.person_scope', 'on', true);
    if v_identifier = '' or char_length(v_identifier) > 320 then
        return;
    end if;
    select * into v_person from identity_person p where p.identifier_normalized = v_identifier;
    for v_tenant in select t.id from identity_tenant t where t.status = 'active' loop
        perform set_config('identity.tenant_id', v_tenant, true);
        v_id := null;
        select a.id into v_id from identity_account a
         where a.tenant_id = v_tenant and a.identifier_normalized = v_identifier
           and a.linked_person_id is null and a.identity_source = 'local'
           and a.password_hash is not null;
        if v_id is not null then
            v_count := v_count + 1;
            v_found_t := v_tenant;
            v_found_a := v_id;
        end if;
    end loop;
    perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
    if v_person.id is not null then
        return query select v_person.home_tenant_id, v_person.home_account_id;
    elsif v_count = 1 then
        return query select v_found_t, v_found_a;
    end if;
end
$$;
revoke all on function identity_sign_in_home(text) from public;
grant execute on function identity_sign_in_home(text) to identity_app;

-- ============================================================================
-- identity_join_organisation(tenant, account, actor)
--
-- The person used an invitation link into this organisation and already has a Munaxa account:
-- the invitation becomes a linked membership of that account. Called inside the unit of work that
-- consumed the link, under this organisation's context. Answers:
--
--   joined         the row is now a linked membership (no password, address checked, version bumped)
--   not-invitation the row is not an invitation nobody has used (nothing changed)
--   no-account     the address has no account in use anywhere else (use the link to set a password)
--   ambiguous      the address is in use in more than one other organisation, not yet merged
--   unavailable    the home account is disabled, or signs in through a company directory
--
-- The home is found from the row's own address only, so the caller cannot point it anywhere.
-- ============================================================================
create or replace function identity_join_organisation(p_tenant_id text, p_account_id text, p_actor text)
returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_ctx      text := current_setting('identity.tenant_id', true);
    v_row      identity_account%rowtype;
    v_person   identity_person%rowtype;
    v_home_t   text;
    v_home_a   text;
    v_status   text;
    v_source   text;
    v_count    integer := 0;
    v_tenant   text;
    v_id       text;
begin
    perform set_config('identity.person_scope', 'on', true);
    if coalesce(p_tenant_id, '') = '' or coalesce(p_account_id, '') = '' then
        return 'not-invitation';
    end if;
    perform set_config('identity.tenant_id', p_tenant_id, true);
    select * into v_row from identity_account a
     where a.tenant_id = p_tenant_id and a.id = p_account_id for update;
    -- An invitation nobody has used: `unusedInvitation` in account-invitations.ts.
    if v_row.id is null
       or v_row.linked_person_id is not null
       or not ((v_row.created_by like 'oidc-client:%' or v_row.created_by like 'organisation-api:%'
                or v_row.created_by like 'operator-invite:%')
               and v_row.status = 'active' and v_row.identity_source = 'local'
               and v_row.email_verified_at is null and v_row.password_hash is not null
               and (v_row.password_updated_at is null
                    or v_row.password_updated_at <= v_row.created_at + interval '60 seconds')) then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return 'not-invitation';
    end if;

    -- One join (and one first use) of an address at a time, across organisations.
    perform pg_advisory_xact_lock(hashtextextended('identity:first-use:' || v_row.identifier_normalized, 0));

    select * into v_person from identity_person p where p.identifier_normalized = v_row.identifier_normalized;
    if v_person.id is not null then
        v_home_t := v_person.home_tenant_id;
        v_home_a := v_person.home_account_id;
    else
        -- The one account in use elsewhere (exactly `reservesAddress`), not linked.
        for v_tenant in select t.id from identity_tenant t where t.id <> p_tenant_id loop
            perform set_config('identity.tenant_id', v_tenant, true);
            v_id := null;
            select a.id into v_id from identity_account a
             where a.tenant_id = v_tenant and a.identifier_normalized = v_row.identifier_normalized
               and a.linked_person_id is null
               and not coalesce(
                   -- Any invitation nobody has used, an operator's too (review R-3): it is
                   -- never a home, since nobody can sign in with it yet.
                   (a.created_by like 'oidc-client:%' or a.created_by like 'organisation-api:%'
                    or a.created_by like 'operator-invite:%')
                   and a.identity_source = 'local'
                   and a.email_verified_at is null
                   and a.password_hash is not null
                   and (a.password_updated_at is null
                        or a.password_updated_at <= a.created_at + interval '60 seconds'),
                   false);
            if v_id is not null then
                v_count := v_count + 1;
                v_home_t := v_tenant;
                v_home_a := v_id;
            end if;
        end loop;
        if v_count = 0 then
            perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
            return 'no-account';
        end if;
        if v_count > 1 then
            perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
            return 'ambiguous';
        end if;
    end if;

    if v_home_t = p_tenant_id then
        -- Already a member here through the home itself: nothing to join.
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return 'not-invitation';
    end if;

    perform set_config('identity.tenant_id', v_home_t, true);
    select a.status::text, a.identity_source::text into v_status, v_source
      from identity_account a where a.tenant_id = v_home_t and a.id = v_home_a;
    if v_status is distinct from 'active' or v_source is distinct from 'local' then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return 'unavailable';
    end if;

    if v_person.id is null then
        insert into identity_person (id, identifier_normalized, home_tenant_id, home_account_id, created_by)
            values (gen_random_uuid(), v_row.identifier_normalized, v_home_t, v_home_a, coalesce(p_actor, 'join'))
            returning * into v_person;
    end if;

    perform set_config('identity.tenant_id', p_tenant_id, true);
    -- Nothing of the invitation's own credential survives: its random password, any factor rows.
    delete from identity_mfa_recovery_code c where c.tenant_id = p_tenant_id and c.account_id = p_account_id;
    delete from identity_mfa_enrollment e where e.tenant_id = p_tenant_id and e.account_id = p_account_id;
    update identity_account a
       set linked_person_id = v_person.id,
           password_hash = null,
           password_algorithm = null,
           password_updated_at = null,
           mfa_enrolled = false,
           must_change_password = false,
           email_verified_at = now(),
           token_version = a.token_version + 1,
           updated_by = coalesce(p_actor, 'join'),
           updated_at = now(),
           version = a.version + 1
     where a.tenant_id = p_tenant_id and a.id = p_account_id;
    perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
    return 'joined';
end
$$;
revoke all on function identity_join_organisation(text, text, text) from public;
grant execute on function identity_join_organisation(text, text, text) to identity_app;

-- ============================================================================
-- Operator only: accounts made before people could join a second organisation.
-- ============================================================================

-- Addresses with an account in use (password set, not linked, local) in more than one organisation,
-- and where: the organisation keys and account ids, oldest first. Nothing changes.
create or replace function identity_person_duplicates()
returns table (identifier text, tenant_id text, organisation_key text, account_id text,
               created_at timestamptz, email_verified boolean, mfa_enrolled boolean)
language plpgsql

security definer
set search_path = public, pg_temp
as $$
declare
    v_ctx text := current_setting('identity.tenant_id', true);
    r     record;
begin
    perform set_config('identity.person_scope', 'on', true);
    create temporary table if not exists pg_temp.identity_dup (
        identifier text, tenant_id text, organisation_key text, account_id text,
        created_at timestamptz, email_verified boolean, mfa_enrolled boolean) on commit drop;
    delete from pg_temp.identity_dup;
    for r in select t.id, t.key from identity_tenant t loop
        perform set_config('identity.tenant_id', r.id, true);
        insert into pg_temp.identity_dup
            select a.identifier_normalized, a.tenant_id, r.key, a.id, a.created_at,
                   a.email_verified_at is not null, a.mfa_enrolled
              from identity_account a
             where a.tenant_id = r.id and a.linked_person_id is null
               and a.identity_source = 'local' and a.password_hash is not null;
    end loop;
    perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
    return query
        select d.* from pg_temp.identity_dup d
         where d.identifier in (select x.identifier from pg_temp.identity_dup x
                                 group by x.identifier having count(*) > 1)
         order by d.identifier, d.created_at;
end
$$;
revoke all on function identity_person_duplicates() from public;
revoke all on function identity_person_duplicates() from identity_app;

-- Make (link) a linked membership of the person whose home is (keep). Both must have the same
-- address. The linked account keeps its id, roles and status; its password, factor and recovery
-- codes are deleted, its sessions are revoked and its token version moves, so nothing signed in
-- with the old credential survives.
--   merged      done
--   same        the two are the same account, or link is already a membership of keep's person
--   mismatch    different addresses, or either account is missing, linked elsewhere or not local
--   home-taken  keep is itself a linked membership, or link is another person's home
create or replace function identity_person_merge(
    p_keep_tenant text, p_keep_account text, p_link_tenant text, p_link_account text, p_actor text
) returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_ctx    text := current_setting('identity.tenant_id', true);
    v_keep   identity_account%rowtype;
    v_link   identity_account%rowtype;
    v_person identity_person%rowtype;
begin
    perform set_config('identity.person_scope', 'on', true);
    if p_keep_tenant = p_link_tenant then
        return 'same';
    end if;
    perform set_config('identity.tenant_id', p_keep_tenant, true);
    select * into v_keep from identity_account a
     where a.tenant_id = p_keep_tenant and a.id = p_keep_account for update;
    perform set_config('identity.tenant_id', p_link_tenant, true);
    select * into v_link from identity_account a
     where a.tenant_id = p_link_tenant and a.id = p_link_account for update;
    if v_keep.id is null or v_link.id is null
       or v_keep.identifier_normalized <> v_link.identifier_normalized
       or v_keep.identity_source <> 'local' or v_link.identity_source <> 'local' then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return 'mismatch';
    end if;
    if v_keep.linked_person_id is not null then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return 'home-taken';
    end if;
    perform pg_advisory_xact_lock(hashtextextended('identity:first-use:' || v_keep.identifier_normalized, 0));
    select * into v_person from identity_person p where p.identifier_normalized = v_keep.identifier_normalized;
    if v_person.id is not null
       and (v_person.home_tenant_id <> p_keep_tenant or v_person.home_account_id <> p_keep_account) then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return 'home-taken';
    end if;
    if v_link.linked_person_id is not null then
        perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
        return case when v_link.linked_person_id = v_person.id then 'same' else 'mismatch' end;
    end if;
    if v_person.id is null then
        insert into identity_person (id, identifier_normalized, home_tenant_id, home_account_id, created_by)
            values (gen_random_uuid(), v_keep.identifier_normalized, p_keep_tenant, p_keep_account,
                    coalesce(p_actor, 'operator'))
            returning * into v_person;
    end if;

    perform set_config('identity.tenant_id', p_link_tenant, true);
    delete from identity_mfa_recovery_code c where c.tenant_id = p_link_tenant and c.account_id = p_link_account;
    delete from identity_mfa_enrollment e where e.tenant_id = p_link_tenant and e.account_id = p_link_account;
    delete from identity_reset_token r where r.tenant_id = p_link_tenant and r.account_id = p_link_account
       and r.consumed_at is null;
    update identity_session s set revoked_at = now(), revocation_reason = 'admin-revoked'
     where s.tenant_id = p_link_tenant and s.account_id = p_link_account and s.revoked_at is null;
    update identity_refresh_token f set revoked_at = now(), revocation_reason = 'admin-revoked'
     where f.tenant_id = p_link_tenant and f.account_id = p_link_account and f.revoked_at is null;
    update identity_account a
       set linked_person_id = v_person.id,
           password_hash = null,
           password_algorithm = null,
           password_updated_at = null,
           mfa_enrolled = false,
           must_change_password = false,
           email_verified_at = coalesce(a.email_verified_at, v_keep.email_verified_at),
           token_version = a.token_version + 1,
           updated_by = coalesce(p_actor, 'operator'),
           updated_at = now(),
           version = a.version + 1
     where a.tenant_id = p_link_tenant and a.id = p_link_account;
    perform set_config('identity.tenant_id', coalesce(v_ctx, ''), true);
    return 'merged';
end
$$;
revoke all on function identity_person_merge(text, text, text, text, text) from public;
revoke all on function identity_person_merge(text, text, text, text, text) from identity_app;

do $$ begin
    if exists (select 1 from pg_roles where rolname = 'identity_operator') then
        grant execute on function identity_person_duplicates() to identity_operator;
        grant execute on function identity_person_merge(text, text, text, text, text) to identity_operator;
    end if;
end $$;

-- ============================================================================
-- identity_identifier_elsewhere(tenant, identifier), redefined (review R-3)
--
-- "In use elsewhere" no longer refuses anything (ADR-0010): it chooses the invitation's wording and
-- whether its link sets a password or joins. It must therefore agree with the join above, which
-- never takes an unused invitation as a home: an operator's unused invitation (a new customer's
-- owner) no longer counts. Same rule as `reservesAddress` in account-invitations.ts.
-- ============================================================================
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
               and a.linked_person_id is null
               and not coalesce(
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
