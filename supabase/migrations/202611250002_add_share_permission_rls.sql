-- STEP 5. Requires 202611250001. Review/approval required before SQL Editor use.
-- Run as the trusted table owner (or BYPASSRLS administrator). No service key.
begin;

-- Dedicated, non-API schema. Do not add it to PostgREST's exposed schemas.
create schema trustbox_private;
revoke all on schema trustbox_private from public, anon, authenticated;
grant usage on schema trustbox_private to authenticated;

-- These helpers bypass table policies to avoid files <-> permissions recursion.
-- They accept a FILE id, never a caller-supplied identity. They disclose booleans only.
-- row_security=off fails closed if a future function owner loses RLS bypass.
create function trustbox_private.owns_file(p_file_id uuid)
returns boolean language sql stable security definer
set search_path = '' set row_security = off
as $$
    select auth.uid() is not null and exists (
        select 1 from public.files f
        where f.id = p_file_id and f.owner_id = auth.uid()
    );
$$;

create function trustbox_private.can_read_file(p_file_id uuid)
returns boolean language sql stable security definer
set search_path = '' set row_security = off
as $$
    select auth.uid() is not null and exists (
        select 1 from public.files f where f.id = p_file_id and (
            f.owner_id = auth.uid()
            or (f.status = 'ready' and exists (
                select 1 from public.file_permissions p
                where p.file_id = f.id and p.user_id = auth.uid()
                  and p.revoked_at is null
            ))
        )
    );
$$;

revoke all on function trustbox_private.owns_file(uuid) from public, anon, authenticated;
revoke all on function trustbox_private.can_read_file(uuid) from public, anon, authenticated;
grant execute on function trustbox_private.owns_file(uuid) to authenticated;
grant execute on function trustbox_private.can_read_file(uuid) to authenticated;

-- STEP 4 already enabled RLS. Reassert without modifying the old migration.
alter table public.files enable row level security;
alter table public.file_chunks enable row level security;
alter table public.file_permissions enable row level security;
alter table public.upload_sessions enable row level security;
alter table public.upload_chunks enable row level security;
revoke all on table public.files, public.file_chunks, public.file_permissions,
    public.upload_sessions, public.upload_chunks from public, anon, authenticated;
grant select on table public.files, public.file_chunks, public.file_permissions,
    public.upload_sessions, public.upload_chunks to authenticated;

create policy files_read_visible on public.files for select to authenticated
using (trustbox_private.can_read_file(id));

create policy chunks_read_visible on public.file_chunks for select to authenticated
using (trustbox_private.can_read_file(file_id));

-- Never add an owner-all-rows SELECT policy here: it would expose others' FEKs.
create policy permissions_read_own_active on public.file_permissions
for select to authenticated
using (user_id = (select auth.uid()) and revoked_at is null
       and trustbox_private.can_read_file(file_id));

create policy uploads_read_owner on public.upload_sessions for select to authenticated
using (owner_id = (select auth.uid()) and trustbox_private.owns_file(file_id));

create policy upload_chunks_read_owner on public.upload_chunks for select to authenticated
using (exists (
    select 1 from public.upload_sessions s
    where s.id = upload_id and s.owner_id = (select auth.uid())
      and trustbox_private.owns_file(s.file_id)
));

-- Owner-only roster projection. No ciphertext column is returned, including for
-- revoked rows. This is deliberately separate from direct own-envelope SELECT.
create function public.list_file_permissions(p_file_id uuid)
returns table (id uuid, user_id uuid, recipient_key_version text,
               granted_at timestamptz, revoked_at timestamptz)
language plpgsql stable security definer
set search_path = '' set row_security = off
as $$
begin
    if not trustbox_private.owns_file(p_file_id) then
        raise exception using errcode = '42501', message = 'Access denied';
    end if;
    return query select p.id, p.user_id, p.recipient_key_version, p.granted_at, p.revoked_at
        from public.file_permissions p where p.file_id = p_file_id
        order by p.granted_at, p.id;
end;
$$;

-- Only permissions can be written through these RPCs. No caller-controlled
-- owner/grantor/timestamp/state fields, dynamic SQL, or arbitrary target tables.
-- Recipient identity is an operation target, NOT the caller's identity.
create function public.grant_file_permission(
    p_file_id uuid, p_recipient_user_id uuid,
    p_encrypted_fek bytea, p_recipient_key_version text
)
returns uuid language plpgsql security definer
set search_path = '' set row_security = off
as $$
declare
    v_owner uuid;
    v_status text;
    v_id uuid;
begin
    -- Serialize grant/revoke for this file. Snapshot visibility still follows
    -- PostgreSQL isolation: revocation cannot cancel an in-flight read.
    select f.owner_id, f.status into v_owner, v_status from public.files f
        where f.id = p_file_id for update;
    if auth.uid() is null or v_owner is distinct from auth.uid() then
        raise exception using errcode = '42501', message = 'Access denied';
    end if;
    if v_status <> 'ready' then
        raise exception using errcode = '55000', message = 'File is not ready';
    end if;
    if p_recipient_user_id is null or p_recipient_user_id = v_owner then
        raise exception using errcode = '22023', message = 'Invalid recipient';
    end if;
    if p_encrypted_fek is null or octet_length(p_encrypted_fek) <> 384
       or p_recipient_key_version is null
       or length(btrim(p_recipient_key_version)) not between 1 and 64 then
        raise exception using errcode = '22023', message = 'Invalid permission envelope';
    end if;
    -- Do not bootstrap owner FEKs through the sharing RPC.
    if not exists (select 1 from public.file_permissions p
                   where p.file_id = p_file_id and p.user_id = v_owner
                     and p.revoked_at is null) then
        raise exception using errcode = '55000', message = 'Owner envelope is required';
    end if;
    insert into public.file_permissions as existing
        (file_id, user_id, encrypted_fek, recipient_key_version, granted_by)
    values (p_file_id, p_recipient_user_id, p_encrypted_fek, p_recipient_key_version, v_owner)
    on conflict (file_id, user_id) do update
        set encrypted_fek = excluded.encrypted_fek,
            recipient_key_version = excluded.recipient_key_version,
            granted_by = excluded.granted_by,
            granted_at = clock_timestamp(), revoked_at = null
        where existing.revoked_at is not null
    returning existing.id into v_id;
    if v_id is null then
        raise exception using errcode = '23505', message = 'Permission already active';
    end if;
    return v_id;
end;
$$;

create function public.revoke_file_permission(p_file_id uuid, p_recipient_user_id uuid)
returns void language plpgsql security definer
set search_path = '' set row_security = off
as $$
declare v_owner uuid;
begin
    select f.owner_id into v_owner from public.files f where f.id = p_file_id for update;
    if auth.uid() is null or v_owner is distinct from auth.uid() then
        raise exception using errcode = '42501', message = 'Access denied';
    end if;
    if p_recipient_user_id is null or p_recipient_user_id = v_owner then
        raise exception using errcode = '22023', message = 'Owner permission cannot be revoked';
    end if;
    update public.file_permissions p set revoked_at = clock_timestamp()
        where p.file_id = p_file_id and p.user_id = p_recipient_user_id
          and p.revoked_at is null;
end;
$$;

revoke all on function public.list_file_permissions(uuid) from public, anon, authenticated;
revoke all on function public.grant_file_permission(uuid,uuid,bytea,text) from public, anon, authenticated;
revoke all on function public.revoke_file_permission(uuid,uuid) from public, anon, authenticated;
grant execute on function public.list_file_permissions(uuid) to authenticated;
grant execute on function public.grant_file_permission(uuid,uuid,bytea,text) to authenticated;
grant execute on function public.revoke_file_permission(uuid,uuid) to authenticated;

-- Follow-up API requirements (not STEP 6 implementation):
-- * Validate recipient's registered public key/version before wrapping/granting.
--   No guessed FK to PM's unresolved key-history model is added here.
-- * Never use an administrative client for normal Data API requests.
-- * Before EVERY new GET URL batch, read ready file/chunks with the caller JWT.
--   Do not reuse authorization caches; an empty RLS result means no URL issuance.
-- * Use short URL TTL. Previously issued URLs, FEKs and plaintext cannot be recalled.
-- * Add restricted upload create/finalize RPCs later. Direct writes stay denied.
--   Finalize must enforce owner envelope, manifest/chunk consistency and immutable
--   ready data before any upload write path is enabled.
commit;
