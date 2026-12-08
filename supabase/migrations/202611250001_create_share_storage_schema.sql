-- BW STEP 4: review before applying to the development project.
-- Requires Supabase auth.users, anon and authenticated roles.
-- Does NOT depend on, recreate, or modify PM's user_keyrings table.
-- Key versions are opaque identifiers until PM's key-history contract is agreed.
-- Intentionally fail on existing relations rather than silently accepting drift.
begin;

create table public.files (
    id uuid primary key default gen_random_uuid(),
    owner_id uuid not null references auth.users(id) on delete restrict,
    status text not null default 'uploading',
    plain_size bigint not null,
    chunk_size integer not null default 8388608,
    chunk_count integer not null,
    metadata_envelope jsonb,
    manifest jsonb,
    -- Exact signed bytes; never reconstruct them from jsonb for verification.
    manifest_bytes bytea,
    manifest_sha256 bytea,
    signature bytea,
    signer_user_id uuid references auth.users(id) on delete restrict,
    signer_key_version text,
    created_at timestamptz not null default now(),
    completed_at timestamptz,
    constraint files_owner_pair unique (id, owner_id),
    constraint files_status check (status in ('uploading', 'ready', 'failed')),
    constraint files_sizes check (plain_size >= 0 and chunk_size > 0 and chunk_count >= 0),
    constraint files_metadata_object check (metadata_envelope is null or jsonb_typeof(metadata_envelope) = 'object'),
    constraint files_manifest_object check (manifest is null or jsonb_typeof(manifest) = 'object'),
    constraint files_manifest_bytes_nonempty check (manifest_bytes is null or octet_length(manifest_bytes) > 0),
    constraint files_hash_length check (manifest_sha256 is null or octet_length(manifest_sha256) = 32),
    constraint files_signature_length check (signature is null or octet_length(signature) = 384),
    constraint files_signer_owner check (signer_user_id is null or signer_user_id = owner_id),
    constraint files_key_version check (signer_key_version is null or length(btrim(signer_key_version)) between 1 and 64),
    constraint files_completion_time check (completed_at is null or completed_at >= created_at),
    constraint files_ready_payload check (
        status <> 'ready' or (
            metadata_envelope is not null and manifest is not null
            and manifest_bytes is not null and manifest_sha256 is not null
            and signature is not null and signer_user_id is not null
            and signer_key_version is not null and completed_at is not null
        )
    ),
    constraint files_completed_state check (completed_at is null or status = 'ready')
);

create table public.file_chunks (
    file_id uuid not null references public.files(id) on delete cascade,
    chunk_index integer not null,
    object_key text not null unique,
    cipher_size bigint not null,
    iv bytea not null,
    cipher_sha256 bytea not null,
    primary key (file_id, chunk_index),
    constraint file_chunks_unique_iv unique (file_id, iv),
    constraint file_chunks_index check (chunk_index >= 0),
    constraint file_chunks_object_key check (length(btrim(object_key)) > 0),
    -- Tag placement is not yet agreed; do not assume ciphertext includes a tag.
    constraint file_chunks_size check (cipher_size >= 0),
    constraint file_chunks_iv_length check (octet_length(iv) = 12),
    constraint file_chunks_hash_length check (octet_length(cipher_sha256) = 32)
);

create table public.file_permissions (
    id uuid primary key default gen_random_uuid(),
    file_id uuid not null references public.files(id) on delete cascade,
    user_id uuid not null references auth.users(id) on delete restrict,
    encrypted_fek bytea not null,
    recipient_key_version text not null,
    granted_by uuid not null references auth.users(id) on delete restrict,
    granted_at timestamptz not null default now(),
    revoked_at timestamptz,
    constraint file_permissions_recipient unique (file_id, user_id),
    -- Only the file owner can be recorded as the grantor, independent of API code.
    constraint file_permissions_owner foreign key (file_id, granted_by)
        references public.files(id, owner_id) on delete cascade,
    constraint file_permissions_fek_length check (octet_length(encrypted_fek) = 384),
    constraint file_permissions_key_version check (length(btrim(recipient_key_version)) between 1 and 64),
    constraint file_permissions_revoke_time check (revoked_at is null or revoked_at >= granted_at),
    constraint file_permissions_owner_not_revoked check (user_id <> granted_by or revoked_at is null)
);

create table public.upload_sessions (
    id uuid primary key default gen_random_uuid(),
    file_id uuid not null unique references public.files(id) on delete cascade,
    owner_id uuid not null references auth.users(id) on delete restrict,
    status text not null default 'open',
    expires_at timestamptz not null,
    created_at timestamptz not null default now(),
    completed_at timestamptz,
    constraint upload_sessions_owner foreign key (file_id, owner_id)
        references public.files(id, owner_id) on delete cascade,
    constraint upload_sessions_status check (status in ('open', 'finalizing', 'completed', 'expired', 'failed')),
    constraint upload_sessions_expiry check (expires_at > created_at),
    constraint upload_sessions_completion check (
        (status = 'completed' and completed_at is not null and completed_at >= created_at)
        or (status <> 'completed' and completed_at is null)
    )
);

create table public.upload_chunks (
    upload_id uuid not null references public.upload_sessions(id) on delete cascade,
    chunk_index integer not null,
    staging_object_key text not null unique,
    primary key (upload_id, chunk_index),
    constraint upload_chunks_index check (chunk_index >= 0),
    constraint upload_chunks_object_key check (length(btrim(staging_object_key)) > 0)
);

create index files_owner_listing_idx on public.files (owner_id, created_at desc, id);
create index files_signer_idx on public.files (signer_user_id);
create index file_permissions_active_user_idx on public.file_permissions (user_id, file_id) where revoked_at is null;
create index file_permissions_user_idx on public.file_permissions (user_id);
create index file_permissions_grantor_idx on public.file_permissions (granted_by);
create index upload_sessions_owner_status_idx on public.upload_sessions (owner_id, status);
create index upload_sessions_expiry_idx on public.upload_sessions (expires_at) where status in ('open', 'finalizing');

-- No policies and no user grants in STEP 4. Both privilege checks and RLS deny
-- client access. Table owners / BYPASSRLS roles remain administrative exceptions.
alter table public.files enable row level security;
alter table public.file_chunks enable row level security;
alter table public.file_permissions enable row level security;
alter table public.upload_sessions enable row level security;
alter table public.upload_chunks enable row level security;
revoke all privileges on table public.files, public.file_chunks,
    public.file_permissions, public.upload_sessions, public.upload_chunks
    from public, anon, authenticated;

-- Completion transaction design (NOT implemented by this schema-only migration):
-- 1. Lock session and file rows FOR UPDATE; validate owner and open/expiry state.
-- 2. Verify staging objects, then seal final objects without exposing final PUTs.
-- 3. Validate contiguous indexes [0, chunk_count), sizes, manifest projections,
--    SHA-256 of exact signed bytes and metadata/chunk IV namespace separation.
-- 4. Insert chunks AND the owner's active encrypted_fek permission in that same
--    transaction; set files.ready and upload_sessions.completed atomically.
-- 5. Retry identical completion idempotently; reject conflicting payloads.
-- Cross-row completeness, state-transition history, immutable ready content and
-- actual ciphertext/signature validity are NOT guaranteed by CHECK constraints.
-- Add a restricted completion function/constraints before allowing client writes.
-- Staging/final key prefixes and manifest/tag encoding require JM/SW agreement;
-- the distinct columns alone do not enforce cross-table object-key separation.
commit;
