-- Review with PM/B before applying. No production data is modified or deleted.
begin;

alter table public.files add column signing_public_key_jwk jsonb;
alter table public.upload_sessions add column completion_fingerprint text;

-- Key history is not available yet. Preserve old decryption/signature keys.
create function trustbox_private.preserve_keyring() returns trigger
language plpgsql set search_path = '' as $$
begin
    if new.encryption_public_key_jwk is distinct from old.encryption_public_key_jwk
       or new.signing_public_key_jwk is distinct from old.signing_public_key_jwk
       or new.key_version is distinct from old.key_version then
        raise exception using errcode = '23505', message = 'Key rotation requires key history';
    end if;
    if new.encrypted_private_key_bundle->>'ciphertext' is distinct from old.encrypted_private_key_bundle->>'ciphertext'
       and new.encrypted_private_key_bundle->>'iv' = old.encrypted_private_key_bundle->>'iv'
       and new.encrypted_private_key_bundle->'kdf' = old.encrypted_private_key_bundle->'kdf' then
        raise exception using errcode = '23505', message = 'Private bundle nonce reuse';
    end if;
    new.updated_at := clock_timestamp();
    return new;
end;
$$;
create trigger preserve_keyring before update on public.user_keyrings
for each row execute function trustbox_private.preserve_keyring();
grant select, insert, update on public.user_keyrings to authenticated;

create function public.create_upload(p_plain_size bigint, p_chunk_size integer, p_chunk_count integer)
returns jsonb language plpgsql security definer set search_path = '' set row_security = off as $$
declare v_file uuid; v_upload uuid; v_expiry timestamptz := now() + interval '1 hour';
begin
    if auth.uid() is null then
        raise exception using errcode = '42501', message = 'Access denied';
    end if;
    if p_plain_size is null or p_chunk_size is null or p_chunk_count is null
       or p_plain_size < 0 or p_chunk_size <> 8388608 or p_chunk_count not between 0 and 10000
       or p_chunk_count <> (p_plain_size + p_chunk_size - 1) / p_chunk_size then
        raise exception using errcode = '22023', message = 'Invalid upload';
    end if;
    if not exists (select 1 from public.user_keyrings where user_id = auth.uid()) then
        raise exception using errcode = '23505', message = 'Keyring required';
    end if;
    insert into public.files(owner_id, plain_size, chunk_size, chunk_count)
    values(auth.uid(), p_plain_size, p_chunk_size, p_chunk_count) returning id into v_file;
    insert into public.upload_sessions(file_id, owner_id, expires_at)
    values(v_file, auth.uid(), v_expiry) returning id into v_upload;
    insert into public.upload_chunks(upload_id, chunk_index, staging_object_key)
    select v_upload, i, 'staging/' || v_upload::text || '/' || i::text
    from generate_series(0, p_chunk_count - 1) i;
    return jsonb_build_object('fileId', v_file, 'uploadId', v_upload, 'expiresAt', v_expiry);
end;
$$;
revoke all on function public.create_upload(bigint,integer,integer) from public, anon, authenticated;
grant execute on function public.create_upload(bigint,integer,integer) to authenticated;

-- Server-only commit capability: user JWTs cannot claim that R2 was verified.
-- All normal reads and sharing still use the original caller JWT and RLS.
create function public.finalize_verified_upload(
    p_upload_id uuid, p_owner_id uuid, p_fingerprint text, p_payload jsonb
) returns jsonb language plpgsql security definer set search_path = '' set row_security = off as $$
declare
    s public.upload_sessions%rowtype;
    f public.files%rowtype;
    k public.user_keyrings%rowtype;
    c jsonb;
    v_index integer := 0;
begin
    if auth.role() is distinct from 'service_role' then
        raise exception using errcode = '42501', message = 'Access denied';
    end if;
    select * into s from public.upload_sessions where id = p_upload_id for update;
    if s.id is null or p_owner_id is null or s.owner_id is distinct from p_owner_id then
        raise exception using errcode = '42501', message = 'Access denied';
    end if;
    select * into f from public.files where id = s.file_id for update;
    if s.status = 'completed' and s.completion_fingerprint = p_fingerprint then
        return jsonb_build_object('fileId', f.id, 'status', 'ready');
    end if;
    if s.status <> 'open' or s.expires_at <= clock_timestamp() or f.status <> 'uploading'
       or p_fingerprint is null or p_fingerprint !~ '^[0-9a-f]{64}$' then
        raise exception using errcode = '23505', message = 'Upload state conflict';
    end if;
    select * into k from public.user_keyrings where user_id = p_owner_id;
    if k.user_id is null or k.key_version is distinct from p_payload->>'signer_key_version'
       or k.key_version is distinct from p_payload->>'recipient_key_version' then
        raise exception using errcode = '23505', message = 'Key version conflict';
    end if;
    if (p_payload->'manifest'->>'fileId')::uuid is distinct from f.id
       or (p_payload->'manifest'->>'plainSize')::bigint is distinct from f.plain_size
       or (p_payload->'manifest'->>'chunkSize')::integer is distinct from f.chunk_size
       or (p_payload->'manifest'->>'chunkCount')::integer is distinct from f.chunk_count
       or jsonb_array_length(p_payload->'chunks') is distinct from f.chunk_count then
        raise exception using errcode = '22023', message = 'Manifest mismatch';
    end if;
    for c in select value from jsonb_array_elements(p_payload->'chunks') loop
        if (c->>'chunk_index')::integer is distinct from v_index
           or c->>'object_key' not like 'sealed/' || f.id::text || '/%'
           or (c->>'cipher_size')::bigint is distinct from least(f.chunk_size, f.plain_size - v_index::bigint * f.chunk_size) + 16 then
            raise exception using errcode = '22023', message = 'Chunk mismatch';
        end if;
        insert into public.file_chunks(file_id, chunk_index, object_key, cipher_size, iv, cipher_sha256)
        values(f.id, v_index, c->>'object_key', (c->>'cipher_size')::bigint,
               (c->>'iv')::bytea, (c->>'cipher_sha256')::bytea);
        v_index := v_index + 1;
    end loop;
    insert into public.file_permissions(file_id, user_id, encrypted_fek, recipient_key_version, granted_by)
    values(f.id, p_owner_id, (p_payload->>'encrypted_fek')::bytea,
           p_payload->>'recipient_key_version', p_owner_id);
    update public.files set status = 'ready', metadata_envelope = p_payload->'metadata_envelope',
        manifest = p_payload->'manifest', manifest_bytes = (p_payload->>'manifest_bytes')::bytea,
        manifest_sha256 = (p_payload->>'manifest_sha256')::bytea,
        signature = (p_payload->>'signature')::bytea, signer_user_id = p_owner_id,
        signer_key_version = k.key_version, signing_public_key_jwk = k.signing_public_key_jwk,
        completed_at = clock_timestamp() where id = f.id;
    update public.upload_sessions set status = 'completed', completed_at = clock_timestamp(),
        completion_fingerprint = p_fingerprint where id = s.id;
    return jsonb_build_object('fileId', f.id, 'status', 'ready');
end;
$$;
revoke all on function public.finalize_verified_upload(uuid,uuid,text,jsonb) from public, anon, authenticated;
grant execute on function public.finalize_verified_upload(uuid,uuid,text,jsonb) to service_role;

-- Validate recipient's key without exposing anyone's encrypted private bundle.
create function public.get_recipient_public_key(p_user_id uuid)
returns table(user_id uuid, encryption_public_key_jwk jsonb, key_version text)
language sql stable security definer set search_path = '' set row_security = off as $$
    select k.user_id, k.encryption_public_key_jwk, k.key_version from public.user_keyrings k
    where auth.uid() is not null and k.user_id = p_user_id;
$$;
revoke all on function public.get_recipient_public_key(uuid) from public, anon, authenticated;
grant execute on function public.get_recipient_public_key(uuid) to authenticated;

-- Run before the existing grant RPC, including callers using PostgREST directly.
create function trustbox_private.check_permission_key() returns trigger
language plpgsql security definer set search_path = '' set row_security = off as $$
begin
    -- Let existing named CHECK constraints diagnose malformed envelopes first.
    if new.recipient_key_version is null or length(btrim(new.recipient_key_version)) not between 1 and 64
       or new.encrypted_fek is null or octet_length(new.encrypted_fek) <> 384 then
        return new;
    end if;
    if not exists(select 1 from public.user_keyrings k
                  where k.user_id = new.user_id and k.key_version = new.recipient_key_version) then
        raise exception using errcode = '23505', message = 'Recipient key version conflict';
    end if;
    return new;
end;
$$;
create trigger check_permission_key before insert or update on public.file_permissions
for each row execute function trustbox_private.check_permission_key();
commit;
