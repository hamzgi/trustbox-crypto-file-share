-- Enforce the API contract limit even when authenticated users call the RPC directly.
-- Replaces the existing security-definer function without changing its grants.
create or replace function public.create_upload(p_plain_size bigint, p_chunk_size integer, p_chunk_count integer)
returns jsonb language plpgsql security definer set search_path = '' set row_security = off as $$
declare v_file uuid; v_upload uuid; v_expiry timestamptz := now() + interval '1 hour';
begin
    if auth.uid() is null then
        raise exception using errcode = '42501', message = 'Access denied';
    end if;
    if p_plain_size is null or p_chunk_size is null or p_chunk_count is null
       or p_plain_size < 0 or p_plain_size > 67108864::bigint
       or p_chunk_size <> 8388608 or p_chunk_count not between 1 and 8 then
        raise exception using errcode = '22023', message = 'Invalid upload';
    end if;
    if p_chunk_count <> greatest(1, (p_plain_size + p_chunk_size - 1) / p_chunk_size) then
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
