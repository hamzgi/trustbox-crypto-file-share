-- Additive maintenance capability. Review with PM/B before shared DB deployment.
-- Applying this SQL deletes no objects, rows, or existing data.
begin;

create function public.list_upload_cleanup_candidates(p_after uuid default null, p_limit integer default 100)
returns table(upload_id uuid) language plpgsql security definer
set search_path = '' set row_security = off as $$
begin
    if auth.role() is distinct from 'service_role' then
        raise exception using errcode = '42501', message = 'Access denied';
    end if;
    if p_limit is null or p_limit not between 1 and 1000 then
        raise exception using errcode = '22023', message = 'Invalid cleanup limit';
    end if;
    return query select s.id from public.upload_sessions s
      where (p_after is null or s.id > p_after) and (
        (s.status in ('open','finalizing','failed','expired') and s.expires_at <= clock_timestamp())
        or (s.status = 'completed' and s.completed_at <= clock_timestamp() - interval '5 minutes'))
      order by s.id limit p_limit;
end;
$$;

create function public.claim_upload_cleanup(p_upload_id uuid, p_apply boolean default false)
returns jsonb language plpgsql security definer
set search_path = '' set row_security = off as $$
declare s public.upload_sessions%rowtype; f public.files%rowtype; keep_keys jsonb;
begin
    if auth.role() is distinct from 'service_role' then
        raise exception using errcode = '42501', message = 'Access denied';
    end if;
    -- Same lock order as finalization. Expiration wins OR completion wins;
    -- cleanup can never race a successful new completion after this commit.
    select * into s from public.upload_sessions where id = p_upload_id for update;
    if s.id is null then return null; end if;
    select * into f from public.files where id = s.file_id for update;
    if s.status = 'completed' then
        if f.status <> 'ready' or s.completed_at > clock_timestamp() - interval '5 minutes' then
            return null;
        end if;
    elsif s.status in ('open','finalizing','failed','expired') and s.expires_at <= clock_timestamp()
          and f.status in ('uploading','failed') then
        if p_apply then
            update public.upload_sessions set status = 'expired' where id = s.id;
            update public.files set status = 'failed' where id = f.id and status = 'uploading';
        end if;
    else
        return null;
    end if;
    select coalesce(jsonb_agg(c.object_key order by c.chunk_index), '[]'::jsonb) into keep_keys
        from public.file_chunks c where c.file_id = f.id;
    return jsonb_build_object('uploadId',s.id,'fileId',f.id,
        'stagingPrefix','staging/' || s.id::text || '/',
        'sealedPrefix','sealed/' || f.id::text || '/', 'keepKeys',keep_keys);
end;
$$;
revoke all on function public.list_upload_cleanup_candidates(uuid,integer) from public, anon, authenticated;
revoke all on function public.claim_upload_cleanup(uuid,boolean) from public, anon, authenticated;
grant execute on function public.list_upload_cleanup_candidates(uuid,integer) to service_role;
grant execute on function public.claim_upload_cleanup(uuid,boolean) to service_role;
commit;
