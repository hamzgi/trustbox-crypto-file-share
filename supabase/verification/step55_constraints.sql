-- MANUAL SQL Editor, after seed. Administrator-level constraint tests, NOT RLS tests.
-- Every expected failure runs inside a PL/pgSQL exception subtransaction.
-- Unexpected success deliberately aborts; the entire script ALWAYS ends ROLLBACK.
begin;
do $$
declare
    f constant uuid := '55b05500-0000-4000-8000-000000000001';
    alice uuid;
    missing_file uuid := gen_random_uuid();
    actual_constraint text;
begin
    select owner_id into strict alice from public.files where id=f
      and metadata_envelope='{"step55_fixture":"trustbox-step55-v1"}'::jsonb;
    if not exists(select 1 from public.file_permissions where file_id=f and user_id=alice and revoked_at is null)
       or not exists(select 1 from public.file_chunks where file_id=f and chunk_index=0 and iv=decode(repeat('55',12),'hex')) then
        raise exception 'Seed prerequisites missing';
    end if;
    if exists(select 1 from public.files where id=missing_file) then raise exception 'UUID collision'; end if;
    begin
        update public.files set manifest_sha256=decode('00','hex') where id=f;
        raise exception 'FAIL hash_length: invalid change succeeded';
    exception when sqlstate '23514' then
        get stacked diagnostics actual_constraint = CONSTRAINT_NAME;
        if actual_constraint <> 'files_hash_length' then
            raise exception 'FAIL hash_length: unexpected constraint';
        end if;
        raise notice 'PASS hash_length (23514, files_hash_length)';
    end;
    begin
        update public.file_chunks set iv=decode('00','hex') where file_id=f and chunk_index=0;
        raise exception 'FAIL iv_length: invalid change succeeded';
    exception when sqlstate '23514' then
        get stacked diagnostics actual_constraint = CONSTRAINT_NAME;
        if actual_constraint <> 'file_chunks_iv_length' then
            raise exception 'FAIL iv_length: unexpected constraint';
        end if;
        raise notice 'PASS iv_length (23514, file_chunks_iv_length)';
    end;
    begin
        update public.file_permissions set encrypted_fek=decode('00','hex') where file_id=f and user_id=alice;
        raise exception 'FAIL fek_length: invalid change succeeded';
    exception when sqlstate '23514' then
        get stacked diagnostics actual_constraint = CONSTRAINT_NAME;
        if actual_constraint <> 'file_permissions_fek_length' then
            raise exception 'FAIL fek_length: unexpected constraint';
        end if;
        raise notice 'PASS fek_length (23514, file_permissions_fek_length)';
    end;
    begin
        insert into public.file_chunks values(f,0,'trustbox-step55-v1/constraint/index',1,decode(repeat('77',12),'hex'),decode(repeat('66',32),'hex'));
        raise exception 'FAIL duplicate_chunk: invalid change succeeded';
    exception when sqlstate '23505' then
        get stacked diagnostics actual_constraint = CONSTRAINT_NAME;
        if actual_constraint <> 'file_chunks_pkey' then
            raise exception 'FAIL duplicate_chunk: unexpected constraint';
        end if;
        raise notice 'PASS duplicate_chunk (23505, file_chunks_pkey)';
    end;
    begin
        insert into public.file_chunks values(f,1,'trustbox-step55-v1/constraint/iv',1,decode(repeat('55',12),'hex'),decode(repeat('66',32),'hex'));
        raise exception 'FAIL duplicate_iv: invalid change succeeded';
    exception when sqlstate '23505' then
        get stacked diagnostics actual_constraint = CONSTRAINT_NAME;
        if actual_constraint <> 'file_chunks_unique_iv' then
            raise exception 'FAIL duplicate_iv: unexpected constraint';
        end if;
        raise notice 'PASS duplicate_iv (23505, file_chunks_unique_iv)';
    end;
    begin
        insert into public.file_chunks values(missing_file,0,'trustbox-step55-v1/constraint/fk',1,decode(repeat('77',12),'hex'),decode(repeat('66',32),'hex'));
        raise exception 'FAIL foreign_key: invalid change succeeded';
    exception when sqlstate '23503' then
        get stacked diagnostics actual_constraint = CONSTRAINT_NAME;
        if actual_constraint <> 'file_chunks_file_id_fkey' then
            raise exception 'FAIL foreign_key: unexpected constraint';
        end if;
        raise notice 'PASS foreign_key (23503, file_chunks_file_id_fkey)';
    end;
    begin
        update public.file_permissions set revoked_at=clock_timestamp() where file_id=f and user_id=alice;
        raise exception 'FAIL owner_revoke: invalid change succeeded';
    exception when sqlstate '23514' then
        get stacked diagnostics actual_constraint = CONSTRAINT_NAME;
        if actual_constraint <> 'file_permissions_owner_not_revoked' then
            raise exception 'FAIL owner_revoke: unexpected constraint';
        end if;
        raise notice 'PASS owner_revoke (23514, file_permissions_owner_not_revoked)';
    end;
end $$;
rollback;
