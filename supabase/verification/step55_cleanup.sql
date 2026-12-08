-- MANUAL: only the exact STEP 5.5 fixture is eligible for deletion.
-- Review the SELECT preview first, then run the transaction separately.
-- Replace REPLACE_ALICE_UUID and REPLACE_BOB_UUID. Auth users / Storage objects are never deleted.
select id, owner_id, metadata_envelope from public.files
where id = '55b05500-0000-4000-8000-000000000001'
  and owner_id = 'REPLACE_ALICE_UUID'::uuid
  and metadata_envelope = '{"step55_fixture":"trustbox-step55-v1"}'::jsonb;

begin;
do $$
declare
    f constant uuid := '55b05500-0000-4000-8000-000000000001';
    alice uuid := 'REPLACE_ALICE_UUID';
    bob uuid := 'REPLACE_BOB_UUID';
begin
    perform 1 from public.files where id=f and owner_id=alice
        and metadata_envelope='{"step55_fixture":"trustbox-step55-v1"}'::jsonb for update;
    if not found then raise exception 'Fixture identity mismatch or already absent'; end if;
    -- Fail closed if unexpected child rows were attached by another actor.
    if (select count(*) from public.file_chunks where file_id=f) <> 1
       or exists(select 1 from public.file_chunks where file_id=f and
           (chunk_index<>0 or object_key<>'trustbox-step55-v1/final/0'))
       or (select count(*) from public.upload_sessions where file_id=f) <> 1
       or exists(select 1 from public.upload_sessions where file_id=f and
           (id<>'55b05500-0000-4000-8000-000000000002' or owner_id<>alice))
       or (select count(*) from public.upload_chunks where upload_id='55b05500-0000-4000-8000-000000000002') <> 1
       or exists(select 1 from public.upload_chunks where upload_id='55b05500-0000-4000-8000-000000000002' and
           (chunk_index<>0 or staging_object_key<>'trustbox-step55-v1/staging/0'))
       or (select count(*) from public.file_permissions where file_id=f) <> 2
       or exists(select 1 from public.file_permissions where file_id=f and
           (granted_by<>alice or not (
               (user_id=alice and recipient_key_version='step55-alice-v1')
               or (user_id=bob and recipient_key_version='step55-bob-v1')))) then
        raise exception 'Unexpected child data; review manually, nothing deleted';
    end if;
    delete from public.files where id=f and owner_id=alice
        and metadata_envelope='{"step55_fixture":"trustbox-step55-v1"}'::jsonb;
    -- FK ON DELETE CASCADE removes only the children of this exact fixture.
end $$;
commit;
