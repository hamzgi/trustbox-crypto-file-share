-- STEP 5.5: MANUAL SQL Editor execution only, development project only.
-- Not a migration. Synthetic bytes are NOT valid encrypted files or RSA envelopes.
-- Replace the three UUID placeholders below with dedicated Auth test user UUIDs.
-- Never paste passwords/JWTs here. Existing IDs cause failure; no upsert/delete.
begin;
do $$
declare
    alice uuid := '00000000-0000-4000-8000-000000000001';
    bob uuid := '00000000-0000-4000-8000-000000000002';
    charlie uuid := '00000000-0000-4000-8000-000000000003';
    alice_version text;
    bob_version text;
    f constant uuid := '55b05500-0000-4000-8000-000000000001';
    u constant uuid := '55b05500-0000-4000-8000-000000000002';
begin
    if alice = bob or alice = charlie or bob = charlie
       or (select count(*) from auth.users where id in (alice,bob,charlie)) <> 3 then
        raise exception 'Three distinct existing Auth test accounts required';
    end if;
    select key_version into alice_version from public.user_keyrings where user_id = alice;
    select key_version into bob_version from public.user_keyrings where user_id = bob;
    if alice_version is null or bob_version is null then
        raise exception 'Register dedicated Alice/Bob keyrings before seeding';
    end if;
    insert into public.files
        (id,owner_id,status,plain_size,chunk_count,metadata_envelope,manifest,
         manifest_bytes,manifest_sha256,signature,signer_user_id,signer_key_version,completed_at)
    values (f,alice,'ready',1,1,'{"step55_fixture":"trustbox-step55-v1"}',
            '{"synthetic":true}',decode('01','hex'),decode(repeat('33',32),'hex'),
            decode(repeat('44',384),'hex'),alice,alice_version,now());
    insert into public.file_chunks(file_id,chunk_index,object_key,cipher_size,iv,cipher_sha256)
    values(f,0,'trustbox-step55-v1/final/0',1,decode(repeat('55',12),'hex'),decode(repeat('66',32),'hex'));
    insert into public.file_permissions(file_id,user_id,encrypted_fek,recipient_key_version,granted_by)
    values(f,alice,decode(repeat('11',384),'hex'),alice_version,alice),
          (f,bob,decode(repeat('22',384),'hex'),bob_version,alice);
    -- A synthetic open session linked to this file is solely for RLS coverage.
    -- Cross-table completion consistency is not implemented until later steps.
    insert into public.upload_sessions(id,file_id,owner_id,expires_at)
    values(u,f,alice,now()+interval '1 day');
    insert into public.upload_chunks(upload_id,chunk_index,staging_object_key)
    values(u,0,'trustbox-step55-v1/staging/0');
end $$;
commit;
