// Real local PostgreSQL (WASM) execution. Auth claim functions emulate Supabase;
// this does not test hosted Auth, PostgREST, networking, or multi-connection locks.
import { PGlite } from '@electric-sql/pglite';
import { before, beforeEach, after, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve, dirname } from 'node:path';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const alice = '00000000-0000-4000-8000-000000000001';
const bob = '00000000-0000-4000-8000-000000000002';
const charlie = '00000000-0000-4000-8000-000000000003';
const bytes = (count, char='11') => '\\x' + char.repeat(count);
let db;

async function asRole(role, user, fn) {
  return db.transaction(async tx => {
    await tx.exec(`SET LOCAL ROLE ${role}`); // role is a test constant only
    await tx.query("SELECT set_config('request.jwt.claim.sub',$1,true), set_config('request.jwt.claim.role',$2,true)", [user ?? '',role]);
    return fn(tx);
  });
}
const asUser = (user, fn) => asRole('authenticated',user,fn);
const asServer = fn => asRole('service_role',null,fn);
async function createUpload() {
  const result = await asUser(alice, tx => tx.query('select public.create_upload(1,8388608,1) as result'));
  return result.rows[0].result;
}
function payload(session) {
  return {
    manifest: {fileId:session.fileId,plainSize:1,chunkSize:8388608,chunkCount:1},
    chunks:[{chunk_index:0,object_key:`sealed/${session.fileId}/00000000-0000-4000-8000-000000000004/0`,
      cipher_size:17,iv:bytes(12),cipher_sha256:bytes(32)}],
    manifest_bytes:bytes(1),manifest_sha256:bytes(32),signature:bytes(384),
    metadata_envelope:{iv:'synthetic',ciphertext:'synthetic'},signer_key_version:'v1',
    encrypted_fek:bytes(384),recipient_key_version:'v1'
  };
}
async function finalize(session, value=payload(session), fingerprint='a'.repeat(64)) {
  return asServer(tx => tx.query('select public.finalize_verified_upload($1,$2,$3,$4::jsonb) as result',
    [session.uploadId,alice,fingerprint,JSON.stringify(value)]));
}
async function grant(session) {
  return asUser(alice,tx => tx.query('select public.grant_file_permission($1,$2,$3::text::bytea,$4)',
    [session.fileId,bob,bytes(384),'v1']));
}
async function expectState(action, code) {
  await assert.rejects(action, error => error.code === code);
}

describe('isolated PostgreSQL migrations and RLS', {concurrency:false}, () => {
  before(async () => {
    db = new PGlite();
    await db.exec(`
      CREATE ROLE anon NOLOGIN; CREATE ROLE authenticated NOLOGIN;
      CREATE ROLE service_role NOLOGIN BYPASSRLS;
      CREATE SCHEMA auth;
      CREATE TABLE auth.users(id uuid PRIMARY KEY);
      CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS
      $$ SELECT nullif(current_setting('request.jwt.claim.sub',true),'')::uuid $$;
      CREATE FUNCTION auth.role() RETURNS text LANGUAGE sql STABLE AS
      $$ SELECT nullif(current_setting('request.jwt.claim.role',true),'') $$;
      GRANT USAGE ON SCHEMA auth, public TO anon, authenticated, service_role;
    `);
    for (const name of ['202611220001_create_user_keyrings.sql',
      '202611250001_create_share_storage_schema.sql','202611250002_add_share_permission_rls.sql',
      '202611300001_add_share_upload_api.sql','202611300002_add_share_upload_cleanup.sql',
      '20261205121926_require_one_chunk_for_empty_files.sql',
      '20261206040221_limit_upload_rpc_size.sql',
      '20261208072744_add_file_trust_pins.sql']) {
      await db.exec(await readFile(resolve(root,'supabase/migrations',name),'utf8'));
    }
  });
  beforeEach(async () => {
    await db.exec('TRUNCATE public.files, public.user_keyrings, auth.users CASCADE');
    for (const user of [alice,bob,charlie]) {
      await db.query('INSERT INTO auth.users VALUES ($1)',[user]);
      await db.query(`INSERT INTO public.user_keyrings(user_id,encryption_public_key_jwk,
        signing_public_key_jwk,encrypted_private_key_bundle,key_version)
        VALUES($1,'{}','{}','{"iv":"one","ciphertext":"one","kdf":{"salt":"one"}}','v1')`,[user]);
    }
  });
  after(async () => { if (db) await db.close(); });

  test('all migrations applied and RLS enabled',async () => {
    const result=await db.query("SELECT relrowsecurity FROM pg_class WHERE oid='public.files'::regclass");
    assert.equal(result.rows[0].relrowsecurity,true);
  });
  test('empty files create one chunk and zero chunks are rejected',async () => {
    const result=await asUser(alice,tx=>tx.query('select public.create_upload(0,8388608,1) as result'));
    const upload=result.rows[0].result;
    const chunks=await asUser(alice,tx=>tx.query('select chunk_index from public.upload_chunks where upload_id=$1',[upload.uploadId]));
    assert.deepEqual(chunks.rows.map(c=>c.chunk_index),[0]);
    await expectState(()=>asUser(alice,tx=>tx.query('select public.create_upload(0,8388608,0)')),'22023');
  });
  test('direct upload RPC enforces the 64 MiB MVP limit',async () => {
    const maximum=await asUser(alice,tx=>tx.query('select public.create_upload(67108864,8388608,8) as result'));
    const chunks=await asUser(alice,tx=>tx.query('select chunk_index from public.upload_chunks where upload_id=$1',[maximum.rows[0].result.uploadId]));
    assert.equal(chunks.rows.length,8);
    await expectState(()=>asUser(alice,tx=>tx.query('select public.create_upload(67108865,8388608,9)')),'22023');
    await expectState(()=>asUser(alice,tx=>tx.query('select public.create_upload(83886080000,8388608,10000)')),'22023');
    const files=await asUser(alice,tx=>tx.query('select id from public.files'));
    assert.equal(files.rows.length,1);
  });
  test('duplicate initial keyring insert cannot replace existing key material', async () => {
    await expectState(() => asUser(alice, tx => tx.query(`INSERT INTO public.user_keyrings
      (user_id,encryption_public_key_jwk,signing_public_key_jwk,encrypted_private_key_bundle,key_version)
      VALUES ($1,'{"n":"new"}','{"n":"new"}','{"ciphertext":"new"}','v1')`, [alice])), '23505');
    const rows = await asUser(alice, tx => tx.query('SELECT encrypted_private_key_bundle FROM public.user_keyrings'));
    assert.equal(rows.rows[0].encrypted_private_key_bundle.ciphertext, 'one');
  });
  test('owner can create, others cannot read uploading file/session',async () => {
    const s=await createUpload();
    assert.equal((await asUser(alice,tx=>tx.query('select * from public.files'))).rows.length,1);
    assert.equal((await asUser(bob,tx=>tx.query('select * from public.files'))).rows.length,0);
    assert.equal((await asUser(bob,tx=>tx.query('select * from public.upload_sessions'))).rows.length,0);
    assert.equal((await asUser(alice,tx=>tx.query('select * from public.upload_chunks'))).rows[0].staging_object_key,`staging/${s.uploadId}/0`);
  });
  test('anonymous create is denied',async () => {
    await expectState(()=>asRole('anon',null,tx=>tx.query('select public.create_upload(1,8388608,1)')),'42501');
  });
  test('direct file writes are denied',async () => {
    await expectState(()=>asUser(alice,tx=>tx.query("insert into public.files(owner_id,plain_size,chunk_count) values($1,1,1)",[alice])),'42501');
  });
  test('user cannot invoke privileged finalization',async () => {
    const s=await createUpload();
    await expectState(()=>asUser(alice,tx=>tx.query('select public.finalize_verified_upload($1,$2,$3,$4::jsonb)',
      [s.uploadId,alice,'a'.repeat(64),JSON.stringify(payload(s))])),'42501');
  });
  test('service finalize commits chunks, owner envelope and states together',async () => {
    const s=await createUpload(); await finalize(s);
    assert.equal((await asUser(alice,tx=>tx.query('select status from public.files'))).rows[0].status,'ready');
    assert.equal((await db.query('select status from public.upload_sessions')).rows[0].status,'completed');
    assert.equal((await asUser(alice,tx=>tx.query('select * from public.file_permissions'))).rows.length,1);
  });
  test('identical completion is idempotent and conflicting completion fails',async () => {
    const s=await createUpload(); await finalize(s); await finalize(s);
    await expectState(()=>finalize(s,payload(s),'b'.repeat(64)),'23505');
    assert.equal((await db.query('select * from public.file_chunks')).rows.length,1);
  });
  test('wrong owner cannot finalize even with server capability',async () => {
    const s=await createUpload();
    await expectState(()=>asServer(tx=>tx.query('select public.finalize_verified_upload($1,$2,$3,$4::jsonb)',
      [s.uploadId,bob,'a'.repeat(64),JSON.stringify(payload(s))])),'42501');
  });
  test('expiry prevents finalization',async () => {
    const s=await createUpload();
    await db.query("update public.upload_sessions set created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' where id=$1",[s.uploadId]);
    await expectState(()=>finalize(s),'23505');
  });
  test('invalid chunk rolls back entire completion',async () => {
    const s=await createUpload(), p=payload(s); p.chunks[0].iv=bytes(1);
    await expectState(()=>finalize(s,p),'23514');
    assert.equal((await db.query('select * from public.file_chunks')).rows.length,0);
    assert.equal((await db.query('select status from public.files')).rows[0].status,'uploading');
  });
  test('Alice grants Bob; Charlie is denied; owner cannot read Bob FEK',async () => {
    const s=await createUpload(); await finalize(s); await grant(s);
    assert.equal((await asUser(bob,tx=>tx.query('select * from public.files'))).rows.length,1);
    assert.equal((await asUser(charlie,tx=>tx.query('select * from public.files'))).rows.length,0);
    const envelopes=await asUser(alice,tx=>tx.query('select * from public.file_permissions'));
    assert.equal(envelopes.rows.length,1); assert.equal(envelopes.rows[0].user_id,alice);
  });
  test('Bob cannot grant or revoke another permission',async () => {
    const s=await createUpload(); await finalize(s); await grant(s);
    await expectState(()=>asUser(bob,tx=>tx.query('select public.revoke_file_permission($1,$2)',[s.fileId,alice])),'42501');
    await expectState(()=>asUser(bob,tx=>tx.query('select public.grant_file_permission($1,$2,$3::text::bytea,$4)',[s.fileId,charlie,bytes(384),'v1'])),'42501');
  });
  test('revocation removes Bob visibility and repeated revoke is safe',async () => {
    const s=await createUpload(); await finalize(s); await grant(s);
    for (let i=0;i<2;i++) await asUser(alice,tx=>tx.query('select public.revoke_file_permission($1,$2)',[s.fileId,bob]));
    for (const table of ['files','file_chunks','file_permissions']) {
      assert.equal((await asUser(bob,tx=>tx.query(`select * from public.${table}`))).rows.length,0);
    }
  });
  test('trust pins are private, tied to an active share, and removed on revoke',async () => {
    const s=await createUpload(); await finalize(s); await grant(s);
    const row=(await asUser(bob,tx=>tx.query('select id,granted_at::text as granted_at from public.file_permissions where file_id=$1',[s.fileId]))).rows[0];
    const fp='a'.repeat(43)+'=', sig='a'.repeat(512);
    const insert=(account,peer,purpose)=>asUser(account,tx=>tx.query(`insert into public.file_trust_pins
      (account_id,permission_id,granted_at,file_id,peer_id,purpose,fingerprint,signing_key_version,signature)
      values($1,$2,$3,$4,$5,$6,$7,'v1',$8)`,[account,row.id,row.granted_at,s.fileId,peer,purpose,fp,sig]));
    await insert(alice,bob,'recipient_encryption');
    await insert(bob,alice,'sender_signing');
    assert.equal((await asUser(alice,tx=>tx.query('select * from public.file_trust_pins'))).rows.length,1);
    assert.equal((await asUser(bob,tx=>tx.query('select * from public.file_trust_pins'))).rows.length,1);
    assert.equal((await asUser(charlie,tx=>tx.query('select * from public.file_trust_pins'))).rows.length,0);
    await expectState(()=>insert(charlie,alice,'sender_signing'),'42501');
    await expectState(()=>insert(bob,charlie,'sender_signing'),'42501');
    await expectState(()=>asUser(alice,tx=>tx.query('truncate public.file_trust_pins')),'42501');
    await asUser(alice,tx=>tx.query('select public.revoke_file_permission($1,$2)',[s.fileId,bob]));
    assert.equal((await db.query('select * from public.file_trust_pins')).rows.length,0);
    await expectState(()=>insert(bob,alice,'sender_signing'),'42501');
    await grant(s);
    assert.equal((await asUser(alice,tx=>tx.query('select * from public.file_trust_pins'))).rows.length,0);
    await expectState(()=>insert(bob,alice,'sender_signing'),'42501');
  });
  test('revoking one file does not erase another file confirmation',async () => {
    const a=await createUpload(); await finalize(a); await grant(a);
    const b=await createUpload(); await finalize(b); await grant(b);
    for (const file of [a.fileId,b.fileId]) {
      const row=(await asUser(bob,tx=>tx.query('select id,granted_at::text as granted_at from public.file_permissions where file_id=$1',[file]))).rows[0];
      await asUser(alice,tx=>tx.query(`insert into public.file_trust_pins
        (account_id,permission_id,granted_at,file_id,peer_id,purpose,fingerprint,signing_key_version,signature)
        values($1,$2,$3,$4,$5,'recipient_encryption',$6,'v1',$7)`,[alice,row.id,row.granted_at,file,bob,'a'.repeat(43)+'=','a'.repeat(512)]));
    }
    await asUser(alice,tx=>tx.query('select public.revoke_file_permission($1,$2)',[a.fileId,bob]));
    assert.deepEqual((await asUser(alice,tx=>tx.query('select file_id from public.file_trust_pins'))).rows.map(r=>r.file_id),[b.fileId]);
  });
  test('duplicate active share conflicts, revoked share can be restored',async () => {
    const s=await createUpload(); await finalize(s); await grant(s);
    await expectState(()=>grant(s),'23505');
    await asUser(alice,tx=>tx.query('select public.revoke_file_permission($1,$2)',[s.fileId,bob]));
    await grant(s);
    assert.equal((await asUser(bob,tx=>tx.query('select * from public.files'))).rows.length,1);
  });
  test('recipient key version mismatch is denied',async () => {
    const s=await createUpload(); await finalize(s);
    await expectState(()=>asUser(alice,tx=>tx.query('select public.grant_file_permission($1,$2,$3::text::bytea,$4)',[s.fileId,bob,bytes(384),'wrong'])),'23505');
  });
  test('own keyring only; recipient RPC returns public key only',async () => {
    assert.equal((await asUser(alice,tx=>tx.query('select * from public.user_keyrings'))).rows.length,1);
    const row=(await asUser(alice,tx=>tx.query('select * from public.get_recipient_public_key($1)',[bob]))).rows[0];
    assert.deepEqual(Object.keys(row).sort(),['encryption_public_key_jwk','key_version','user_id']);
  });
  test('key replacement and encrypted bundle nonce reuse are denied',async () => {
    await expectState(()=>asUser(alice,tx=>tx.query("update public.user_keyrings set key_version='v2' where user_id=$1",[alice])),'23505');
    await expectState(()=>asUser(alice,tx=>tx.query(`update public.user_keyrings set encrypted_private_key_bundle=
      '{"iv":"one","ciphertext":"two","kdf":{"salt":"one"}}' where user_id=$1`,[alice])),'23505');
  });

  test('cleanup capability is denied to ordinary users',async () => {
    const s=await createUpload();
    await expectState(()=>asUser(alice,tx=>tx.query('select public.claim_upload_cleanup($1,true)',[s.uploadId])),'42501');
    await expectState(()=>asUser(alice,tx=>tx.query('select * from public.list_upload_cleanup_candidates()')),'42501');
  });
  test('active uploads cannot be claimed for cleanup',async () => {
    const s=await createUpload();
    const result=await asServer(tx=>tx.query('select public.claim_upload_cleanup($1,true) as plan',[s.uploadId]));
    assert.equal(result.rows[0].plan,null);
    assert.equal((await db.query('select status from public.upload_sessions')).rows[0].status,'open');
  });
  test('dry-run does not expire a session; apply expires before later finalize',async () => {
    const s=await createUpload();
    await db.query("update public.upload_sessions set created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' where id=$1",[s.uploadId]);
    const dry=await asServer(tx=>tx.query('select public.claim_upload_cleanup($1,false) as plan',[s.uploadId]));
    assert.equal(dry.rows[0].plan.stagingPrefix,`staging/${s.uploadId}/`);
    assert.equal((await db.query('select status from public.upload_sessions')).rows[0].status,'open');
    await asServer(tx=>tx.query('select public.claim_upload_cleanup($1,true)',[s.uploadId]));
    assert.equal((await db.query('select status from public.upload_sessions')).rows[0].status,'expired');
    assert.equal((await db.query('select status from public.files')).rows[0].status,'failed');
    await expectState(()=>finalize(s),'23505');
  });
  test('completed upload cleanup waits for PUT expiry and retains committed keys',async () => {
    const s=await createUpload(); await finalize(s);
    const early=await asServer(tx=>tx.query('select public.claim_upload_cleanup($1,true) as plan',[s.uploadId]));
    assert.equal(early.rows[0].plan,null);
    await db.query("update public.upload_sessions set created_at=now()-interval '1 hour',completed_at=now()-interval '6 minutes' where id=$1",[s.uploadId]);
    const plan=(await asServer(tx=>tx.query('select public.claim_upload_cleanup($1,true) as plan',[s.uploadId]))).rows[0].plan;
    assert.deepEqual(plan.keepKeys,[payload(s).chunks[0].object_key]);
    assert.equal((await db.query('select status from public.files')).rows[0].status,'ready');
    await finalize(s); // cleanup cannot break an idempotent completion retry
  });
  test('cleanup candidates paginate and require bounded page size',async () => {
    const a=await createUpload(),b=await createUpload();
    await db.exec("update public.upload_sessions set created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour'");
    const first=(await asServer(tx=>tx.query('select * from public.list_upload_cleanup_candidates(null,1)'))).rows;
    const second=(await asServer(tx=>tx.query('select * from public.list_upload_cleanup_candidates($1,1)',[first[0].upload_id]))).rows;
    assert.equal(new Set([first[0].upload_id,second[0].upload_id]).size,2);
    await expectState(()=>asServer(tx=>tx.query('select * from public.list_upload_cleanup_candidates(null,1001)')),'22023');
  });
});
