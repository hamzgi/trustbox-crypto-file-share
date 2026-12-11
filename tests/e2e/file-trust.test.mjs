import '../upload/register-types.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
const { FileTrustService } = await import('../../apps/web/features/auth/file-trust.ts');
const [owner, other] = await Promise.all([1,2].map(() => crypto.subtle.generateKey(
  { name:'RSA-PSS', modulusLength:3072, publicExponent:Uint8Array.of(1,0,1), hash:'SHA-256' }, true, ['sign','verify'])));
const publicJwk=await crypto.subtle.exportKey('jwk',owner.publicKey);
const fakeKeys={signingPrivateKey:owner.privateKey,encryptionPrivateKey:owner.privateKey};
const account='00000000-0000-4000-8000-000000000001',peer='00000000-0000-4000-8000-000000000002';
const file='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', permission='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const grant={id:permission,user_id:peer,granted_at:'2026-12-08T07:00:00.123456+00:00',revoked_at:null};
const originalFetch=globalThis.fetch; const rows=[]; let active=true;
const config={userId:account,token:'test',supabaseUrl:'https://example.invalid',supabaseKey:'test',keys:fakeKeys,
  keyring:{userId:account,keyVersion:'v1',signingPublicKeyJwk:publicJwk}};
const fp=Buffer.alloc(32,7).toString('base64');
globalThis.fetch=async (input,options={})=>{
  const u=new URL(input);
  if(u.pathname.endsWith('/rpc/list_file_permissions')) return Response.json(active?[grant]:[]);
  if(u.pathname.endsWith('/file_permissions')) return Response.json(active?[grant]:[]);
  if(u.pathname.endsWith('/file_trust_pins') && options.method==='GET') return Response.json(rows);
  if(u.pathname.endsWith('/file_trust_pins') && options.method==='POST') { rows.splice(0,rows.length,JSON.parse(options.body)); return new Response(null,{status:201}); }
  throw Error('unexpected request');
};
test('saved confirmation survives a new service instance but altered pins fail closed',async()=>{
  const first=new FileTrustService(config), signal=new AbortController().signal;
  await first.remember(file,true,peer,fp,signal);
  const second=new FileTrustService(config);
  assert.deepEqual(await second.read(file,true,account,signal),[{peerId:peer,fingerprint:fp,purpose:'recipient_encryption'}]);
  rows[0].fingerprint=Buffer.alloc(32,8).toString('base64');
  assert.deepEqual(await second.read(file,true,account,signal),[]);
  rows[0].fingerprint=fp; rows[0].peer_id=account;
  assert.deepEqual(await second.read(file,true,account,signal),[]);
  rows[0].peer_id=peer; active=false;
  assert.deepEqual(await second.read(file,true,account,signal),[]);
  active=true; grant.granted_at='2026-12-08T08:00:00.000000+00:00';
  assert.deepEqual(await second.read(file,true,account,signal),[]);
});
test('the user-held private key must match the public key used for pin verification',async()=>{
  const wrong={...config,keys:{...fakeKeys,signingPrivateKey:other.privateKey}};
  await assert.rejects(new FileTrustService(wrong).read(file,true,account,new AbortController().signal),/TRUST_KEY_MISMATCH/);
});
test('the recipient can restore the independently confirmed sender after changing device',async()=>{
  rows.splice(0); active=true;
  const pub=await crypto.subtle.exportKey('jwk',other.publicKey);
  const receiver={...config,userId:peer,keys:{...fakeKeys,signingPrivateKey:other.privateKey},
    keyring:{...config.keyring,userId:peer,signingPublicKeyJwk:pub}};
  const signal=new AbortController().signal;
  await new FileTrustService(receiver).remember(file,false,account,fp,signal);
  assert.deepEqual(await new FileTrustService(receiver).read(file,false,account,signal),
    [{peerId:account,fingerprint:fp,purpose:'sender_signing'}]);
  rows[0].signature='a'.repeat(512);
  assert.deepEqual(await new FileTrustService(receiver).read(file,false,account,signal),[]);
});
process.on('exit',()=>{globalThis.fetch=originalFetch});
