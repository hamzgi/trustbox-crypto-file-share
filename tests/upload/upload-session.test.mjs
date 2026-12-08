import './register-types.mjs';
import assert from 'node:assert/strict';
import test from 'node:test';
const { runEncryptedUpload } = await import('../../apps/web/features/upload/upload-session.ts');

function setup() {
  const calls = [];
  const signal = new AbortController();
  const file = new File([new Uint8Array([1,2,3])], 'private-name.txt');
  const target = { index: 0, url:'https://storage.example.test/u?signature=example', headers:{'Content-Type':'application/octet-stream'} };
  const keys = { keyVersion:'v1', signingPrivateKey: {}, encryptionPublicKeyJwk:{} };
  const integration = {
    allowedStorageOrigins:['https://storage.example.test'],
    getOwnerKeys: async () => {calls.push('keys');return keys;},
    begin: async args => {
      calls.push('begin');
      assert.deepEqual(args,{plainSize:3,chunkSize:8388608,chunkCount:1});
      return {fileId:'file',uploadId:'upload',expiresIn:20,chunks:[target]};
    },
    complete: async args => {
      calls.push('complete');
      assert.deepEqual(Object.keys(args).sort(), ['encryptedFek','manifest','recipientKeyVersion','signature','uploadId']);
      assert.equal(args.recipientKeyVersion,'v1');
      return {fileId:'file'};
    },
  };
  const testing = {
    now: () => 10,
    fetcher: async (_url, {body, credentials}) => {
      calls.push('put');
      assert.equal(body.byteLength,19);
      assert.equal(credentials,'omit');
      return new Response(null,{status:204});
    },
    encrypt: async o => {
      calls.push('encrypt');
      assert.equal(o.file,file);
      await o.putChunk({index:0,bytes:new Uint8Array(19),entry:{index:0}},o.signal);
      return {manifest:{fileId:o.fileId,chunkCount:1},encryptedFek:'wrapped',signature:'signed'};
    },
  };
  return {calls,signal,file,integration,testing};
}

test('passes only size to session setup and completes only after ciphertext PUT', async () => {
  const {calls,signal,file,integration,testing} = setup();
  await runEncryptedUpload({file,integration,signal:signal.signal,onPhase: phase=>calls.push(phase)},testing);
  assert.deepEqual(calls,['preparing','keys','begin','uploading','encrypt','put','finalizing','complete']);
});

test('failed PUT and cancellation do not finalize or retry the upload session', async () => {
  const a=setup();
  a.testing.fetcher=async () => new Response(null,{status:403});
  await assert.rejects(runEncryptedUpload({...a,signal:a.signal.signal},a.testing), {code:'UPLOAD_PUT_REJECTED'});
  assert.deepEqual(a.calls,['keys','begin','encrypt']);
  const b=setup();
  b.integration.begin=async () => { b.signal.abort(); return {}; };
  await assert.rejects(runEncryptedUpload({...b,signal:b.signal.signal},b.testing), {name:'AbortError'});
  assert.deepEqual(b.calls,['keys']);
});
