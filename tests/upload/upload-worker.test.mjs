import './register-types.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { Worker } from 'node:worker_threads';
import { encryptWithWorker } from '../../apps/web/features/upload/worker-client.ts';
import { canonicalBytes, chunkAad, DEFAULT_CHUNK_SIZE_BYTES } from '../../packages/crypto/file-encrypt/src/index.ts';
import { createEncryptedChunkPut } from '../../apps/web/features/upload/chunk-transport.ts';
import { verifyDownload } from '../../packages/crypto/file-verify/src/index.ts';

const workerUrl = new URL('./node-worker-fixture.mjs', import.meta.url);
const b64 = value => Buffer.from(value, 'base64');
const rsa = (name, usage) => crypto.subtle.generateKey({
  name, modulusLength: 3072, publicExponent: Uint8Array.of(1,0,1), hash: 'SHA-256',
}, false, usage);
const [signing, wrapping] = await Promise.all([rsa('RSA-PSS', ['sign','verify']), rsa('RSA-OAEP', ['encrypt','decrypt'])]);
const base = {
  fileId: '12345678-1234-4234-8234-123456789abc', signingKeyId: 'v1', signingKey: signing.privateKey,
  ownerPublicKey: await crypto.subtle.exportKey('jwk', wrapping.publicKey),
};
function adaptWorker(events = []) {
  const worker = new Worker(workerUrl);
  const adapter = {
    onmessage: null, onerror: null, onmessageerror: null,
    postMessage: data => worker.postMessage(data),
    terminate: () => { events.push('terminated'); return worker.terminate(); },
  };
  worker.on('message', data => {
    events.push(data.kind === 'chunk' ? 'chunk:' + data.index : data.kind);
    adapter.onmessage?.({ data });
  });
  worker.on('error', () => adapter.onerror?.());
  worker.on('messageerror', () => adapter.onmessageerror?.());
  return adapter;
}

test('worker transfers chunks sequentially, wraps FEK and signs the existing manifest format', {timeout: 10000}, async () => {
  const events = [], saved = [], progress = [];
  const file = new Blob([new Uint8Array(DEFAULT_CHUNK_SIZE_BYTES), Uint8Array.of(8, 9)]);
  const result = await encryptWithWorker({
    ...base, file,
    async putChunk(chunk) {
      events.push('put:' + chunk.index);
      await new Promise(resolve => setTimeout(resolve, 20));
      events.push('uploaded:' + chunk.index);
      saved.push(chunk);
    },
    onProgress: (done, total) => progress.push([done, total]),
  }, () => adaptWorker(events));
  assert.ok(events.indexOf('uploaded:0') < events.indexOf('chunk:1'));
  assert.equal(events.at(-1), 'terminated');
  assert.deepEqual(progress, [[DEFAULT_CHUNK_SIZE_BYTES, file.size], [file.size, file.size]]);
  assert.equal(result.manifest.chunkCount, 2);
  const digest = await crypto.subtle.digest('SHA-256', canonicalBytes(result.manifest));
  assert.equal(await crypto.subtle.verify({name:'RSA-PSS',saltLength:32}, signing.publicKey, b64(result.signature), digest), true);
  const raw = await crypto.subtle.decrypt('RSA-OAEP', wrapping.privateKey, b64(result.encryptedFek));
  assert.equal(raw.byteLength, 32);
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  const tail = await crypto.subtle.decrypt({
    name:'AES-GCM', iv:b64(saved[1].entry.iv), additionalData:chunkAad(base.fileId,1,2),
  }, key, saved[1].bytes);
  assert.deepEqual([...new Uint8Array(tail)], [8, 9]);
});

test('cancellation during a PUT aborts the transport and terminates the worker', {timeout: 10000}, async () => {
  const events = [];
  const abort = new AbortController();
  await assert.rejects(encryptWithWorker({
    ...base, file:new Blob(['cancel']), signal:abort.signal,
    async putChunk(_chunk, signal) {
      signal.addEventListener('abort', () => events.push('put-aborted'), {once:true});
      abort.abort();
    },
  }, () => adaptWorker(events)), {name:'AbortError'});
  assert.ok(events.includes('put-aborted'));
  assert.equal(events.at(-1), 'terminated');
  assert.ok(!events.includes('done'));
});

test('rejects bad keys and transport failures without relaying sensitive error strings', {timeout: 10000}, async () => {
  const fail = async () => { throw new Error('do not expose transport details'); };
  await assert.rejects(encryptWithWorker({
    ...base, ownerPublicKey:{}, file:new Blob(['x']), putChunk:fail,
  }, adaptWorker), {message:'UPLOAD_ENCRYPTION_FAILED'});
  await assert.rejects(encryptWithWorker({
    ...base, file:new Blob(['x']), putChunk:fail,
  }, adaptWorker), {message:'UPLOAD_CHUNK_FAILED'});
});

test('worker output survives retried transport and trusted download verification', {timeout: 20000}, async () => {
  for (const size of [0, DEFAULT_CHUNK_SIZE_BYTES + 1]) {
    const source = new Uint8Array(size);
    if (size) { source[0] = 12; source[size - 1] = 34; }
    const objects = [];
    const count = Math.max(1, Math.ceil(size / DEFAULT_CHUNK_SIZE_BYTES));
    let firstAttempt = true;
    const targets = Array.from({length: count}, (_, index) => ({
      index, url: `https://storage.example.test/${index}?signature=test`,
      headers: {'Content-Type':'application/octet-stream'},
    }));
    const putChunk = createEncryptedChunkPut({
      targets, allowedStorageOrigins: ['https://storage.example.test'],
      expiresAt: 10000, now: () => 0, wait: async () => {},
      fetcher: async (url, init) => {
        if (firstAttempt) { firstAttempt = false; return new Response(null, {status:503}); }
        const index = Number(new URL(url).pathname.slice(1));
        objects[index] = new Uint8Array(init.body).slice().buffer;
        return new Response(null, {status:204});
      },
    });
    const {manifest, signature, encryptedFek} = await encryptWithWorker({
      ...base, file: new Blob([source]), putChunk,
    }, adaptWorker);
    const options = {
      descriptor: {fileId: base.fileId, manifest, signature, permission: {
        fileId: base.fileId, recipientUserId: 'owner', recipientKeyVersion: 'v1', encryptedFek,
      }},
      trustedSigner: {userId:'alice', signingKeyId:'v1', publicKey:signing.publicKey},
      unwrapFek: async permission => {
        const raw = await crypto.subtle.decrypt('RSA-OAEP', wrapping.privateKey, b64(permission.encryptedFek));
        try { return await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']); }
        finally { new Uint8Array(raw).fill(0); }
      },
      fetchChunk: async index => objects[index],
    };
    const {blob} = await verifyDownload(options);
    assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), source);
    new Uint8Array(objects[0])[0] ^= 1;
    await assert.rejects(verifyDownload(options), {code:'CHUNK_HASH_MISMATCH'});
  }
});
