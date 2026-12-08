import assert from 'node:assert/strict';
import test from 'node:test';
import { createEncryptedChunkPut } from '../../apps/web/features/upload/chunk-transport.ts';

const chunk = { index: 0, bytes: Uint8Array.from({length: 20}, (_, i) => i) };
const route = { index: 0, url: 'https://storage.example.test/staging/0?signature=opaque', headers: {'Content-Type':'application/octet-stream'} };
const defaults = { targets: [route], allowedStorageOrigins: ['https://storage.example.test'], expiresAt: 1000, now: () => 0, wait: async () => {} };
const signal = () => new AbortController().signal;
const response = status => new Response(null, { status });

test('retries identical ciphertext with signed headers and no auth, cookies, or redirects', async () => {
  const calls = [];
  const put = createEncryptedChunkPut({ ...defaults, expiresAt: 5000, fetcher: async (url, init) => {
    calls.push([url, init]);
    if (calls.length === 1) throw new TypeError('sensitive-url');
    return response(calls.length === 2 ? 503 : 204);
  } });
  await put(chunk, signal());
  assert.equal(calls.length, 3);
  for (const [url, init] of calls) {
    assert.equal(url, route.url);
    assert.equal(init.method, 'PUT');
    assert.equal(init.credentials, 'omit');
    assert.equal(init.redirect, 'error');
    assert.equal(init.referrerPolicy, 'no-referrer');
    assert.deepEqual(init.headers, {'Content-Type':'application/octet-stream'});
    assert.equal(init.body, calls[0][1].body);
    assert.deepEqual(init.body, chunk.bytes);
  }
});

test('rejects off-list URL, unsigned headers, wrong index and cleartext URL before network', () => {
  for (const target of [
    {...route, url:'https://other.example.test/file?token=x'},
    {...route, url:'http://storage.example.test/file?token=x'},
    {...route, url:'https://storage.example.test/file'},
    {...route, index:1},
    {...route, headers:{...route.headers, Authorization:'private'}},
  ]) assert.throws(() => createEncryptedChunkPut({...defaults,targets:[target]}), {code:'UPLOAD_TARGET_INVALID'});
});

test('expiration and permanent failure do not retry or expose a signed URL', async () => {
  let calls = 0;
  const put = createEncryptedChunkPut({...defaults, fetcher:async () => { calls++; return response(403); }});
  await assert.rejects(put(chunk,signal()), {code:'UPLOAD_PUT_REJECTED', message:'UPLOAD_PUT_REJECTED', status:403});
  assert.equal(calls,1);
  const expired = createEncryptedChunkPut({...defaults, now:()=>1000, fetcher:async () => { calls++; return response(204); }});
  await assert.rejects(expired(chunk,signal()), {code:'UPLOAD_URL_EXPIRED'});
  assert.equal(calls,1);
});

test('cancellation and near-expiry stop before the next attempt', async () => {
  const controller = new AbortController();
  let calls = 0;
  const put = createEncryptedChunkPut({...defaults, fetcher:async () => { calls++; return response(503); },
    wait:async () => controller.abort(),
  });
  await assert.rejects(put(chunk,controller.signal), {name:'AbortError'});
  const nearExpiry = createEncryptedChunkPut({...defaults, expiresAt:250, fetcher:async () => { calls++; return response(503); }});
  await assert.rejects(nearExpiry(chunk,signal()), {code:'UPLOAD_URL_EXPIRED'});
  assert.equal(calls,2);
});
