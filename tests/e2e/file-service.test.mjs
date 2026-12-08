import '../upload/register-types.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
const { FileService, keyFingerprint, safeFilename, checkedStorageUrl, allowedSupabaseUrl } = await import('../../apps/web/features/auth/file-service.ts');
const { MVP_MAX_PLAINTEXT_FILE_BYTES } = await import('../../packages/contracts/src/index.ts');

const rsa = { modulusLength: 3072, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-256' };
async function actor(id) {
  const encryption = await crypto.subtle.generateKey({ ...rsa, name: 'RSA-OAEP' }, true, ['encrypt', 'decrypt']);
  const signing = await crypto.subtle.generateKey({ ...rsa, name: 'RSA-PSS' }, true, ['sign', 'verify']);
  return { id, keys: { encryptionPrivateKey: encryption.privateKey, signingPrivateKey: signing.privateKey },
    keyring: { userId: id, keyVersion: 'v1', encryptionPublicKeyJwk: await crypto.subtle.exportKey('jwk', encryption.publicKey),
      signingPublicKeyJwk: await crypto.subtle.exportKey('jwk', signing.publicKey) } };
}
const [alice, bob] = await Promise.all([actor('00000000-0000-4000-8000-000000000001'),actor('00000000-0000-4000-8000-000000000002')]);
const fileId = '00000000-0000-4000-8000-000000000003';
const uploadId = '00000000-0000-4000-8000-000000000004';
const json = data => new Response(JSON.stringify(data), { status: 200, headers: { 'content-type': 'application/json' } });

test('two users upload, share after key confirmation, and verify download', async () => {
  const oldFetch = globalThis.fetch;
  const state = { objects: [], payload: null, bobFek: null };
  const storage = index => `https://storage.example/chunk/${index}?signature=synthetic`;
  globalThis.fetch = async (input, options = {}) => {
    const url = new URL(input); const token = options.headers?.Authorization;
    if (url.hostname === 'storage.example') {
      assert.equal(options.credentials, 'omit');
      assert.equal(options.redirect, 'error');
      const index = Number(url.pathname.split('/').at(-1));
      if (options.method === 'PUT') { state.objects[index] = new Uint8Array(options.body).slice(); return new Response('', { status: 200 }); }
      return new Response(state.objects[index]);
    }
    if (url.hostname === 'supabase.example') {
      assert.equal(token, 'Bearer alice');
      return json([{ user_id: bob.id, key_version: 'v1', encryption_public_key_jwk: bob.keyring.encryptionPublicKeyJwk }]);
    }
    const body = options.body ? JSON.parse(options.body) : undefined;
    if (url.pathname === '/v1/uploads') return json({ fileId, uploadId, expiresIn: 120,
      chunks: Array.from({ length: body.chunkCount }, (_, index) => ({ index, url: storage(index), headers: { 'Content-Type': 'application/octet-stream' } })) });
    if (url.pathname.endsWith('/complete')) { state.payload = body; return json({ fileId }); }
    if (url.pathname.endsWith('/permissions')) { state.bobFek = body.encryptedFek; return json({ permissionId: 'synthetic' }); }
    if (url.pathname.endsWith('/download')) return json({ ...state.payload, fileId, signerUserId: alice.id, signerKeyVersion: 'v1',
      signingPublicKeyJwk: alice.keyring.signingPublicKeyJwk, recipientKeyVersion: 'v1',
      encryptedFek: token === 'Bearer bob' ? state.bobFek : state.payload.encryptedFek,
      expiresIn: 120, chunks: state.objects.map((_, index) => ({ index, url: storage(index) })) });
    throw Error('Unexpected synthetic request');
  };
  const make = user => new FileService({ apiBase: 'https://api.example', supabaseUrl: 'https://supabase.example', supabaseKey: 'public-synthetic',
    storageOrigin: 'https://storage.example', token: user === alice ? 'alice' : 'bob', userId: user.id, keys: user.keys, keyring: user.keyring });
  try {
    const aliceService = make(alice), bobService = make(bob), signal = new AbortController().signal;
    await aliceService.upload(new File(['team secret'], '비밀.txt'), signal, () => {});
    assert.ok(!new TextDecoder().decode(state.objects[0]).includes('team secret'));
    await assert.rejects(aliceService.share(fileId, bob.id, 'wrong-fingerprint', signal));
    assert.equal(state.bobFek, null);
    await aliceService.share(fileId, bob.id, await keyFingerprint(bob.keyring.encryptionPublicKeyJwk), signal);
    await assert.rejects(bobService.download(fileId, alice.id, 'wrong-fingerprint', signal));
    const restored = await bobService.download(fileId, alice.id, await keyFingerprint(alice.keyring.signingPublicKeyJwk), signal);
    assert.equal(await restored.blob.text(), 'team secret');
    assert.equal(restored.filename, '비밀.txt');
    state.objects[0][0] ^= 1;
    await assert.rejects(bobService.download(fileId, alice.id, await keyFingerprint(alice.keyring.signingPublicKeyJwk), signal));
  } finally { globalThis.fetch = oldFetch; }
});

test('storage URLs and download names cannot escape their expected context', () => {
  assert.throws(() => checkedStorageUrl('https://other.example/a?secret=x', 'https://storage.example'));
  assert.throws(() => checkedStorageUrl('https://storage.example/a', 'https://storage.example'));
  assert.equal(safeFilename('../../secret.txt'), '.._.._secret.txt');
});

test('only a local page can use a loopback HTTP Supabase endpoint', () => {
  assert.equal(allowedSupabaseUrl('http://127.0.0.1:54321', 'http://localhost:3100'), true);
  assert.equal(allowedSupabaseUrl('http://localhost:54321', 'http://127.0.0.1:3100'), true);
  assert.equal(allowedSupabaseUrl('http://127.0.0.1:54321', 'https://app.example'), false);
  assert.equal(allowedSupabaseUrl('http://localhost.evil.example:54321', 'http://localhost:3100'), false);
  assert.equal(allowedSupabaseUrl('http://127.0.0.1:54321'), false);
  assert.equal(allowedSupabaseUrl('http://user:pass@127.0.0.1:54321', 'http://localhost:3100'), false);
  assert.equal(allowedSupabaseUrl('https://project.supabase.co', 'https://app.example'), true);
});

test('oversized upload is rejected before an upload session is requested', async () => {
  const service = new FileService({ apiBase: 'https://api.example', supabaseUrl: 'https://supabase.example', supabaseKey: 'public-synthetic',
    storageOrigin: 'https://storage.example', token: 'alice', userId: alice.id, keys: alice.keys, keyring: alice.keyring });
  const originalFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => { calls++; throw new Error('NETWORK_CALLED'); };
  try {
    await assert.rejects(service.upload({ size: MVP_MAX_PLAINTEXT_FILE_BYTES + 1 }, new AbortController().signal, () => {}), /FILE_TOO_LARGE/);
    assert.equal(calls, 0);
    await assert.rejects(service.upload({ size: MVP_MAX_PLAINTEXT_FILE_BYTES }, new AbortController().signal, () => {}), /NETWORK_CALLED/);
    assert.equal(calls, 1);
  } finally { globalThis.fetch = originalFetch; }
});

test('revocation uses authenticated DELETE and treats only 204 as success', async () => {
  const service = new FileService({ apiBase: 'https://api.example', supabaseUrl: 'https://supabase.example', supabaseKey: 'public-synthetic',
    storageOrigin: 'https://storage.example', token: 'alice', userId: alice.id, keys: alice.keys, keyring: alice.keyring });
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url, options) => {
      assert.equal(url.pathname, `/v1/files/${fileId}/permissions/${bob.id}`);
      assert.equal(options.method, 'DELETE');
      assert.equal(options.headers.Authorization, 'Bearer alice');
      return new Response(null, { status: 204 });
    };
    await service.revoke(fileId, bob.id, new AbortController().signal);
    globalThis.fetch = async () => new Response(null, { status: 404 });
    await assert.rejects(service.revoke(fileId, bob.id, new AbortController().signal), /API_REQUEST_FAILED/);
  } finally { globalThis.fetch = originalFetch; }
});

test('file pages request one extra row and advance the API offset', async () => {
  const service = new FileService({ apiBase: 'https://api.example', supabaseUrl: 'https://supabase.example', supabaseKey: 'public-synthetic',
    storageOrigin: 'https://storage.example', token: 'alice', userId: alice.id, keys: alice.keys, keyring: alice.keyring });
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async url => {
      assert.equal(url.searchParams.get('limit'), '51');
      const offset = Number(url.searchParams.get('offset'));
      return json({ files: Array.from({ length: offset === 0 ? 51 : 1 }, (_, i) => ({ fileId: String(offset + i) })) });
    };
    const first = await service.listPage(new AbortController().signal, 0);
    assert.equal(first.files.length, 50); assert.equal(first.hasNext, true);
    const second = await service.listPage(new AbortController().signal, 50);
    assert.equal(second.files[0].fileId, '50'); assert.equal(second.hasNext, false);
    await assert.rejects(service.listPage(new AbortController().signal, -1), /INVALID_PAGE_OFFSET/);
  } finally { globalThis.fetch = originalFetch; }
});

test('canceling an upload aborts the in-flight session request', async () => {
  const service = new FileService({ apiBase: 'https://api.example', supabaseUrl: 'https://supabase.example', supabaseKey: 'public-synthetic',
    storageOrigin: 'https://storage.example', token: 'alice', userId: alice.id, keys: alice.keys, keyring: alice.keyring });
  const originalFetch = globalThis.fetch;
  const controller = new AbortController();
  try {
    globalThis.fetch = async (_url, options) => new Promise((_resolve, reject) => {
      options.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')), { once: true });
    });
    const pending = service.upload(new File(['test'], 'test.txt'), controller.signal, () => {});
    controller.abort();
    await assert.rejects(pending, { name: 'AbortError' });
  } finally { globalThis.fetch = originalFetch; }
});
