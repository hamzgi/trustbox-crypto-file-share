import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encryptFile, canonicalJson, canonicalBytes, chunkAad, DEFAULT_CHUNK_SIZE_BYTES as SIZE } from '../../packages/crypto/file-encrypt/src/index.ts';
const keys = await crypto.subtle.generateKey({ name: 'RSA-PSS', modulusLength: 3072, publicExponent: new Uint8Array([1,0,1]), hash: 'SHA-256' }, true, ['sign','verify']);
const decode = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
test('canonical encoding and AAD fixed vectors', () => {
  assert.equal(canonicalJson({ z: 1, a: [true, null, '한글'] }), '{"a":[true,null,"한글"],"z":1}');
  assert.equal(new TextDecoder().decode(chunkAad('file-1', 0, 0)), '["trustbox:file-chunk",1,"file-1",0,0]');
  for (const value of [NaN, undefined, '\ud800', [,1], new Date()]) assert.throws(() => canonicalJson(value));
});
for (const size of [0, SIZE - 1, SIZE, SIZE + 1, SIZE * 2 + 17]) {
  test(`roundtrip, hashes, signature, IV uniqueness: ${size} bytes`, async () => {
    const original = new Uint8Array(size).map((_, i) => i % 251);
    let aes;
    const chunks = [];
    const progress = [];
    const result = await encryptFile({
      file: new Blob([original]), fileId: '12345678-1234-4234-8234-123456789abc', signingKeyId: 'v1', signingKey: keys.privateKey,
      wrapFek: async key => {
        aes = await crypto.subtle.importKey('raw', await crypto.subtle.exportKey('raw', key), 'AES-GCM', false, ['decrypt']);
        return 'test-wrapped-placeholder';
      },
      onChunk: async chunk => { chunks.push(chunk); }, onProgress: done => progress.push(done),
    });
    assert.equal(chunks.length, Math.max(1, Math.ceil(size / SIZE)));
    assert.equal(new Set(chunks.map(c => c.entry.iv)).size, chunks.length);
    const digest = await crypto.subtle.digest('SHA-256', canonicalBytes(result.manifest));
    assert.equal(await crypto.subtle.verify({ name: 'RSA-PSS', saltLength: 32 }, keys.publicKey, decode(result.signature), digest), true);
    for (const { index, bytes, entry } of chunks) {
      const expected = original.slice(index * SIZE, (index + 1) * SIZE);
      assert.equal(bytes.length, expected.length + 16);
      assert.equal(decode(entry.iv).length, 12);
      assert.deepEqual(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), decode(entry.cipherSha256));
      const params = { name: 'AES-GCM', iv: decode(entry.iv), tagLength: 128, additionalData: chunkAad(result.manifest.fileId, index, expected.length) };
      assert.deepEqual(new Uint8Array(await crypto.subtle.decrypt(params, aes, bytes)), expected);
      await assert.rejects(crypto.subtle.decrypt({ ...params, additionalData: chunkAad('other', index, expected.length) }, aes, bytes));
      const bad = bytes.slice(); bad[bad.length - 1] ^= 1;
      await assert.rejects(crypto.subtle.decrypt(params, aes, bad));
    }
    assert.equal(progress.at(-1), size);
  });
}
test('cancellation stops before subsequent chunks and signature', async () => {
  const controller = new AbortController();
  let count = 0;
  await assert.rejects(encryptFile({
    file: new Blob([new Uint8Array(SIZE + 1)]), fileId: '12345678-1234-4234-8234-123456789abc', signingKeyId: 'v1', signingKey: keys.privateKey,
    wrapFek: async () => 'wrapped', signal: controller.signal,
    onChunk: async () => { count++; controller.abort(); },
  }), { name: 'AbortError' });
  assert.equal(count, 1);
});
test('rejects a non-UUID before wrapping or uploading', async () => {
  await assert.rejects(encryptFile({
    file: new Blob(['x']), fileId: 'test-file', signingKeyId: 'v1', signingKey: keys.privateKey,
    wrapFek: async () => assert.fail('unexpected key wrap'),
    onChunk: async () => assert.fail('unexpected upload'),
  }), /INVALID_FILE_INPUT/);
});
test('storage failure stops processing and restart generates a new FEK', async () => {
  const exported = [];
  const options = {
    file: new Blob(['hello']), fileId: '12345678-1234-4234-8234-123456789abc', signingKeyId: 'v1', signingKey: keys.privateKey,
    wrapFek: async key => { exported.push(Buffer.from(await crypto.subtle.exportKey('raw', key))); return 'wrapped'; },
    onChunk: async () => { throw new Error('PUT_FAILED'); },
  };
  await assert.rejects(encryptFile(options), /PUT_FAILED/);
  await assert.rejects(encryptFile(options), /PUT_FAILED/);
  assert.notDeepEqual(exported[0], exported[1]);
});
