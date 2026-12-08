import '../upload/register-types.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
const { canonicalBytes, base64, DEFAULT_CHUNK_SIZE_BYTES } = await import('../../packages/crypto/file-encrypt/src/index.ts');
const { deriveFileKeys, encryptFileV2 } = await import('../../packages/crypto/file-encrypt/src/v2.ts');
const { rewrapFekV2 } = await import('../../packages/crypto/key-wrap/src/v2.ts');
const { verifyDownloadV2 } = await import('../../packages/crypto/file-verify/src/v2.ts');
const { MVP_MAX_PLAINTEXT_FILE_BYTES } = await import('../../packages/contracts/src/index.ts');

const fileId = '12345678-1234-4234-8234-123456789abc';
const rsa = { modulusLength: 3072, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-256' };
const signing = await crypto.subtle.generateKey({ ...rsa, name: 'RSA-PSS' }, false, ['sign', 'verify']);
const alice = await crypto.subtle.generateKey({ ...rsa, name: 'RSA-OAEP' }, false, ['encrypt', 'decrypt']);
const bob = await crypto.subtle.generateKey({ ...rsa, name: 'RSA-OAEP' }, false, ['encrypt', 'decrypt']);
const mallory = await crypto.subtle.generateKey({ ...rsa, name: 'RSA-OAEP' }, false, ['encrypt', 'decrypt']);

async function fixture(size = 21) {
  const source = crypto.getRandomValues(new Uint8Array(Math.min(size, 65536)));
  const bytes = new Uint8Array(size); for (let i = 0; i < size; i += source.length || 1) bytes.set(source.subarray(0, Math.min(source.length, size - i)), i);
  const objects = [];
  const result = await encryptFileV2({ file: new Blob([bytes]), fileId, signingKeyId: 'v1', signingKey: signing.privateKey,
    recipientPublicKey: alice.publicKey, metadata: canonicalBytes({filename: '비밀.txt'}),
    onChunk: async ({ index, bytes: data }) => { objects[index] = data.slice().buffer; } });
  const encryptedFek = await rewrapFekV2(result.encryptedFek, alice.privateKey, bob.publicKey);
  const descriptor = { ...result, encryptedFek, fileId, signerUserId: 'alice' };
  const options = { descriptor, trustedSigner: { userId: 'alice', signingKeyId: 'v1', publicKey: signing.publicKey },
    recipientPrivateKey: bob.privateKey, fetchChunk: async i => objects[i] };
  return { bytes, objects, options, result };
}

test('Alice shares v2 files with Bob, including empty and chunk boundaries', async () => {
  for (const size of [0, 21, DEFAULT_CHUNK_SIZE_BYTES + 1]) {
    const { bytes, objects, options } = await fixture(size);
    const restored = await verifyDownloadV2(options);
    assert.deepEqual(new Uint8Array(await restored.blob.arrayBuffer()), bytes);
    assert.equal(JSON.parse(new TextDecoder().decode(restored.metadata)).filename, '비밀.txt');
    assert.equal(objects.length, Math.max(1, Math.ceil(size / DEFAULT_CHUNK_SIZE_BYTES)));
    if (!size) assert.equal(objects[0].byteLength, 16);
  }
});

test('a file exactly at the MVP size limit can be verified and restored', { timeout: 60000 }, async () => {
  const { bytes, options } = await fixture(MVP_MAX_PLAINTEXT_FILE_BYTES);
  const restored = await verifyDownloadV2(options);
  assert.equal(restored.blob.size, MVP_MAX_PLAINTEXT_FILE_BYTES);
  assert.deepEqual(new Uint8Array(await restored.blob.arrayBuffer()), bytes);
});

test('v2 rejects modified manifest, metadata, ciphertext, wrong recipient and signer', async () => {
  const { objects, options } = await fixture();
  const change = structuredClone(options.descriptor);
  change.manifest.signingKeyId = 'different';
  await assert.rejects(verifyDownloadV2({ ...options, descriptor: change }));
  const metadata = structuredClone(options.descriptor); metadata.metadataEnvelope.iv = 'AAAAAAAAAAAAAAAA';
  await assert.rejects(verifyDownloadV2({ ...options, descriptor: metadata }), /METADATA_HASH_MISMATCH/);
  const damaged = objects[0].slice(0); new Uint8Array(damaged)[0] ^= 1;
  await assert.rejects(verifyDownloadV2({ ...options, fetchChunk: async () => damaged }), /CHUNK_HASH_MISMATCH/);
  await assert.rejects(verifyDownloadV2({ ...options, recipientPrivateKey: mallory.privateKey }));
  await assert.rejects(verifyDownloadV2({ ...options, trustedSigner: { ...options.trustedSigner, userId: 'mallory' } }));
  const old = structuredClone(options.descriptor); old.manifest.formatVersion = 1;
  await assert.rejects(verifyDownloadV2({ ...options, descriptor: old }), /INVALID_MANIFEST/);
});

test('oversized untrusted manifests are rejected before fetching any ciphertext', async () => {
  const { options } = await fixture();
  const descriptor = structuredClone(options.descriptor);
  descriptor.manifest.plainSize = MVP_MAX_PLAINTEXT_FILE_BYTES + 1;
  descriptor.manifest.chunkCount = Math.ceil(descriptor.manifest.plainSize / DEFAULT_CHUNK_SIZE_BYTES);
  descriptor.manifest.chunks = Array.from({ length: descriptor.manifest.chunkCount }, () => ({}));
  let fetches = 0;
  await assert.rejects(verifyDownloadV2({ ...options, descriptor, fetchChunk: async () => { fetches++; } }), /FILE_TOO_LARGE/);
  assert.equal(fetches, 0);
});

test('GCM rejects altered ciphertext even if its hash and signature are recomputed', async () => {
  const { objects, options } = await fixture();
  const damaged = objects[0].slice(0); new Uint8Array(damaged)[0] ^= 1;
  const descriptor = structuredClone(options.descriptor);
  descriptor.manifest.chunks[0].cipherSha256 = base64(new Uint8Array(await crypto.subtle.digest('SHA-256', damaged)));
  const canonical = canonicalBytes(descriptor.manifest);
  descriptor.manifestBytes = base64(canonical);
  descriptor.signature = base64(new Uint8Array(await crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, signing.privateKey, canonical)));
  await assert.rejects(verifyDownloadV2({ ...options, descriptor, fetchChunk: async () => damaged }));
});

test('HKDF separates the metadata and chunk keys', async () => {
  const keys = await deriveFileKeys(new Uint8Array(32).fill(7), fileId, 'encrypt');
  const iv = new Uint8Array(12); const data = new Uint8Array([1, 2, 3]);
  const a = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, keys.chunkKey, data);
  const b = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, keys.metadataKey, data);
  assert.notDeepEqual(new Uint8Array(a), new Uint8Array(b));
});
