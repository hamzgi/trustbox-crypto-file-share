import assert from "node:assert/strict";
import { test } from "node:test";
import { verifyDownload } from "../../packages/crypto/file-verify/src/index.ts";

const chunkSize = 8 * 1024 * 1024;
const fileId = "12345678-1234-1234-1234-123456789abc";
const encoder = new TextEncoder();
const signingKeys = await crypto.subtle.generateKey({
  name: "RSA-PSS", modulusLength: 3072, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256",
}, false, ["sign", "verify"]);
const rawFek = crypto.getRandomValues(new Uint8Array(32));
const encryptionKey = await crypto.subtle.importKey("raw", rawFek, "AES-GCM", false, ["encrypt"]);
const decryptionKey = await crypto.subtle.importKey("raw", rawFek, "AES-GCM", false, ["decrypt"]);
rawFek.fill(0);

async function fixture(plainSize) {
  const original = new Uint8Array(plainSize);
  original.fill(37);
  const objects = [];
  const chunks = [];
  const chunkCount = Math.max(1, Math.ceil(plainSize / chunkSize));
  for (let index = 0; index < chunkCount; index++) {
    const plain = original.subarray(index * chunkSize, (index + 1) * chunkSize);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    objects.push(await crypto.subtle.encrypt({
      name: "AES-GCM", iv, tagLength: 128,
      additionalData: encoder.encode(`["trustbox:file-chunk",1,"${fileId}",${index},${plain.length}]`),
    }, encryptionKey, plain));
    chunks.push({ index, iv: Buffer.from(iv).toString("base64"), cipherSha256: "" });
  }

  async function signObjects() {
    for (const [index, object] of objects.entries()) {
      chunks[index].cipherSha256 = Buffer.from(await crypto.subtle.digest("SHA-256", object)).toString("base64");
    }
    // Construct the expected wire bytes independently of the verifier.
    const entries = chunks.map(({ index, iv, cipherSha256 }) =>
      `{"cipherSha256":"${cipherSha256}","index":${index},"iv":"${iv}"}`).join(",");
    const canonical = `{"chunkCount":${chunkCount},"chunkSize":${chunkSize},"chunks":[${entries}],"fileId":"${fileId}","formatVersion":1,"plainSize":${plainSize},"signingKeyId":"v1"}`;
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(canonical));
    options.descriptor.signature = Buffer.from(await crypto.subtle.sign(
      { name: "RSA-PSS", saltLength: 32 }, signingKeys.privateKey, digest,
    )).toString("base64");
  }

  const options = {
    descriptor: {
      fileId,
      manifest: { formatVersion: 1, fileId, chunkSize, plainSize, chunkCount, chunks, signingKeyId: "v1" },
      signature: "",
      permission: { fileId, recipientUserId: "test-recipient", encryptedFek: "", recipientKeyVersion: "v1" },
    },
    trustedSigner: { userId: "alice", signingKeyId: "v1", publicKey: signingKeys.publicKey },
    unwrapFek: async () => decryptionKey,
    fetchChunk: async (index) => objects[index],
  };
  await signObjects();
  return { options, original, objects, signObjects };
}

test("verifies empty files and 8 MiB boundaries", async () => {
  for (const size of [0, chunkSize - 1, chunkSize, chunkSize + 1]) {
    const { options, original } = await fixture(size);
    const { blob } = await verifyDownload(options);
    assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), original);
  }
});

test("rejects a bad signature before retrieving ciphertext", async () => {
  const { options } = await fixture(1);
  options.descriptor.signature = Buffer.alloc(384).toString("base64");
  options.fetchChunk = async () => assert.fail("unexpected ciphertext request");
  await assert.rejects(verifyDownload(options), { code: "SIGNATURE_INVALID" });
});

test("rejects a different sender key even when both users use version v1", async () => {
  const { options } = await fixture(1);
  const other = await crypto.subtle.generateKey({
    name: "RSA-PSS", modulusLength: 3072, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256",
  }, false, ["sign", "verify"]);
  options.trustedSigner = { userId: "bob", signingKeyId: "v1", publicKey: other.publicKey };
  options.fetchChunk = async () => assert.fail("unexpected ciphertext request");
  await assert.rejects(verifyDownload(options), { code: "SIGNATURE_INVALID" });
  options.trustedSigner = { userId: "alice", signingKeyId: "v2", publicKey: signingKeys.publicKey };
  await assert.rejects(verifyDownload(options), { code: "SIGNING_KEY_UNAVAILABLE" });
});

test("distinguishes corruption from a GCM tag failure on the last chunk", async () => {
  const { options, objects, signObjects } = await fixture(chunkSize + 1);
  const last = new Uint8Array(objects[1]);
  last[last.length - 1] ^= 1;
  await assert.rejects(verifyDownload(options), { code: "CHUNK_HASH_MISMATCH", chunkIndex: 1 });

  await signObjects();
  const verified = [];
  options.onProgress = ({ verifiedChunks }) => verified.push(verifiedChunks);
  await assert.rejects(verifyDownload(options), { code: "GCM_AUTH_FAILED", chunkIndex: 1 });
  assert.deepEqual(verified, [1]);
});

test("rejects cancellation after a chunk is authenticated", async () => {
  const { options } = await fixture(1);
  const controller = new AbortController();
  options.signal = controller.signal;
  options.onProgress = () => controller.abort();
  await assert.rejects(verifyDownload(options), { code: "CANCELLED" });
});
