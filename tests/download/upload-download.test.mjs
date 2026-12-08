import assert from "node:assert/strict";
import { test } from "node:test";
import { encryptFile } from "../../packages/crypto/file-encrypt/src/index.ts";
import { verifyDownload } from "../../packages/crypto/file-verify/src/index.ts";

test("decrypts Team A output with a recipient key at empty and chunk boundaries", async () => {
  const fileId = "12345678-1234-4234-8234-123456789abc";
  const chunkSize = 8 * 1024 * 1024;
  const rsa = { modulusLength: 3072, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256" };
  const signer = await crypto.subtle.generateKey({ ...rsa, name: "RSA-PSS" }, false, ["sign", "verify"]);
  const recipient = await crypto.subtle.generateKey({ ...rsa, name: "RSA-OAEP" }, false, ["wrapKey", "unwrapKey"]);

  for (const size of [0, chunkSize - 1, chunkSize, chunkSize + 1, 2 * chunkSize + 1]) {
    const source = new Uint8Array(size);
    for (let offset = 0; offset < size; offset += chunkSize) source[offset] = offset / chunkSize + 1;
    const objects = [];
    const { manifest, signature, encryptedFek } = await encryptFile({
      file: new Blob([source]),
      fileId,
      signingKeyId: "v1",
      signingKey: signer.privateKey,
      onChunk: async ({ index, bytes }) => { objects[index] = bytes.slice().buffer; },
      wrapFek: async (key) => Buffer.from(
        await crypto.subtle.wrapKey("raw", key, recipient.publicKey, "RSA-OAEP"),
      ).toString("base64"),
    });

    const { blob } = await verifyDownload({
      descriptor: {
        fileId, manifest, signature,
        permission: { fileId, encryptedFek, recipientUserId: "test-recipient", recipientKeyVersion: "v1" },
      },
      trustedSigner: { userId: "alice", signingKeyId: "v1", publicKey: signer.publicKey },
      unwrapFek: async (permission) => {
        assert.equal(permission.recipientKeyVersion, "v1");
        return crypto.subtle.unwrapKey(
          "raw", Buffer.from(permission.encryptedFek, "base64"), recipient.privateKey,
          "RSA-OAEP", "AES-GCM", false, ["decrypt"],
        );
      },
      fetchChunk: async (index) => objects[index],
    });

    assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), source, `file size ${size}`);
  }
});
