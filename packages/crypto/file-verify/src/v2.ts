import { canonicalBytes, DEFAULT_CHUNK_SIZE_BYTES } from "../../file-encrypt/src/index";
import { checkRsa, copyBuffer, decodeBase64, deriveFileKeys } from "../../file-encrypt/src/v2";
import type { FileManifestV2, MetadataEnvelopeV2 } from "../../../contracts/src/index";
import { MVP_MAX_PLAINTEXT_FILE_BYTES } from "../../../contracts/src/index";

const equal = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);
const fields = (v: object, expected: string[]) => Object.keys(v).sort().join(",") === expected.sort().join(",");

/** The caller must pin the sender's verified public key independently of the server. */
export async function verifyDownloadV2(options: {
  descriptor: { fileId: string; signerUserId: string; manifest: FileManifestV2; manifestBytes: string; signature: string;
    encryptedFek: string; metadataEnvelope: MetadataEnvelopeV2 };
  trustedSigner: { userId: string; signingKeyId: string; publicKey: CryptoKey };
  recipientPrivateKey: CryptoKey; fetchChunk: (index: number, signal?: AbortSignal) => Promise<ArrayBuffer>;
  signal?: AbortSignal;
}): Promise<{ blob: Blob; metadata: Uint8Array }> {
  const { descriptor: d, trustedSigner: trusted, signal } = options;
  signal?.throwIfAborted();
  // Snapshot the untrusted response before any asynchronous verification.
  const m = structuredClone(d.manifest);
  const envelope = structuredClone(d.metadataEnvelope);
  if (!m || !fields(m, ["formatVersion", "fileId", "chunkSize", "plainSize", "chunkCount", "chunks", "signingKeyId", "metadataSha256"]) ||
      m.formatVersion !== 2 || m.fileId !== d.fileId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(d.fileId) ||
      m.chunkSize !== DEFAULT_CHUNK_SIZE_BYTES || !Number.isSafeInteger(m.plainSize) || m.plainSize < 0 ||
      m.chunkCount !== Math.max(1, Math.ceil(m.plainSize / m.chunkSize)) || m.chunkCount > 10000 ||
      !Array.isArray(m.chunks) || m.chunks.length !== m.chunkCount || !m.signingKeyId ||
      trusted.userId !== d.signerUserId || trusted.signingKeyId !== m.signingKeyId) throw new Error("INVALID_MANIFEST");
  if (m.plainSize > MVP_MAX_PLAINTEXT_FILE_BYTES) throw new Error("FILE_TOO_LARGE");
  checkRsa(trusted.publicKey, "RSA-PSS", "public", "verify");
  const canonical = canonicalBytes(m);
  if (!equal(canonical, decodeBase64(d.manifestBytes)) ||
      !await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 32 }, trusted.publicKey,
        copyBuffer(decodeBase64(d.signature, 384)), copyBuffer(canonical))) throw new Error("SIGNATURE_INVALID");
  if (!envelope || !fields(envelope, ["iv", "ciphertext"])) throw new Error("INVALID_METADATA");
  const metaIv = decodeBase64(envelope.iv, 12);
  const metaCipher = decodeBase64(envelope.ciphertext);
  if (metaCipher.length < 16 || metaCipher.length > 65552 || !equal(
    new Uint8Array(await crypto.subtle.digest("SHA-256", copyBuffer(canonicalBytes(envelope)))), decodeBase64(m.metadataSha256, 32))) throw new Error("METADATA_HASH_MISMATCH");
  checkRsa(options.recipientPrivateKey, "RSA-OAEP", "private", "decrypt");
  const raw = new Uint8Array(await crypto.subtle.decrypt({ name: "RSA-OAEP" }, options.recipientPrivateKey, copyBuffer(decodeBase64(d.encryptedFek, 384))));
  let keys: Awaited<ReturnType<typeof deriveFileKeys>>;
  try { keys = await deriveFileKeys(raw, d.fileId, "decrypt"); } finally { raw.fill(0); }
  let metadata: Uint8Array | undefined;
  const plain: Uint8Array<ArrayBuffer>[] = [];
  try {
    metadata = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: copyBuffer(metaIv), tagLength: 128,
      additionalData: copyBuffer(canonicalBytes(["trustbox:file-metadata", 2, d.fileId])) }, keys.metadataKey, copyBuffer(metaCipher)));
    const seen = new Set<string>();
    let verified = 0;
    for (const [index, chunk] of m.chunks.entries()) {
      signal?.throwIfAborted();
      if (!chunk || !fields(chunk, ["index", "iv", "cipherSha256"]) || chunk.index !== index || seen.has(chunk.iv)) throw new Error("CHUNK_LAYOUT_INVALID");
      seen.add(chunk.iv);
      const iv = decodeBase64(chunk.iv, 12);
      const expected = decodeBase64(chunk.cipherSha256, 32);
      const length = Math.min(m.chunkSize, m.plainSize - verified);
      const ciphertext = new Uint8Array(await options.fetchChunk(index, signal)).slice();
      if (ciphertext.length !== length + 16 || !equal(new Uint8Array(await crypto.subtle.digest("SHA-256", ciphertext)), expected)) throw new Error("CHUNK_HASH_MISMATCH");
      const clear = await crypto.subtle.decrypt({ name: "AES-GCM", iv: copyBuffer(iv), tagLength: 128,
        additionalData: copyBuffer(canonicalBytes(["trustbox:file-chunk", 2, d.fileId, index, length])) }, keys.chunkKey, ciphertext);
      plain.push(new Uint8Array(clear)); verified += clear.byteLength;
    }
    signal?.throwIfAborted();
    if (verified !== m.plainSize) throw new Error("CHUNK_SIZE_MISMATCH");
    return { blob: new Blob(plain), metadata: metadata.slice() };
  } finally {
    metadata?.fill(0); for (const bytes of plain) bytes.fill(0);
  }
}
