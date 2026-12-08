import { base64, canonicalBytes, DEFAULT_CHUNK_SIZE_BYTES } from "./index";
import type { FileManifestV2, MetadataEnvelopeV2 } from "../../../contracts/src/index";

export const CHUNK_INFO = "trustbox:v2:chunk-aes-gcm";
export const METADATA_INFO = "trustbox:v2:metadata-aes-gcm";
const encoder = new TextEncoder();
export const copyBuffer = (bytes: Uint8Array): ArrayBuffer => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;

export function decodeBase64(value: string, length?: number): Uint8Array {
  if (typeof value !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw new Error("INVALID_BASE64");
  const raw = atob(value);
  if (btoa(raw) !== value || (length !== undefined && raw.length !== length)) throw new Error("INVALID_BASE64");
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

export function checkRsa(key: CryptoKey, name: "RSA-OAEP" | "RSA-PSS", type: "public" | "private", usage: KeyUsage) {
  const algorithm = key.algorithm as RsaHashedKeyAlgorithm;
  if (key.type !== type || algorithm.name !== name || algorithm.modulusLength !== 3072 ||
      algorithm.hash?.name !== "SHA-256" || !key.usages.includes(usage)) throw new Error("INVALID_RSA_KEY");
}

export async function deriveFileKeys(raw: Uint8Array, fileId: string, usage: "encrypt" | "decrypt") {
  if (raw.length !== 32 || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(fileId)) throw new Error("INVALID_FILE_KEY");
  const material = await crypto.subtle.importKey("raw", copyBuffer(raw), "HKDF", false, ["deriveKey"]);
  const derive = (info: string) => crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: encoder.encode(fileId), info: encoder.encode(info) },
    material, { name: "AES-GCM", length: 256 }, false, [usage]);
  const [chunkKey, metadataKey] = await Promise.all([derive(CHUNK_INFO), derive(METADATA_INFO)]);
  return { chunkKey, metadataKey };
}

export async function encryptFileV2(options: {
  file: Blob; fileId: string; signingKeyId: string; signingKey: CryptoKey; recipientPublicKey: CryptoKey;
  metadata: Uint8Array; onChunk: (chunk: { index: number; bytes: Uint8Array; entry: FileManifestV2["chunks"][number] }) => Promise<void>;
  signal?: AbortSignal; onProgress?: (done: number, total: number) => void;
}): Promise<{ manifest: FileManifestV2; manifestBytes: string; signature: string; encryptedFek: string; metadataEnvelope: MetadataEnvelopeV2 }> {
  const { file, fileId, signingKey, recipientPublicKey, signal } = options;
  signal?.throwIfAborted();
  if (!options.signingKeyId || !Number.isSafeInteger(file.size) || options.metadata.byteLength > 65536) throw new Error("INVALID_FILE_INPUT");
  checkRsa(signingKey, "RSA-PSS", "private", "sign");
  checkRsa(recipientPublicKey, "RSA-OAEP", "public", "encrypt");
  const chunkCount = Math.max(1, Math.ceil(file.size / DEFAULT_CHUNK_SIZE_BYTES));
  if (chunkCount > 10000) throw new Error("FILE_TOO_LARGE");
  const raw = crypto.getRandomValues(new Uint8Array(32));
  let keys: Awaited<ReturnType<typeof deriveFileKeys>>;
  let encryptedFek: string;
  try {
    keys = await deriveFileKeys(raw, fileId, "encrypt");
    encryptedFek = base64(new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, recipientPublicKey, raw)));
  } finally { raw.fill(0); }
  const metadataIv = crypto.getRandomValues(new Uint8Array(12));
  const metadataCipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv: metadataIv, tagLength: 128,
    additionalData: copyBuffer(canonicalBytes(["trustbox:file-metadata", 2, fileId])) }, keys.metadataKey, copyBuffer(options.metadata));
  const metadataEnvelope = { iv: base64(metadataIv), ciphertext: base64(new Uint8Array(metadataCipher)) };
  const metadataSha256 = base64(new Uint8Array(await crypto.subtle.digest("SHA-256", copyBuffer(canonicalBytes(metadataEnvelope)))));
  const manifest: FileManifestV2 = { formatVersion: 2, fileId, chunkSize: DEFAULT_CHUNK_SIZE_BYTES, plainSize: file.size,
    chunkCount, chunks: [], signingKeyId: options.signingKeyId, metadataSha256 };
  const prefix = crypto.getRandomValues(new Uint8Array(8));
  for (let index = 0; index < chunkCount; index++) {
    signal?.throwIfAborted();
    const start = index * DEFAULT_CHUNK_SIZE_BYTES;
    const plain = new Uint8Array(await file.slice(start, start + DEFAULT_CHUNK_SIZE_BYTES).arrayBuffer());
    const iv = new Uint8Array(12); iv.set(prefix); new DataView(iv.buffer).setUint32(8, index, false);
    let encrypted: ArrayBuffer;
    try {
      encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128,
        additionalData: copyBuffer(canonicalBytes(["trustbox:file-chunk", 2, fileId, index, plain.length])) }, keys.chunkKey, plain);
    } finally { plain.fill(0); }
    const bytes = new Uint8Array(encrypted);
    const entry = { index, iv: base64(iv), cipherSha256: base64(new Uint8Array(await crypto.subtle.digest("SHA-256", encrypted))) };
    await options.onChunk({ index, bytes, entry: { ...entry } });
    signal?.throwIfAborted(); manifest.chunks.push(entry);
    options.onProgress?.(Math.min(start + DEFAULT_CHUNK_SIZE_BYTES, file.size), file.size);
  }
  const canonical = canonicalBytes(manifest);
  const signature = await crypto.subtle.sign({ name: "RSA-PSS", saltLength: 32 }, signingKey, copyBuffer(canonical));
  signal?.throwIfAborted();
  return { manifest, manifestBytes: base64(canonical), signature: base64(new Uint8Array(signature)), encryptedFek, metadataEnvelope };
}
