/** A/C protocol prototype; shared contract publication belongs to PM. */
export const DEFAULT_CHUNK_SIZE_BYTES = 8 * 1024 * 1024;
export interface ChunkEntry { index: number; iv: string; cipherSha256: string }
export interface UploadManifest {
  formatVersion: 1; fileId: string; chunkSize: number; plainSize: number;
  chunkCount: number; chunks: ChunkEntry[]; signingKeyId: string;
}
export interface EncryptOptions {
  file: Blob; fileId: string; signingKeyId: string; signingKey: CryptoKey;
  /** Retry these exact ciphertext bytes on PUT failure; never re-encrypt a retry. */
  onChunk: (chunk: { index: number; bytes: Uint8Array; entry: ChunkEntry }) => Promise<void>;
  /** Worker-local bridge to B. Return wrapped data only; never send the key to API. */
  wrapFek: (key: CryptoKey) => Promise<string>;
  signal?: AbortSignal;
  onProgress?: (completedBytes: number, totalBytes: number) => void;
}
function buffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}
export function base64(bytes: Uint8Array): string {
  let text = "";
  for (let i = 0; i < bytes.length; i += 32768) text += String.fromCharCode(...bytes.subarray(i, i + 32768));
  return btoa(text);
}
/** RFC 8785 for protocol JSON: finite primitives, dense arrays, plain objects only. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("INVALID_CANONICAL_VALUE");
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const next = value.charCodeAt(++i);
        if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error("INVALID_UNICODE");
      } else if (c >= 0xdc00 && c <= 0xdfff) throw new Error("INVALID_UNICODE");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i++) {
      if (!Object.hasOwn(value, i)) throw new Error("INVALID_CANONICAL_VALUE");
      parts.push(canonicalJson(value[i]));
    }
    return `[${parts.join(",")}]`;
  }
  if (typeof value === "object" && Object.getPrototypeOf(value) === Object.prototype) {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().map(key => `${canonicalJson(key)}:${canonicalJson(record[key])}`).join(",")}}`;
  }
  throw new Error("INVALID_CANONICAL_VALUE");
}
export function canonicalBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalJson(value));
}
export function chunkAad(fileId: string, index: number, plainLength: number): Uint8Array {
  return canonicalBytes(["trustbox:file-chunk", 1, fileId, index, plainLength]);
}
/** Fresh FEK per call. Random 64-bit prefix + 32-bit index prevents IV reuse in a call.
 * FEK is file-chunk-only: metadata must not use it. Restart creates a new FEK.
 * PSS signs the raw SHA256(canonical manifest) digest, including its internal hash. */
export async function encryptFile(options: EncryptOptions): Promise<{
  manifest: UploadManifest; signature: string; encryptedFek: string;
}> {
  const { file, fileId, signingKeyId, signingKey, signal } = options;
  signal?.throwIfAborted();
  if (typeof fileId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(fileId) ||
      !signingKeyId || !Number.isSafeInteger(file.size) || file.size < 0) throw new Error("INVALID_FILE_INPUT");
  canonicalBytes([fileId, signingKeyId]);
  const rsa = signingKey.algorithm as RsaHashedKeyAlgorithm;
  if (signingKey.type !== "private" || rsa.name !== "RSA-PSS" || rsa.modulusLength !== 3072 ||
      rsa.hash?.name !== "SHA-256" || !signingKey.usages.includes("sign")) throw new Error("INVALID_SIGNING_KEY");
  const chunkCount = Math.max(1, Math.ceil(file.size / DEFAULT_CHUNK_SIZE_BYTES));
  if (chunkCount > 2 ** 32) throw new Error("FILE_TOO_LARGE");
  const raw = crypto.getRandomValues(new Uint8Array(32));
  let fek: CryptoKey;
  try { fek = await crypto.subtle.importKey("raw", raw, "AES-GCM", true, ["encrypt"]); }
  finally { raw.fill(0); }
  const encryptedFek = await options.wrapFek(fek);
  if (typeof encryptedFek !== "string" || !encryptedFek) throw new Error("FEK_WRAP_FAILED");
  signal?.throwIfAborted();
  const prefix = crypto.getRandomValues(new Uint8Array(8));
  const manifest: UploadManifest = {
    formatVersion: 1, fileId, chunkSize: DEFAULT_CHUNK_SIZE_BYTES, plainSize: file.size,
    chunkCount, chunks: [], signingKeyId,
  };
  for (let index = 0; index < chunkCount; index++) {
    signal?.throwIfAborted();
    const start = index * DEFAULT_CHUNK_SIZE_BYTES;
    const plain = new Uint8Array(await file.slice(start, start + DEFAULT_CHUNK_SIZE_BYTES).arrayBuffer());
    const iv = new Uint8Array(12);
    iv.set(prefix);
    new DataView(iv.buffer).setUint32(8, index, false);
    let bytes: Uint8Array;
    try {
      signal?.throwIfAborted();
      bytes = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128,
        additionalData: buffer(chunkAad(fileId, index, plain.length)) }, fek, plain));
    } finally { plain.fill(0); }
    const entry: ChunkEntry = { index, iv: base64(iv), cipherSha256: base64(new Uint8Array(
      await crypto.subtle.digest("SHA-256", buffer(bytes)))) };
    signal?.throwIfAborted();
    await options.onChunk({ index, bytes, entry: { ...entry } });
    signal?.throwIfAborted();
    manifest.chunks.push(entry);
    options.onProgress?.(Math.min(start + DEFAULT_CHUNK_SIZE_BYTES, file.size), file.size);
  }
  const digest = await crypto.subtle.digest("SHA-256", buffer(canonicalBytes(manifest)));
  signal?.throwIfAborted();
  const signature = base64(new Uint8Array(await crypto.subtle.sign({ name: "RSA-PSS", saltLength: 32 }, signingKey, digest)));
  signal?.throwIfAborted();
  return { manifest, signature, encryptedFek };
}
