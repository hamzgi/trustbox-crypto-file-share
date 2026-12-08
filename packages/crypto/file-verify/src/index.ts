import type { FileManifest, FilePermissionEnvelope } from "../../../contracts/src/index.js";

export const RSA_PSS_SALT_LENGTH = 32;

const CHUNK_SIZE = 8 * 1024 * 1024;
const TAG_BYTES = 16;
const encoder = new TextEncoder();

export type DownloadErrorCode =
  | "INVALID_MANIFEST"
  | "SIGNING_KEY_UNAVAILABLE"
  | "SIGNATURE_INVALID"
  | "FEK_UNWRAP_FAILED"
  | "CHUNK_LAYOUT_INVALID"
  | "CHUNK_FETCH_FAILED"
  | "CHUNK_SIZE_MISMATCH"
  | "CHUNK_HASH_MISMATCH"
  | "GCM_AUTH_FAILED"
  | "OUTPUT_FAILED"
  | "CANCELLED";

export class DownloadError extends Error {
  readonly code: DownloadErrorCode;
  readonly chunkIndex?: number;

  constructor(code: DownloadErrorCode, chunkIndex?: number) {
    super(code);
    this.name = "DownloadError";
    this.code = code;
    this.chunkIndex = chunkIndex;
  }
}

export interface VerifyDownloadOptions {
  // The caller obtains this descriptor through the permission-checked download API.
  descriptor: {
    fileId: string;
    manifest: FileManifest;
    signature: string;
    permission: FilePermissionEnvelope;
  };
  /** Obtained independently of the untrusted file package and bound to the expected sender. */
  trustedSigner: { userId: string; signingKeyId: string; publicKey: CryptoKey };
  unwrapFek: (permission: FilePermissionEnvelope, signal?: AbortSignal) => Promise<CryptoKey>;
  fetchChunk: (index: number, signal?: AbortSignal) => Promise<ArrayBuffer>;
  signal?: AbortSignal;
  onProgress?: (progress: { verifiedChunks: number; verifiedBytes: number; totalChunks: number; totalBytes: number }) => void;
}

function decodeBase64(value: unknown, size: number, code: DownloadErrorCode, index?: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string" || value.length !== Math.ceil(size / 3) * 4 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    throw new DownloadError(code, index);
  }
  let decoded: string;
  try {
    decoded = atob(value);
  } catch {
    throw new DownloadError(code, index);
  }
  if (decoded.length !== size || btoa(decoded) !== value) {
    throw new DownloadError(code, index);
  }
  return Uint8Array.from(decoded, (character) => character.charCodeAt(0));
}

function hasFields(value: unknown, fields: readonly string[]): boolean {
  return typeof value === "object" && value !== null &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field));
}

function prepareManifest(manifest: FileManifest, fileId: string) {
  if (!hasFields(manifest, ["formatVersion", "fileId", "chunkSize", "plainSize", "chunkCount", "chunks", "signingKeyId"]) ||
      manifest.formatVersion !== 1 || manifest.fileId !== fileId ||
      typeof manifest.fileId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(manifest.fileId) ||
      manifest.chunkSize !== CHUNK_SIZE || !Number.isSafeInteger(manifest.plainSize) || manifest.plainSize < 0 ||
      typeof manifest.signingKeyId !== "string" || !manifest.signingKeyId || /[\uD800-\uDFFF]/u.test(manifest.signingKeyId) ||
      !Array.isArray(manifest.chunks)) {
    throw new DownloadError("INVALID_MANIFEST");
  }
  const { chunkCount, chunkSize, plainSize, signingKeyId } = manifest;
  if (chunkCount !== Math.max(1, Math.ceil(plainSize / chunkSize)) || manifest.chunks.length !== chunkCount) {
    throw new DownloadError("CHUNK_LAYOUT_INVALID");
  }

  const seenIvs = new Set<string>();
  const chunks = Array.from(manifest.chunks, (chunk, index) => {
    if (!hasFields(chunk, ["index", "iv", "cipherSha256"]) || chunk.index !== index || seenIvs.has(chunk.iv)) {
      throw new DownloadError("CHUNK_LAYOUT_INVALID", index);
    }
    const iv = decodeBase64(chunk.iv, 12, "INVALID_MANIFEST", index);
    const hash = decodeBase64(chunk.cipherSha256, 32, "INVALID_MANIFEST", index);
    seenIvs.add(chunk.iv);
    return { canonical: { cipherSha256: chunk.cipherSha256, index, iv: chunk.iv }, iv, hash };
  });

  // These validated v1 fields are in JCS property order. Replace with the
  // shared serializer when the PM-owned contract package supplies one.
  const canonical = encoder.encode(JSON.stringify({
    chunkCount, chunkSize, chunks: chunks.map((chunk) => chunk.canonical),
    fileId, formatVersion: 1, plainSize, signingKeyId,
  }));
  return { canonical, chunks, chunkSize, plainSize, signingKeyId };
}

function checkCancellation(signal?: AbortSignal) {
  if (signal?.aborted) throw new DownloadError("CANCELLED");
}

async function runStep<T>(operation: () => Promise<T>, code: DownloadErrorCode, signal?: AbortSignal, index?: number): Promise<T> {
  checkCancellation(signal);
  try {
    const result = await operation();
    checkCancellation(signal);
    return result;
  } catch {
    checkCancellation(signal);
    throw new DownloadError(code, index);
  }
}

export async function verifyDownload(options: VerifyDownloadOptions): Promise<{ fileId: string; blob: Blob }> {
  const { descriptor, signal } = options;
  checkCancellation(signal);
  const { fileId } = descriptor;
  const permission = { ...descriptor.permission };
  const { canonical, chunks, chunkSize, plainSize, signingKeyId } = prepareManifest(descriptor.manifest, fileId);
  const signature = decodeBase64(descriptor.signature, 384, "SIGNATURE_INVALID");
  const signingKey = await runStep(async () => {
    const trusted = options.trustedSigner;
    if (!trusted || typeof trusted.userId !== "string" || !trusted.userId ||
        trusted.signingKeyId !== signingKeyId) throw new Error("Untrusted signer");
    const key = trusted.publicKey;
    const algorithm = key.algorithm as RsaHashedKeyAlgorithm;
    if (key.type !== "public" || algorithm.name !== "RSA-PSS" || algorithm.hash.name !== "SHA-256" ||
        algorithm.modulusLength !== 3072 || !key.usages.includes("verify")) {
      throw new Error("Invalid signing key");
    }
    return key;
  }, "SIGNING_KEY_UNAVAILABLE", signal);

  const valid = await runStep(async () => {
    const digest = await crypto.subtle.digest("SHA-256", canonical);
    checkCancellation(signal);
    return crypto.subtle.verify({ name: "RSA-PSS", saltLength: RSA_PSS_SALT_LENGTH }, signingKey, signature, digest);
  }, "SIGNATURE_INVALID", signal);
  if (!valid) throw new DownloadError("SIGNATURE_INVALID");

  const fek = await runStep(async () => {
    if (permission.fileId !== fileId) throw new Error("Invalid permission envelope");
    const key = await options.unwrapFek(permission, signal);
    if (key.type !== "secret" || key.extractable || key.algorithm.name !== "AES-GCM" ||
        (key.algorithm as AesKeyAlgorithm).length !== 256 ||
        key.usages.length !== 1 || key.usages[0] !== "decrypt") {
      throw new Error("Invalid file key");
    }
    return key;
  }, "FEK_UNWRAP_FAILED", signal);

  const plaintext: Uint8Array<ArrayBuffer>[] = [];
  let verifiedBytes = 0;
  try {
    for (const [index, chunk] of chunks.entries()) {
      const plainLength = Math.min(chunkSize, plainSize - verifiedBytes);
      const object = await runStep(() => options.fetchChunk(index, signal), "CHUNK_FETCH_FAILED", signal, index);
      if (object.byteLength !== plainLength + TAG_BYTES) throw new DownloadError("CHUNK_SIZE_MISMATCH", index);
      // Copy once so the hash and decrypt consume the same private snapshot.
      const ciphertext = new Uint8Array(new Uint8Array(object));
      const hash = new Uint8Array(await runStep(
        () => crypto.subtle.digest("SHA-256", ciphertext), "CHUNK_HASH_MISMATCH", signal, index,
      ));
      if (!hash.every((byte, offset) => byte === chunk.hash[offset])) {
        throw new DownloadError("CHUNK_HASH_MISMATCH", index);
      }

      const additionalData = encoder.encode(JSON.stringify(["trustbox:file-chunk", 1, fileId, index, plainLength]));
      const clear = await runStep(async () => {
        const buffer = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: chunk.iv, additionalData, tagLength: 128 }, fek, ciphertext,
        );
        if (signal?.aborted) new Uint8Array(buffer).fill(0);
        return buffer;
      }, "GCM_AUTH_FAILED", signal, index);
      plaintext.push(new Uint8Array(clear));
      verifiedBytes += clear.byteLength;
      await runStep(async () => {
        options.onProgress?.({ verifiedChunks: index + 1, verifiedBytes, totalChunks: chunks.length, totalBytes: plainSize });
      }, "OUTPUT_FAILED", signal, index);
    }
    if (verifiedBytes !== plainSize) throw new DownloadError("CHUNK_SIZE_MISMATCH");
    return await runStep(async () => ({ fileId, blob: new Blob(plaintext) }), "OUTPUT_FAILED", signal);
  } finally {
    for (const bytes of plaintext) bytes.fill(0);
  }
}
