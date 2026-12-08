import { DEFAULT_CHUNK_SIZE_BYTES } from "../../../../packages/crypto/file-encrypt/src/index";
import { createEncryptedChunkPut, type SignedPutTarget } from "./chunk-transport";
import { encryptWithWorker, type WorkerUploadOptions } from "./worker-client";
import type { UploadWorkerResult } from "./worker-protocol";

export type OwnerUploadKeys = { signingPrivateKey: CryptoKey; encryptionPublicKeyJwk: JsonWebKey; keyVersion: string };
export type UploadPhase = "preparing" | "uploading" | "finalizing";
export interface UploadIntegration {
  /** PM/browser wiring supplies the authenticated owner's already-unlocked keys. */
  getOwnerKeys(signal: AbortSignal): Promise<OwnerUploadKeys>;
  begin(input: { plainSize: number; chunkSize: number; chunkCount: number }, signal: AbortSignal): Promise<{
    fileId: string; uploadId: string; expiresIn: number; chunks: SignedPutTarget[];
  }>;
  /** Map to the approved API/crypto contract here, not in this feature. */
  complete(input: UploadWorkerResult & { uploadId: string; recipientKeyVersion: string }, signal: AbortSignal): Promise<{ fileId: string }>;
  allowedStorageOrigins: readonly string[];
}

export async function runEncryptedUpload(input: {
  file: File;
  integration: UploadIntegration;
  signal: AbortSignal;
  onPhase?(phase: UploadPhase): void;
  onProgress?(done: number, total: number): void;
}, testing: {
  encrypt?: (options: WorkerUploadOptions) => Promise<UploadWorkerResult>;
  fetcher?: typeof fetch;
  now?: () => number;
} = {}) {
  const { file, integration, signal, onPhase, onProgress } = input;
  const { encrypt = encryptWithWorker, fetcher, now = () => performance.now() } = testing;
  const chunkSize = DEFAULT_CHUNK_SIZE_BYTES;
  // The merged A/C protocol represents empty files with one authenticated chunk.
  const chunkCount = Math.max(1, Math.ceil(file.size / chunkSize));
  signal.throwIfAborted();
  onPhase?.("preparing");
  const keys = await integration.getOwnerKeys(signal);
  signal.throwIfAborted();
  if (!keys.keyVersion || !keys.signingPrivateKey || !keys.encryptionPublicKeyJwk) throw new Error("UPLOAD_KEYS_UNAVAILABLE");

  const startedAt = now();
  const session = await integration.begin({ plainSize: file.size, chunkSize, chunkCount }, signal);
  signal.throwIfAborted();
  if (!session.fileId || !session.uploadId || !Number.isFinite(session.expiresIn) ||
      session.expiresIn <= 0 || !Array.isArray(session.chunks) || session.chunks.length !== chunkCount) {
    throw new Error("UPLOAD_SESSION_INVALID");
  }
  const putChunk = createEncryptedChunkPut({
    targets: session.chunks, allowedStorageOrigins: integration.allowedStorageOrigins,
    expiresAt: startedAt + session.expiresIn * 1000, fetcher, now,
  });
  onPhase?.("uploading");
  const artifact = await encrypt({
    file, fileId: session.fileId, signingKeyId: keys.keyVersion, signingKey: keys.signingPrivateKey,
    ownerPublicKey: keys.encryptionPublicKeyJwk, putChunk, onProgress, signal,
  });
  signal.throwIfAborted();
  if (artifact.manifest.fileId !== session.fileId || artifact.manifest.chunkCount !== chunkCount) {
    throw new Error("UPLOAD_SESSION_MISMATCH");
  }
  onPhase?.("finalizing");
  const result = await integration.complete({
    ...artifact, uploadId: session.uploadId, recipientKeyVersion: keys.keyVersion,
  }, signal);
  signal.throwIfAborted();
  if (result.fileId !== session.fileId) throw new Error("UPLOAD_FINALIZE_MISMATCH");
  return result;
}
