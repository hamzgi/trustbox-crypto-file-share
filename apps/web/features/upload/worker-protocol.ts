import type { ChunkEntry, UploadManifest } from "../../../../packages/crypto/file-encrypt/src/index";

export type WorkerStart = {
  kind: "start";
  file: Blob;
  fileId: string;
  signingKeyId: string;
  signingKey: CryptoKey;
  ownerPublicKey: JsonWebKey;
};
export type ToUploadWorker = WorkerStart | { kind: "ack"; index: number };
export type EncryptedChunk = { index: number; bytes: Uint8Array; entry: ChunkEntry };
export type UploadWorkerResult = { manifest: UploadManifest; signature: string; encryptedFek: string };
export type FromUploadWorker =
  | ({ kind: "chunk" } & EncryptedChunk)
  | { kind: "progress"; completedBytes: number; totalBytes: number }
  | ({ kind: "done" } & UploadWorkerResult)
  | { kind: "error" };
