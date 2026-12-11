/**
 * Shared contracts only. Runtime API clients and crypto implementations live
 * in feature-owned packages. Change this file through a contract PR.
 */

export type Base64 = string;

/** Proposed MVP plaintext file size cap; actual memory usage may be higher. */
export const MVP_MAX_PLAINTEXT_FILE_BYTES = 64 * 1024 * 1024;

export interface PublicKeyBundle {
  encryptionPublicKeyJwk: JsonWebKey;
  signingPublicKeyJwk: JsonWebKey;
  keyVersion: string;
}

export interface KeyDerivationParameters {
  algorithm: "PBKDF2";
  hash: "SHA-256";
  iterations: number;
  salt: Base64;
}

/** Opaque to the API: the private keys are encrypted in the browser. */
export interface EncryptedPrivateKeyBundle {
  formatVersion: 1;
  kdf: KeyDerivationParameters;
  iv: Base64;
  ciphertext: Base64;
}

export interface EncryptedChunkManifestEntry {
  index: number;
  iv: Base64;
  cipherSha256: Base64;
}

export interface FileManifest {
  formatVersion: 1;
  fileId: string;
  chunkSize: number;
  plainSize: number;
  chunkCount: number;
  chunks: EncryptedChunkManifestEntry[];
  signingKeyId: string;
}

export interface UploadRequest {
  plainSize: number;
  chunkSize: 8388608;
  chunkCount: number;
}

export interface MetadataEnvelope { iv: Base64; ciphertext: Base64 }
export interface UploadCompleteRequest {
  manifest: FileManifestV2;
  manifestBytes: Base64;
  signature: Base64;
  encryptedFek: Base64;
  recipientKeyVersion: string;
  metadataEnvelope: MetadataEnvelope;
}

export interface UploadSessionResponse {
  fileId: string;
  uploadId: string;
  expiresAt: string;
  expiresIn: number;
  chunks: { index: number; url: string; headers: Record<string, string> }[];
}

export interface FileListItem {
  fileId: string;
  ownerId: string;
  status: "ready";
  plainSize: number;
  createdAt: string;
}

export interface DownloadResponse extends UploadCompleteRequest {
  fileId: string;
  signerUserId: string;
  signerKeyVersion: string;
  signingPublicKeyJwk: JsonWebKey;
  expiresIn: number;
  chunks: { index: number; url: string }[];
}

/** Proposed v2 file format; key-vault bundle formatVersion remains 1. */
export interface MetadataEnvelopeV2 {
  iv: Base64;
  ciphertext: Base64;
}

export interface FileManifestV2 {
  formatVersion: 2;
  fileId: string;
  chunkSize: number;
  plainSize: number;
  chunkCount: number;
  chunks: EncryptedChunkManifestEntry[];
  signingKeyId: string;
  metadataSha256: Base64;
}

/** Contract proposal only: endpoint and clients require coordinated v2 work. */
export interface CompleteUploadRequestV2 {
  manifest: FileManifestV2;
  manifestBytes: Base64;
  signature: Base64;
  encryptedFek: Base64;
  recipientKeyVersion: string;
  metadataEnvelope: MetadataEnvelopeV2;
}

export interface FilePermissionEnvelope {
  fileId: string;
  recipientUserId: string;
  encryptedFek: Base64;
  recipientKeyVersion: string;
}

/** A per-file, per-permission identity confirmation signed by the account holder. */
export interface FileTrustPinV1 {
  version: 1;
  accountId: string;
  fileId: string;
  permissionId: string;
  grantedAt: string;
  peerId: string;
  purpose: "recipient_encryption" | "sender_signing";
  fingerprint: string;
  signingKeyVersion: string;
}
