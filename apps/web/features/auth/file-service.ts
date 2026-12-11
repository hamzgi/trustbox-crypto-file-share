import type { FileManifestV2, MetadataEnvelopeV2 } from "../../../../packages/contracts/src/index";
import { MVP_MAX_PLAINTEXT_FILE_BYTES } from "../../../../packages/contracts/src/index";
import type { UserPrivateKeys } from "../../../../packages/crypto/key-vault/src/index";
import { base64, canonicalBytes, DEFAULT_CHUNK_SIZE_BYTES } from "../../../../packages/crypto/file-encrypt/src/index";
import { copyBuffer, decodeBase64, encryptFileV2 } from "../../../../packages/crypto/file-encrypt/src/v2";
import { verifyDownloadV2 } from "../../../../packages/crypto/file-verify/src/v2";
import { rewrapFekV2 } from "../../../../packages/crypto/key-wrap/src/v2";
import { createEncryptedChunkPut, type SignedPutTarget } from "../upload/chunk-transport";
import type { Keyring } from "./keyring";

type FileRow = { fileId: string; ownerId: string; plainSize: number; createdAt: string };
export const FILE_PAGE_SIZE = 50;
type Descriptor = { fileId: string; signerUserId: string; signerKeyVersion: string; signingPublicKeyJwk: JsonWebKey;
  manifest: FileManifestV2; manifestBytes: string; signature: string; encryptedFek: string; recipientKeyVersion: string;
  metadataEnvelope: MetadataEnvelopeV2; expiresIn: number; chunks: { index: number; url: string }[] };
type ServiceConfig = { apiBase: string; supabaseUrl: string; supabaseKey: string; storageOrigin: string;
  token: string; userId: string; keys: UserPrivateKeys; keyring: Keyring };

const loopbackHost = (hostname: string) => hostname === "localhost" || hostname === "127.0.0.1";
export function allowedSupabaseUrl(value: string, pageUrl?: string): boolean {
  try {
    const target = new URL(value);
    if (target.username || target.password) return false;
    if (target.protocol === "https:") return true;
    if (target.protocol !== "http:" || !loopbackHost(target.hostname) || !pageUrl) return false;
    const page = new URL(pageUrl);
    return (page.protocol === "http:" || page.protocol === "https:") && loopbackHost(page.hostname);
  } catch { return false; }
}

export function storageOrigin(value: string): string {
  const parsed = new URL(value);
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.pathname !== "/" || parsed.search || parsed.hash) throw new Error("INVALID_STORAGE_ORIGIN");
  return parsed.origin;
}
export function checkedStorageUrl(value: string, origin: string): string {
  const parsed = new URL(value);
  if (parsed.protocol !== "https:" || parsed.origin !== origin || parsed.username || parsed.password || parsed.hash || !parsed.search) throw new Error("INVALID_STORAGE_URL");
  return value;
}
export async function keyFingerprint(jwk: JsonWebKey): Promise<string> {
  if (jwk.kty !== "RSA" || typeof jwk.e !== "string" || typeof jwk.n !== "string" || !jwk.e || !jwk.n || "d" in jwk) throw new Error("INVALID_PUBLIC_KEY");
  return base64(new Uint8Array(await crypto.subtle.digest("SHA-256", copyBuffer(canonicalBytes({ e: jwk.e, kty: "RSA", n: jwk.n })))));
}
export function safeFilename(value: unknown): string {
  if (typeof value !== "string") throw new Error("INVALID_FILENAME");
  const name = value.replace(/[\u0000-\u001f\u007f/\\<>:"|?*]/g, "_").trim().replace(/[. ]+$/, "");
  return name && name !== "." && name !== ".." ? name.slice(0, 255) : "download";
}

export class FileService {
  readonly origin: string;
  private readonly api: URL;
  private readonly supabase: URL;
  private readonly config: ServiceConfig;
  constructor(config: ServiceConfig) {
    this.config = config;
    this.origin = storageOrigin(config.storageOrigin);
    this.api = new URL(config.apiBase);
    this.supabase = new URL(config.supabaseUrl);
    if ((this.api.protocol !== "https:" && !(this.api.protocol === "http:" && ["localhost", "127.0.0.1"].includes(this.api.hostname))) ||
        !allowedSupabaseUrl(config.supabaseUrl, typeof window === "undefined" ? undefined : window.location.href)) throw new Error("INVALID_API_ORIGIN");
  }
  private async request<T>(path: string, signal: AbortSignal, body?: unknown): Promise<T> {
    const response = await fetch(new URL(path, this.api), { method: body === undefined ? "GET" : "POST",
      headers: { Authorization: `Bearer ${this.config.token}`, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body), signal, cache: "no-store", credentials: "omit", redirect: "error" });
    if (!response.ok) throw new Error("API_REQUEST_FAILED");
    return response.json() as Promise<T>;
  }
  async listPage(signal: AbortSignal, offset = 0): Promise<{ files: FileRow[]; hasNext: boolean }> {
    if (!Number.isSafeInteger(offset) || offset < 0) throw new Error("INVALID_PAGE_OFFSET");
    const result = await this.request<{ files: FileRow[] }>(`/v1/files?limit=${FILE_PAGE_SIZE + 1}&offset=${offset}`, signal);
    if (!Array.isArray(result.files)) throw new Error("INVALID_FILE_LIST");
    return { files: result.files.slice(0, FILE_PAGE_SIZE), hasNext: result.files.length > FILE_PAGE_SIZE };
  }
  async list(signal: AbortSignal): Promise<FileRow[]> {
    return (await this.listPage(signal)).files;
  }
  async revoke(fileId: string, recipientId: string, signal: AbortSignal): Promise<void> {
    const path = `/v1/files/${encodeURIComponent(fileId)}/permissions/${encodeURIComponent(recipientId)}`;
    const response = await fetch(new URL(path, this.api), { method: "DELETE",
      headers: { Authorization: `Bearer ${this.config.token}` }, signal, cache: "no-store",
      credentials: "omit", redirect: "error" });
    if (response.status !== 204) throw new Error("API_REQUEST_FAILED");
  }
  async upload(file: File, signal: AbortSignal, progress: (done: number, total: number) => void): Promise<void> {
    if (!Number.isSafeInteger(file.size) || file.size < 0) throw new Error("INVALID_FILE_SIZE");
    if (file.size > MVP_MAX_PLAINTEXT_FILE_BYTES) throw new Error("FILE_TOO_LARGE");
    const chunkCount = Math.max(1, Math.ceil(file.size / DEFAULT_CHUNK_SIZE_BYTES));
    const started = performance.now();
    const session = await this.request<{ fileId: string; uploadId: string; expiresIn: number; chunks: SignedPutTarget[] }>("/v1/uploads", signal,
      { plainSize: file.size, chunkSize: DEFAULT_CHUNK_SIZE_BYTES, chunkCount });
    if (!Number.isFinite(session.expiresIn) || session.expiresIn <= 0 || session.chunks.length !== chunkCount) throw new Error("INVALID_UPLOAD_SESSION");
    const put = createEncryptedChunkPut({ targets: session.chunks, allowedStorageOrigins: [this.origin], expiresAt: started + session.expiresIn * 1000 });
    const ownerPublicKey = await crypto.subtle.importKey("jwk", this.config.keyring.encryptionPublicKeyJwk, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
    const artifact = await encryptFileV2({ file, fileId: session.fileId, signingKeyId: this.config.keyring.keyVersion,
      signingKey: this.config.keys.signingPrivateKey, recipientPublicKey: ownerPublicKey,
      metadata: canonicalBytes({ filename: file.name }), signal, onProgress: progress,
      onChunk: async chunk => put(chunk, signal) });
    let result: { fileId: string };
    try {
      result = await this.request<{ fileId: string }>(`/v1/uploads/${encodeURIComponent(session.uploadId)}/complete`, signal,
        { ...artifact, recipientKeyVersion: this.config.keyring.keyVersion });
    } catch { throw new Error("UPLOAD_FINALIZE_UNCERTAIN"); }
    if (result.fileId !== session.fileId) throw new Error("UPLOAD_FINALIZE_MISMATCH");
  }
  private async descriptor(fileId: string, signal: AbortSignal): Promise<Descriptor> {
    const result = await this.request<Descriptor>(`/v1/files/${encodeURIComponent(fileId)}/download`, signal);
    if (result.fileId !== fileId || result.recipientKeyVersion !== this.config.keyring.keyVersion ||
        !Array.isArray(result.chunks) || result.chunks.length !== result.manifest.chunkCount) throw new Error("INVALID_DOWNLOAD");
    return result;
  }
  private async recipientPublicKey(recipientId: string, fingerprint: string, signal: AbortSignal): Promise<{ jwk: JsonWebKey; version: string }> {
    const response = await fetch(new URL("/rest/v1/rpc/get_recipient_public_key", this.supabase), {
      method: "POST", headers: { Authorization: `Bearer ${this.config.token}`, apikey: this.config.supabaseKey, "Content-Type": "application/json" },
      body: JSON.stringify({ p_user_id: recipientId }), signal, cache: "no-store", credentials: "omit", redirect: "error" });
    if (!response.ok) throw new Error("RECIPIENT_LOOKUP_FAILED");
    const rows = await response.json() as { user_id: string; key_version: string; encryption_public_key_jwk: JsonWebKey }[];
    if (!Array.isArray(rows) || rows.length !== 1 || rows[0].user_id !== recipientId || !rows[0].key_version ||
        await keyFingerprint(rows[0].encryption_public_key_jwk) !== fingerprint.trim()) throw new Error("RECIPIENT_FINGERPRINT_MISMATCH");
    return { jwk: rows[0].encryption_public_key_jwk, version: rows[0].key_version };
  }
  async verifyRecipientFingerprint(recipientId: string, fingerprint: string, signal: AbortSignal): Promise<void> {
    await this.recipientPublicKey(recipientId, fingerprint, signal);
  }
  async share(fileId: string, recipientId: string, fingerprint: string, signal: AbortSignal): Promise<void> {
    const d = await this.descriptor(fileId, signal);
    if (d.signerUserId !== this.config.userId || d.signerKeyVersion !== this.config.keyring.keyVersion ||
        d.manifest.formatVersion !== 2 || d.manifest.fileId !== fileId || d.manifest.signingKeyId !== d.signerKeyVersion) throw new Error("NOT_OWNER");
    const ownSigningKey = await crypto.subtle.importKey("jwk", this.config.keyring.signingPublicKeyJwk, { name: "RSA-PSS", hash: "SHA-256" }, false, ["verify"]);
    const bytes = canonicalBytes(d.manifest);
    if (base64(bytes) !== d.manifestBytes || !await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 32 }, ownSigningKey,
      copyBuffer(decodeBase64(d.signature, 384)), copyBuffer(bytes))) throw new Error("INVALID_SIGNATURE");
    const recipientKey = await this.recipientPublicKey(recipientId, fingerprint, signal);
    const recipient = await crypto.subtle.importKey("jwk", recipientKey.jwk, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
    const encryptedFek = await rewrapFekV2(d.encryptedFek, this.config.keys.encryptionPrivateKey, recipient);
    signal.throwIfAborted();
    await this.request(`/v1/files/${encodeURIComponent(fileId)}/permissions`, signal,
      { recipientUserId: recipientId, recipientKeyVersion: recipientKey.version, encryptedFek });
  }
  async download(fileId: string, senderId: string, fingerprint: string, signal: AbortSignal): Promise<{ blob: Blob; filename: string }> {
    const d = await this.descriptor(fileId, signal);
    if (d.signerUserId !== senderId || await keyFingerprint(d.signingPublicKeyJwk) !== fingerprint.trim()) throw new Error("SIGNER_FINGERPRINT_MISMATCH");
    const signingKey = await crypto.subtle.importKey("jwk", d.signingPublicKeyJwk, { name: "RSA-PSS", hash: "SHA-256" }, false, ["verify"]);
    const urls = d.chunks.map((chunk, index) => {
      if (chunk.index !== index) throw new Error("INVALID_CHUNK_ORDER");
      return checkedStorageUrl(chunk.url, this.origin);
    });
    const result = await verifyDownloadV2({ descriptor: d, trustedSigner: { userId: senderId, signingKeyId: d.signerKeyVersion, publicKey: signingKey },
      recipientPrivateKey: this.config.keys.encryptionPrivateKey, signal,
      fetchChunk: async index => {
        const response = await fetch(urls[index], { signal, credentials: "omit", redirect: "error", referrerPolicy: "no-referrer", cache: "no-store" });
        if (!response.ok) throw new Error("CHUNK_FETCH_FAILED");
        return response.arrayBuffer();
      } });
    try {
      const metadata = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(result.metadata)) as { filename?: unknown };
      return { blob: result.blob, filename: safeFilename(metadata.filename) };
    } finally { result.metadata.fill(0); }
  }
}
