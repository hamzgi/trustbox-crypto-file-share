import type { FileTrustPinV1 } from "../../../../packages/contracts/src/index";
import { base64, canonicalBytes } from "../../../../packages/crypto/file-encrypt/src/index";
import { copyBuffer, decodeBase64 } from "../../../../packages/crypto/file-encrypt/src/v2";
import type { UserPrivateKeys } from "../../../../packages/crypto/key-vault/src/index";
import type { Keyring } from "./keyring";

type Permission = { id: string; user_id: string; granted_at: string; revoked_at: string | null };
type StoredPin = { account_id: string; permission_id: string; granted_at: string; file_id: string; peer_id: string;
  purpose: FileTrustPinV1["purpose"]; fingerprint: string; signing_key_version: string; signature: string };
export type RememberedPeer = { peerId: string; fingerprint: string; purpose: FileTrustPinV1["purpose"] };

type Config = { userId: string; token: string; supabaseUrl: string; supabaseKey: string; keys: UserPrivateKeys; keyring: Keyring };
const payload = (p: StoredPin): FileTrustPinV1 => ({ version: 1, accountId: p.account_id, permissionId: p.permission_id,
  grantedAt: p.granted_at, fileId: p.file_id, peerId: p.peer_id, purpose: p.purpose,
  fingerprint: p.fingerprint, signingKeyVersion: p.signing_key_version });

export class FileTrustService {
  private readonly config: Config;
  constructor(config: Config) { this.config = config; }
  private async request(path: string, signal: AbortSignal, body?: unknown, prefer?: string): Promise<unknown> {
    const response = await fetch(new URL(path, this.config.supabaseUrl), {
      method: body === undefined ? "GET" : "POST", signal, credentials: "omit", redirect: "error", cache: "no-store",
      headers: { apikey: this.config.supabaseKey, Authorization: `Bearer ${this.config.token}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }), ...(prefer ? { Prefer: prefer } : {}) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (!response.ok) throw new Error("TRUST_STORE_UNAVAILABLE");
    const text = await response.text();
    return text ? JSON.parse(text) : null;
  }
  private async publicKey(): Promise<CryptoKey> {
    const ownPublicKey = await crypto.subtle.importKey("jwk", this.config.keyring.signingPublicKeyJwk,
      { name: "RSA-PSS", hash: "SHA-256" }, false, ["verify"]);
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const signed = await crypto.subtle.sign({ name: "RSA-PSS", saltLength: 32 }, this.config.keys.signingPrivateKey, challenge);
    if (!await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 32 }, ownPublicKey, signed, challenge)) throw new Error("TRUST_KEY_MISMATCH");
    return ownPublicKey;
  }
  private async permissions(fileId: string, owned: boolean, signal: AbortSignal): Promise<Permission[]> {
    const result = owned
      ? await this.request("/rest/v1/rpc/list_file_permissions", signal, { p_file_id: fileId })
      : await this.request(`/rest/v1/file_permissions?select=id,user_id,granted_at,revoked_at&file_id=eq.${encodeURIComponent(fileId)}`, signal);
    if (!Array.isArray(result)) throw new Error("TRUST_STORE_UNAVAILABLE");
    return result.filter((row): row is Permission => !!row && typeof row.id === "string" && typeof row.user_id === "string" &&
      typeof row.granted_at === "string" && row.revoked_at === null);
  }
  async read(fileId: string, owned: boolean, ownerId: string, signal: AbortSignal): Promise<RememberedPeer[]> {
    const [active, rows, key] = await Promise.all([
      this.permissions(fileId, owned, signal),
      this.request(`/rest/v1/file_trust_pins?select=*&file_id=eq.${encodeURIComponent(fileId)}`, signal),
      this.publicKey(),
    ]);
    if (!Array.isArray(rows)) throw new Error("TRUST_STORE_UNAVAILABLE");
    const expectedPurpose = owned ? "recipient_encryption" : "sender_signing";
    const out: RememberedPeer[] = [];
    for (const value of rows) {
      const p = value as StoredPin;
      const grant = active.find(r => r.id === p.permission_id && r.granted_at === p.granted_at);
      if (!grant || p.account_id !== this.config.userId || p.file_id !== fileId || p.purpose !== expectedPurpose ||
          p.signing_key_version !== this.config.keyring.keyVersion || p.peer_id !== (owned ? grant.user_id : ownerId)) continue;
      try {
        decodeBase64(p.fingerprint, 32);
        const valid = await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 32 }, key,
          copyBuffer(decodeBase64(p.signature, 384)), copyBuffer(canonicalBytes(payload(p))));
        if (valid) out.push({ peerId: p.peer_id, fingerprint: p.fingerprint, purpose: p.purpose });
      } catch { /* Ignore invalid or tampered records; never trust them as defaults. */ }
    }
    return out;
  }
  async remember(fileId: string, owned: boolean, peerId: string, fingerprint: string, signal: AbortSignal): Promise<void> {
    decodeBase64(fingerprint, 32);
    await this.publicKey();
    const active = await this.permissions(fileId, owned, signal);
    const grant = active.find(row => row.user_id === (owned ? peerId : this.config.userId));
    if (!grant) throw new Error("TRUST_PERMISSION_INACTIVE");
    const p: StoredPin = { account_id: this.config.userId, permission_id: grant.id, granted_at: grant.granted_at,
      file_id: fileId, peer_id: peerId, purpose: owned ? "recipient_encryption" : "sender_signing", fingerprint,
      signing_key_version: this.config.keyring.keyVersion, signature: "" };
    p.signature = base64(new Uint8Array(await crypto.subtle.sign({ name: "RSA-PSS", saltLength: 32 },
      this.config.keys.signingPrivateKey, copyBuffer(canonicalBytes(payload(p))))));
    await this.request("/rest/v1/file_trust_pins?on_conflict=account_id,permission_id,granted_at,purpose", signal, p,
      "resolution=merge-duplicates,return=minimal");
  }
}
