/**
 * PM-owned browser-only key lifecycle module.
 *
 * Private keys are exportable only so they can immediately be wrapped in an
 * AES-GCM bundle. Callers must never persist the returned private keys or a
 * plaintext private-key payload.
 */

export const KEY_VAULT_CONTRACT_VERSION = 1;
export const PBKDF2_ITERATIONS = 600_000;
export const PBKDF2_SALT_BYTES = 16;
export const AES_GCM_IV_BYTES = 12;
export const RSA_MODULUS_LENGTH = 3072;

export type Base64 = string;

export interface KeyDerivationParameters {
  algorithm: "PBKDF2";
  hash: "SHA-256";
  iterations: number;
  salt: Base64;
}

export interface EncryptedPrivateKeyBundle {
  formatVersion: typeof KEY_VAULT_CONTRACT_VERSION;
  kdf: KeyDerivationParameters;
  iv: Base64;
  ciphertext: Base64;
}

export interface PublicKeyBundle {
  encryptionPublicKeyJwk: JsonWebKey;
  signingPublicKeyJwk: JsonWebKey;
  keyVersion: string;
}

export interface UserKeyPairs {
  encryption: CryptoKeyPair;
  signing: CryptoKeyPair;
}

export interface UserPrivateKeys {
  encryptionPrivateKey: CryptoKey;
  signingPrivateKey: CryptoKey;
}

interface PrivateKeyPayload {
  formatVersion: typeof KEY_VAULT_CONTRACT_VERSION;
  encryptionPrivateKeyPkcs8: Base64;
  signingPrivateKeyPkcs8: Base64;
}

function requireWebCrypto(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error("TrustBox key operations require the Web Crypto API in a secure browser context.");
  }

  return globalThis.crypto.subtle;
}

function randomBytes(length: number): Uint8Array {
  if (!globalThis.crypto?.getRandomValues) {
    throw new Error("TrustBox key operations require crypto.getRandomValues().");
  }

  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function toBase64(bytes: Uint8Array): Base64 {
  let binary = "";
  const chunkSize = 0x8000;

  for (let start = 0; start < bytes.length; start += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(start, start + chunkSize));
  }

  return btoa(binary);
}

function fromBase64(value: Base64): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  return bytes;
}

function encodeJson(value: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(value));
}

function decodeJson<T>(value: ArrayBuffer): T {
  return JSON.parse(new TextDecoder().decode(value)) as T;
}

async function deriveKek(password: string, kdf: KeyDerivationParameters): Promise<CryptoKey> {
  if (password.length === 0) {
    throw new Error("A non-empty password is required to unlock the private-key bundle.");
  }

  const subtle = requireWebCrypto();
  const passwordMaterial = await subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );

  return subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: kdf.hash,
      salt: toArrayBuffer(fromBase64(kdf.salt)),
      iterations: kdf.iterations,
    },
    passwordMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function generateUserKeyPairs(): Promise<UserKeyPairs> {
  const subtle = requireWebCrypto();
  const encryption = await subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: RSA_MODULUS_LENGTH, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["encrypt", "decrypt"],
  ) as CryptoKeyPair;
  const signing = await subtle.generateKey(
    { name: "RSA-PSS", modulusLength: RSA_MODULUS_LENGTH, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;

  return { encryption, signing };
}

export async function exportPublicKeyBundle(keyPairs: UserKeyPairs, keyVersion = "v1"): Promise<PublicKeyBundle> {
  const subtle = requireWebCrypto();

  return {
    encryptionPublicKeyJwk: await subtle.exportKey("jwk", keyPairs.encryption.publicKey),
    signingPublicKeyJwk: await subtle.exportKey("jwk", keyPairs.signing.publicKey),
    keyVersion,
  };
}

export async function encryptPrivateKeyBundle(
  password: string,
  keyPairs: UserKeyPairs,
  iterations = PBKDF2_ITERATIONS,
): Promise<EncryptedPrivateKeyBundle> {
  if (iterations < PBKDF2_ITERATIONS) {
    throw new Error(`PBKDF2 iterations must be at least ${PBKDF2_ITERATIONS}.`);
  }

  const subtle = requireWebCrypto();
  const kdf: KeyDerivationParameters = {
    algorithm: "PBKDF2",
    hash: "SHA-256",
    iterations,
    salt: toBase64(randomBytes(PBKDF2_SALT_BYTES)),
  };
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const payload: PrivateKeyPayload = {
    formatVersion: KEY_VAULT_CONTRACT_VERSION,
    encryptionPrivateKeyPkcs8: toBase64(new Uint8Array(await subtle.exportKey("pkcs8", keyPairs.encryption.privateKey))),
    signingPrivateKeyPkcs8: toBase64(new Uint8Array(await subtle.exportKey("pkcs8", keyPairs.signing.privateKey))),
  };
  const kek = await deriveKek(password, kdf);
  const ciphertext = await subtle.encrypt({ name: "AES-GCM", iv }, kek, encodeJson(payload));

  return {
    formatVersion: KEY_VAULT_CONTRACT_VERSION,
    kdf,
    iv: toBase64(iv),
    ciphertext: toBase64(new Uint8Array(ciphertext)),
  };
}

export async function decryptPrivateKeyBundle(
  password: string,
  bundle: EncryptedPrivateKeyBundle,
): Promise<UserPrivateKeys> {
  if (bundle.formatVersion !== KEY_VAULT_CONTRACT_VERSION || bundle.kdf.algorithm !== "PBKDF2" || bundle.kdf.hash !== "SHA-256") {
    throw new Error("Unsupported private-key bundle format.");
  }

  const subtle = requireWebCrypto();
  const kek = await deriveKek(password, bundle.kdf);
  const plaintext = await subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(bundle.iv) },
    kek,
    toArrayBuffer(fromBase64(bundle.ciphertext)),
  );
  const payload = decodeJson<PrivateKeyPayload>(plaintext);

  if (payload.formatVersion !== KEY_VAULT_CONTRACT_VERSION) {
    throw new Error("Private-key bundle payload version does not match.");
  }

  const encryptionPrivateKey = await subtle.importKey(
    "pkcs8",
    toArrayBuffer(fromBase64(payload.encryptionPrivateKeyPkcs8)),
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["decrypt"],
  );
  const signingPrivateKey = await subtle.importKey(
    "pkcs8",
    toArrayBuffer(fromBase64(payload.signingPrivateKeyPkcs8)),
    { name: "RSA-PSS", hash: "SHA-256" },
    true,
    ["sign"],
  );

  return {
    encryptionPrivateKey,
    signingPrivateKey,
  };
}
