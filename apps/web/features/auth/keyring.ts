import {
  decryptPrivateKeyBundle,
  encryptPrivateKeyBundle,
  exportPublicKeyBundle,
  generateUserKeyPairs,
  type EncryptedPrivateKeyBundle,
  type PublicKeyBundle,
  type UserPrivateKeys,
} from "../../../../packages/crypto/key-vault/src/index";

export type Keyring = PublicKeyBundle & {
  userId: string;
  encryptedPrivateKeyBundle: EncryptedPrivateKeyBundle;
};

/** Prepare the first keyring locally. The caller must use an atomic create-only API;
 * the current keyring upsert endpoint is not safe for first-registration races. */
export async function prepareInitialKeyring(passphrase: string): Promise<PublicKeyBundle & {
  encryptedPrivateKeyBundle: EncryptedPrivateKeyBundle;
}> {
  if (!passphrase) throw new KeyringError("UNLOCK_FAILED");
  const keys = await generateUserKeyPairs();
  const encryptedPrivateKeyBundle = await encryptPrivateKeyBundle(passphrase, keys);
  const publicBundle = await exportPublicKeyBundle(keys);
  return { ...publicBundle, encryptedPrivateKeyBundle };
}

export class KeyringError extends Error {
  readonly code: "NOT_FOUND" | "UNAVAILABLE" | "WRONG_USER" | "UNLOCK_FAILED" | "CONFLICT";
  constructor(code: "NOT_FOUND" | "UNAVAILABLE" | "WRONG_USER" | "UNLOCK_FAILED" | "CONFLICT") {
    super(code);
    this.code = code;
  }
}

function apiUrl(apiBase: string, path: string): URL {
  let base: URL;
  try { base = new URL(apiBase); } catch { throw new KeyringError("UNAVAILABLE"); }
  if (base.protocol !== "https:" && !(base.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(base.hostname))) {
    throw new KeyringError("UNAVAILABLE");
  }
  return new URL(path, base);
}

/** Requires the reviewed create-only endpoint, never the legacy upsert endpoint. */
export async function registerInitialKeyring(apiBase: string, accessToken: string, expectedUserId: string,
  passphrase: string, signal?: AbortSignal, fetcher: typeof fetch = fetch): Promise<Keyring> {
  const url = apiUrl(apiBase, "/v1/keyring/initial");
  signal?.throwIfAborted();
  const prepared = await prepareInitialKeyring(passphrase);
  signal?.throwIfAborted();
  let response: Response;
  try {
    response = await fetcher(url, { method: "POST", headers: {
      Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json",
    }, body: JSON.stringify(prepared), signal, cache: "no-store", credentials: "omit", redirect: "error" });
  } catch { throw new KeyringError("UNAVAILABLE"); }
  if (response.status === 409) throw new KeyringError("CONFLICT");
  if (response.status !== 201) throw new KeyringError("UNAVAILABLE");
  let result: Keyring;
  try { result = await response.json() as Keyring; } catch { throw new KeyringError("UNAVAILABLE"); }
  if (result?.userId !== expectedUserId) throw new KeyringError("WRONG_USER");
  if (result.keyVersion !== prepared.keyVersion || result.encryptionPublicKeyJwk?.n !== prepared.encryptionPublicKeyJwk.n ||
      result.signingPublicKeyJwk?.n !== prepared.signingPublicKeyJwk.n ||
      result.encryptedPrivateKeyBundle?.ciphertext !== prepared.encryptedPrivateKeyBundle.ciphertext) {
    throw new KeyringError("UNAVAILABLE");
  }
  return result;
}

/** Fetch only the authenticated user's existing keyring. Never generate or overwrite a key on error. */
export async function loadKeyring(apiBase: string, accessToken: string, expectedUserId: string, fetcher: typeof fetch = fetch): Promise<Keyring> {
  const url = apiUrl(apiBase, "/v1/keyring/me");
  let response: Response;
  try {
    response = await fetcher(url, {
      headers: { Authorization: `Bearer ${accessToken}` }, cache: "no-store", credentials: "omit", redirect: "error",
    });
  } catch { throw new KeyringError("UNAVAILABLE"); }
  if (response.status === 404) throw new KeyringError("NOT_FOUND");
  if (!response.ok) throw new KeyringError("UNAVAILABLE");
  let result: Keyring;
  try { result = await response.json() as Keyring; } catch { throw new KeyringError("UNAVAILABLE"); }
  if (result?.userId !== expectedUserId) throw new KeyringError("WRONG_USER");
  if (!result.keyVersion || !result.encryptionPublicKeyJwk || !result.signingPublicKeyJwk || !result.encryptedPrivateKeyBundle) {
    throw new KeyringError("UNAVAILABLE");
  }
  return result;
}

export async function unlockKeyring(keyring: Keyring, passphrase: string): Promise<UserPrivateKeys> {
  try { return await decryptPrivateKeyBundle(passphrase, keyring.encryptedPrivateKeyBundle); }
  catch { throw new KeyringError("UNLOCK_FAILED"); }
}
