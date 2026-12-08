import { base64 } from "../../file-encrypt/src/index";
import { checkRsa, copyBuffer, decodeBase64 } from "../../file-encrypt/src/v2";

/** Rewrap only after the caller independently verifies the recipient's public key. */
export async function rewrapFekV2(encryptedFek: string, ownerPrivateKey: CryptoKey, recipientPublicKey: CryptoKey): Promise<string> {
  checkRsa(ownerPrivateKey, "RSA-OAEP", "private", "decrypt");
  checkRsa(recipientPublicKey, "RSA-OAEP", "public", "encrypt");
  const raw = new Uint8Array(await crypto.subtle.decrypt({ name: "RSA-OAEP" }, ownerPrivateKey, copyBuffer(decodeBase64(encryptedFek, 384))));
  try {
    if (raw.length !== 32) throw new Error("INVALID_FILE_KEY");
    return base64(new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, recipientPublicKey, raw)));
  } finally { raw.fill(0); }
}
