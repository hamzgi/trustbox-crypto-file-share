import { base64, encryptFile } from "../../../../packages/crypto/file-encrypt/src/index";
import type { FromUploadWorker, ToUploadWorker, WorkerStart } from "./worker-protocol";

/** One upload per worker. A chunk is handed off only once, and the next
 * chunk is not encrypted until the consumer acknowledges a successful PUT. */
export function createWorkerHandler(send: (message: FromUploadWorker, transfer?: Transferable[]) => void) {
  let started = false;
  let pending: { index: number; acknowledge: () => void } | undefined;

  async function run(input: WorkerStart) {
    try {
      const key = await crypto.subtle.importKey(
        "jwk", input.ownerPublicKey, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"],
      );
      if ((key.algorithm as RsaHashedKeyAlgorithm).modulusLength !== 3072) throw new Error("INVALID_OWNER_KEY");
      const result = await encryptFile({
        file: input.file,
        fileId: input.fileId,
        signingKey: input.signingKey,
        signingKeyId: input.signingKeyId,
        async wrapFek(fek) {
          const raw = new Uint8Array(await crypto.subtle.exportKey("raw", fek));
          try {
            return base64(new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, key, raw)));
          } finally { raw.fill(0); }
        },
        onChunk(chunk) {
          return new Promise<void>(acknowledge => {
            pending = { index: chunk.index, acknowledge };
            send({ kind: "chunk", ...chunk }, [chunk.bytes.buffer as ArrayBuffer]);
          });
        },
        onProgress(completedBytes, totalBytes) {
          send({ kind: "progress", completedBytes, totalBytes });
        },
      });
      send({ kind: "done", ...result });
    } catch {
      pending = undefined;
      send({ kind: "error" });
    }
  }

  return (message: ToUploadWorker) => {
    if (message.kind === "ack") {
      if (pending?.index !== message.index) return;
      const { acknowledge } = pending;
      pending = undefined;
      acknowledge();
    } else if (message.kind === "start" && !started) {
      started = true;
      void run(message);
    }
  };
}
