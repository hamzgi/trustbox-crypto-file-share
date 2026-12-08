import type { EncryptedChunk, FromUploadWorker, UploadWorkerResult, WorkerStart } from "./worker-protocol";

export interface WorkerUploadOptions extends Omit<WorkerStart, "kind"> {
  putChunk(chunk: EncryptedChunk, signal: AbortSignal): Promise<void>;
  onProgress?(completedBytes: number, totalBytes: number): void;
  signal?: AbortSignal;
}

export function encryptWithWorker(
  options: WorkerUploadOptions,
  createWorker: () => Worker = () => new Worker(new URL("./encryption.worker.ts", import.meta.url), { type: "module" }),
): Promise<UploadWorkerResult> {
  const { putChunk, onProgress, signal, file, fileId, signingKey, signingKeyId, ownerPublicKey } = options;
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new DOMException("Upload cancelled", "AbortError")); return; }
    const worker = createWorker();
    const transfer = new AbortController();
    let settled = false;
    let pending = false;
    let nextIndex = 0;
    const finish = (error: Error | null, result?: UploadWorkerResult) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", abort);
      worker.onmessage = worker.onerror = worker.onmessageerror = null;
      transfer.abort();
      worker.terminate();
      if (error) reject(error);
      else resolve(result!);
    };
    const abort = () => finish(new DOMException("Upload cancelled", "AbortError"));
    signal?.addEventListener("abort", abort, { once: true });
    worker.onerror = worker.onmessageerror = () => finish(new Error("UPLOAD_WORKER_FAILED"));
    worker.onmessage = async ({ data }: MessageEvent<FromUploadWorker>) => {
      if (settled) return;
      try {
        switch (data.kind) {
          case "chunk": {
            if (pending || data.index !== nextIndex || data.entry.index !== nextIndex) {
              finish(new Error("UPLOAD_WORKER_PROTOCOL_ERROR")); return;
            }
            pending = true;
            try {
              await putChunk({ index: data.index, bytes: data.bytes, entry: data.entry }, transfer.signal);
            } catch {
              if (!settled) finish(new Error("UPLOAD_CHUNK_FAILED"));
              return;
            }
            if (settled) return;
            pending = false;
            nextIndex++;
            worker.postMessage({ kind: "ack", index: data.index });
            return;
          }
          case "progress": onProgress?.(data.completedBytes, data.totalBytes); return;
          case "done":
            if (pending || data.manifest.chunkCount !== nextIndex || !nextIndex) {
              finish(new Error("UPLOAD_WORKER_PROTOCOL_ERROR")); return;
            }
            finish(null, { manifest: data.manifest, signature: data.signature, encryptedFek: data.encryptedFek });
            return;
          case "error": finish(new Error("UPLOAD_ENCRYPTION_FAILED")); return;
          default: finish(new Error("UPLOAD_WORKER_PROTOCOL_ERROR"));
        }
      } catch {
        finish(new Error("UPLOAD_WORKER_FAILED"));
      }
    };
    try {
      worker.postMessage({ kind: "start", file, fileId, signingKey, signingKeyId, ownerPublicKey });
    } catch {
      finish(new Error("UPLOAD_WORKER_FAILED"));
    }
  });
}
