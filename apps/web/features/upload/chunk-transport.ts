export type SignedPutTarget = { index: number; url: string; headers: Record<string, string> };
export type EncryptedPutErrorCode = "UPLOAD_TARGET_INVALID" | "UPLOAD_URL_EXPIRED" | "UPLOAD_PUT_REJECTED" | "UPLOAD_RETRIES_EXHAUSTED";
export class EncryptedPutError extends Error {
  readonly code: EncryptedPutErrorCode;
  readonly status?: number;
  constructor(code: EncryptedPutErrorCode, status?: number) {
    super(code);
    this.code = code;
    this.status = status;
    this.name = "EncryptedPutError";
  }
}
type Options = {
  targets: readonly SignedPutTarget[];
  allowedStorageOrigins: readonly string[];
  /** Absolute monotonic deadline for the signed PUTs (performance.now units). */
  expiresAt: number;
  fetcher?: typeof fetch;
  now?: () => number;
  wait?: (ms: number, signal: AbortSignal) => Promise<void>;
};

function abortableWait(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", abort);
      resolve();
    }, ms);
    const abort = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
      reject(signal.reason);
    };
    signal.addEventListener("abort", abort, { once: true });
  });
}

function signedTargetOf(target: SignedPutTarget, expected: number, allowed: Set<string>) {
  let url: URL;
  try { url = new URL(target.url); }
  catch { throw new EncryptedPutError("UPLOAD_TARGET_INVALID"); }
  const headers = Object.entries(target.headers).map(([name, value]) => [name.toLowerCase(), value]);
  if (target.index !== expected || !allowed.has(url.origin) || url.protocol !== "https:" ||
      url.username || url.password || url.hash || !url.search ||
      headers.length !== 1 || headers[0][0] !== "content-type" || headers[0][1] !== "application/octet-stream") {
    throw new EncryptedPutError("UPLOAD_TARGET_INVALID");
  }
  // Preserve the exact presigned URL; its query must never be logged.
  return { url: target.url, headers: { "Content-Type": "application/octet-stream" } };
}

export function createEncryptedChunkPut(options: Options) {
  const { fetcher = fetch, now = () => performance.now(), wait = abortableWait, expiresAt } = options;
  const allowed = new Set(options.allowedStorageOrigins);
  if (!options.targets.length || !Number.isFinite(expiresAt)) throw new EncryptedPutError("UPLOAD_TARGET_INVALID");
  const targets = options.targets.map((target, index) => signedTargetOf(target, index, allowed));

  return async (chunk: { index: number; bytes: Uint8Array }, signal: AbortSignal): Promise<void> => {
    signal.throwIfAborted();
    const target = targets[chunk.index];
    if (!Number.isSafeInteger(chunk.index) || !target || chunk.bytes.byteLength < 16) {
      throw new EncryptedPutError("UPLOAD_TARGET_INVALID");
    }
    // One immutable copy per chunk, not per retry. Never call encryption again here.
    const bytes = new Uint8Array(chunk.bytes);
    const delays = [250, 750];
    for (let attempt = 0; attempt <= delays.length; attempt++) {
      signal.throwIfAborted();
      if (now() >= expiresAt) throw new EncryptedPutError("UPLOAD_URL_EXPIRED");
      let response: Response | undefined;
      try {
        response = await fetcher(target.url, {
          method: "PUT", headers: target.headers, body: bytes, signal,
          credentials: "omit", redirect: "error", referrerPolicy: "no-referrer", cache: "no-store",
        });
      } catch { signal.throwIfAborted(); }
      signal.throwIfAborted();
      if (response?.body) void response.body.cancel().catch(() => {});
      if (response?.ok) return;
      const status = response?.status;
      if (status && ![408, 429, 500, 502, 503, 504].includes(status)) {
        throw new EncryptedPutError("UPLOAD_PUT_REJECTED", status);
      }
      if (attempt === delays.length) throw new EncryptedPutError("UPLOAD_RETRIES_EXHAUSTED", status);
      if (now() + delays[attempt] >= expiresAt) throw new EncryptedPutError("UPLOAD_URL_EXPIRED");
      await wait(delays[attempt], signal);
    }
  };
}
