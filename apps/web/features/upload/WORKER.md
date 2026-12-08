# Upload encryption Worker

Client-side worker entry: `encryptWithWorker(options)` in `worker-client.ts`.

- Start with a server-assigned file ID and the owner's registered RSA-OAEP JWK and unlocked RSA-PSS signing key from the PM-managed key flow. Never get a trusted public key out of a downloaded payload.
- A fresh FEK is generated inside the worker. The worker wraps only the owner's copy (RSA-OAEP/SHA-256, 3072-bit) and sends out only ciphertext chunks, public manifest metadata, signature and wrapped FEK. B owns additional recipient permissions and wrapping.
- Each transferred chunk is acknowledged only after `putChunk` succeeds; retries must reuse that buffer. Cancellation terminates the worker and aborts the in-flight transport. A cancelled worker cannot resume, and restarting requires a new upload session. Progress is acknowledged plaintext bytes, not finalization.
- This branch preserves the already merged A protocol used by C in PR #4 (including PSS over the digest and the single authenticated empty chunk). It does not choose a backend wire format, implement metadata envelopes, or connect to R2/Supabase.

Verification from the repo root, Node 24:

```powershell
node --experimental-strip-types --test tests/upload/file-encrypt.test.mjs tests/upload/upload-worker.test.mjs
```

The worker tests use Node worker_threads with structured cloning and real Web Crypto; run a browser/production-build smoke separately after wiring the feature into a UI.
