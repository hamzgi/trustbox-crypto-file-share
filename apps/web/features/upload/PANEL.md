# Encrypted upload panel

`UploadPanel` is a reusable client component. It is not linked from the public homepage; mount it behind the PM's authenticated app shell with an approved `UploadIntegration`. The session orchestrator sends file size and chunk count at creation, then sends ciphertext through the PUT adapter, and finalizes only after the worker returns its signed artifact. It does not send the plaintext filename, unlocked keys, or the raw FEK to a service.

This branch is stacked on the upload Worker and signed PUT transport. The adapter boundary is intentionally unbound to live services. Before wiring it, A/B/C/PM must agree on:

| Item | Merged encryption / C PR #4 | B backend candidate |
| --- | --- | --- |
| PSS input | SHA-256 digest of canonical manifest passed to Web Crypto PSS | Canonical manifest bytes passed directly to PSS |
| Empty files | One zero-length plaintext chunk with a 16-byte GCM tag | Upload session size calculation expects zero chunks for zero bytes |
| File metadata | File FEK is currently chunk-only, no metadata envelope | Requires encrypted metadata envelope and signed metadataSha256 |
| PUT expiry | Retry exact ciphertext within same signed URL window | Initial URLs default to 120 seconds; refresh/resume endpoint is not in the current contract |

Do not add a fallback that silently tries both signature formats. Publish an explicit shared version/contract, then add a browser-to-API cross-team test vector and test in an isolated environment. PM supplies browser auth/unlocked key custody; B supplies the reviewed live adapter/service; C reviews compatibility with download verification. Until then tests use a fake session boundary and storage.
