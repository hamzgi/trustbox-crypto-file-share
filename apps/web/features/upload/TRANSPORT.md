# Encrypted upload PUT transport

`createEncryptedChunkPut` accepts ordered presigned PUT targets, a configured HTTPS storage-origin allowlist, and a monotonic expiry deadline. The caller should use the smaller of the server TTL and any local timeout, measured from **before** the request that obtained the URLs, so request latency does not extend their apparent lifetime.

Calls send encrypted bytes with the signed content type only. Cross-origin redirects, cookies, forwarding bearer tokens, and URL/response-body logging are avoided. Retry only network errors and selected temporary HTTP statuses. Retries send identical ciphertext, never re-encrypt. Permanent errors and expiry stop the upload; this module does not start another upload session. A new upload after failure must use a new session and new FEK. This branch does not call any service by itself.

Run `node --experimental-strip-types --test tests/upload/chunk-transport.test.mjs` (Node 24). Tests use injected fetch and no real storage.
