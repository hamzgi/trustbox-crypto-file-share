import './register-types.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateUserKeyPairs, encryptPrivateKeyBundle, exportPublicKeyBundle } from '../../packages/crypto/key-vault/src/index.ts';
const { loadKeyring, unlockKeyring, prepareInitialKeyring, registerInitialKeyring } = await import('../../apps/web/features/auth/keyring.ts');

test('loads only the authenticated keyring and unlocks locally', async () => {
  const pairs = await generateUserKeyPairs();
  const ring = { userId: 'alice', ...await exportPublicKeyBundle(pairs),
    encryptedPrivateKeyBundle: await encryptPrivateKeyBundle('a separate key passphrase', pairs) };
  const fetcher = async (url, init) => {
    assert.equal(url.href, 'https://api.example.test/v1/keyring/me');
    assert.equal(init.headers.Authorization, 'Bearer sample-token');
    assert.equal(init.redirect, 'error');
    return Response.json(ring);
  };
  const loaded = await loadKeyring('https://api.example.test', 'sample-token', 'alice', fetcher);
  const keys = await unlockKeyring(loaded, 'a separate key passphrase');
  assert.equal(keys.signingPrivateKey.type, 'private');
  await assert.rejects(unlockKeyring(loaded, 'wrong'), {code:'UNLOCK_FAILED'});
  await assert.rejects(loadKeyring('https://api.example.test', 'sample-token', 'bob', fetcher), {code:'WRONG_USER'});
});

test('does not create or replace keys when server is unavailable or reports not found', async () => {
  const methods = [];
  const fetcher = async (_url, init) => { methods.push(init.method ?? 'GET'); return new Response(null, {status:404}); };
  await assert.rejects(loadKeyring('https://api.example.test', 'token', 'alice', fetcher), {code:'NOT_FOUND'});
  await assert.rejects(loadKeyring('http://remote.example.test', 'token', 'alice', fetcher), {code:'UNAVAILABLE'});
  assert.deepEqual(methods, ['GET']);
});

test('prepares encrypted key material locally without returning private keys', async () => {
  const prepared = await prepareInitialKeyring('first-key-passphrase');
  assert.deepEqual(Object.keys(prepared).sort(), [
    'encryptedPrivateKeyBundle', 'encryptionPublicKeyJwk', 'keyVersion', 'signingPublicKeyJwk',
  ]);
  assert.equal(prepared.encryptionPublicKeyJwk.d, undefined);
  assert.equal(prepared.signingPublicKeyJwk.d, undefined);
  const keys = await unlockKeyring({ ...prepared, userId: 'alice' }, 'first-key-passphrase');
  assert.equal(keys.encryptionPrivateKey.type, 'private');
  await assert.rejects(prepareInitialKeyring(''), {code:'UNLOCK_FAILED'});
});

test('initial registration posts only encrypted key bundle to create-only endpoint', async () => {
  let saved;
  const fetcher = async (url, init) => {
    assert.equal(url.href, 'https://api.example.test/v1/keyring/initial');
    assert.equal(init.method, 'POST');
    assert.ok(!init.body.includes('secret passphrase'));
    const body = JSON.parse(init.body);
    assert.equal(body.encryptionPublicKeyJwk.d, undefined);
    if (saved) return new Response(null, {status:409});
    saved = {...body, userId:'alice'};
    return Response.json(saved, {status:201});
  };
  const result = await registerInitialKeyring('https://api.example.test', 'token', 'alice', 'secret passphrase', undefined, fetcher);
  const keys = await unlockKeyring(result, 'secret passphrase');
  assert.equal(keys.signingPrivateKey.type, 'private');
  await assert.rejects(registerInitialKeyring('https://api.example.test', 'token', 'alice', 'different passphrase', undefined, fetcher), {code:'CONFLICT'});
  assert.equal(saved.encryptedPrivateKeyBundle.ciphertext, result.encryptedPrivateKeyBundle.ciphertext);
});

test('registration cancelled before sending makes no request', async () => {
  const controller = new AbortController(); controller.abort();
  await assert.rejects(registerInitialKeyring('https://api.example.test', 'token', 'alice', 'passphrase', controller.signal,
    async () => assert.fail('unexpected request')), {name:'AbortError'});
});
