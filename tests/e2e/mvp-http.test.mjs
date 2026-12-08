import '../upload/register-types.mjs';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import assert from 'node:assert/strict';
const { FileService, keyFingerprint } = await import('../../apps/web/features/auth/file-service.ts');
const { registerInitialKeyring, unlockKeyring } = await import('../../apps/web/features/auth/keyring.ts');

test('browser crypto and actual API routes share files over local HTTP', { timeout: 60000 }, async () => {
  const python = process.env.TRUSTBOX_TEST_PYTHON || 'python';
  const child = spawn(python, ['-u', 'tests/e2e/mvp_http_fixture.py'], { stdio: ['ignore', 'pipe', 'pipe'] });
  const oldFetch = globalThis.fetch;
  let errors = '';
  child.stderr.on('data', data => { errors += data; });
  try {
    let output = '';
    const port = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Synthetic API did not start')), 20000);
      child.stdout.on('data', data => {
        output += data;
        const match = output.match(/PORT=(\d+)/);
        if (match) { clearTimeout(timer); resolve(Number(match[1])); }
      });
      child.once('error', reject);
      child.once('exit', code => { if (code !== null && code !== 0) reject(new Error('Synthetic API failed to start')); });
    });
    const api = `http://127.0.0.1:${port}`;
    let ready = false;
    for (let i = 0; i < 100 && !ready; i++) {
      try { ready = (await oldFetch(`${api}/health`)).ok; } catch { await delay(100); }
    }
    assert.equal(ready, true, 'Synthetic API did not become ready');
    const users = await (await oldFetch(`${api}/test/users`)).json();
    globalThis.fetch = async (input, options = {}) => {
      const url = new URL(input);
      if (url.hostname === 'storage.example') {
        return oldFetch(`${api}/test/storage${url.pathname}`, { ...options, headers: options.headers });
      }
      if (url.hostname === 'supabase.example') return oldFetch(`${api}/test/recipient`, options);
      return oldFetch(input, options);
    };
    const makeUser = async actor => {
      const ring = await registerInitialKeyring(api, actor.token, actor.id, 'synthetic-passphrase');
      const keys = await unlockKeyring(ring, 'synthetic-passphrase');
      return { ...actor, ring, keys, service: new FileService({ apiBase: api, supabaseUrl: 'https://supabase.example',
        supabaseKey: 'synthetic-public', storageOrigin: 'https://storage.example', token: actor.token,
        userId: actor.id, keyring: ring, keys }) };
    };
    const alice = await makeUser(users.alice), bob = await makeUser(users.bob);
    const signal = new AbortController().signal;
    assert.equal((await oldFetch(`${api}/v1/files`)).status, 401);
    await alice.service.upload(new File(['http integration test'], '테스트.txt'), signal, () => {});
    const [file] = await alice.service.list(signal);
    assert.ok(file?.fileId);
    await assert.rejects(alice.service.share(file.fileId, bob.id, 'wrong', signal));
    await alice.service.share(file.fileId, bob.id, await keyFingerprint(bob.ring.encryptionPublicKeyJwk), signal);
    const bobFiles = await bob.service.list(signal);
    assert.equal(bobFiles[0].fileId, file.fileId);
    const unshared = await oldFetch(`${api}/v1/files/${file.fileId}/download`, { headers: { Authorization: `Bearer ${users.charlie.token}` } });
    assert.equal(unshared.status, 404);
    const fingerprint = await keyFingerprint(alice.ring.signingPublicKeyJwk);
    const restored = await bob.service.download(file.fileId, alice.id, fingerprint, signal);
    assert.equal(await restored.blob.text(), 'http integration test');
    assert.equal(restored.filename, '테스트.txt');
    await oldFetch(`${api}/test/tamper/${file.fileId}`, { method: 'POST' });
    await assert.rejects(bob.service.download(file.fileId, alice.id, fingerprint, signal));
    const revoke = await oldFetch(`${api}/v1/files/${file.fileId}/permissions/${bob.id}`,
      { method: 'DELETE', headers: { Authorization: `Bearer ${alice.token}` } });
    assert.equal(revoke.status, 204);
    await assert.rejects(bob.service.download(file.fileId, alice.id, fingerprint, signal));
    await alice.service.upload(new File([], 'empty.txt'), signal, () => {});
    const all = await alice.service.list(signal);
    const empty = all.find(row => row.fileId !== file.fileId);
    assert.ok(empty?.fileId);
    await alice.service.share(empty.fileId, bob.id, await keyFingerprint(bob.ring.encryptionPublicKeyJwk), signal);
    const emptyRestored = await bob.service.download(empty.fileId, alice.id, fingerprint, signal);
    assert.equal(await emptyRestored.blob.text(), '');
    assert.equal(emptyRestored.filename, 'empty.txt');
  } finally {
    globalThis.fetch = oldFetch;
    if (child.exitCode === null) { child.kill(); await Promise.race([once(child, 'exit'), delay(3000)]); }
    if (child.exitCode && child.exitCode !== 0 && errors) process.stderr.write('Synthetic API exited unexpectedly.\n');
  }
});
