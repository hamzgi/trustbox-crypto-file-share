import '../upload/register-types.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
const { fileErrorMessage } = await import('../../apps/web/features/auth/file-errors.ts');

test('verification failures explain why the download stopped without exposing data', () => {
  assert.match(fileErrorMessage(new Error('CHUNK_HASH_MISMATCH'), 'download'), /암호문의 무결성 검증/);
  assert.match(fileErrorMessage(new Error('METADATA_HASH_MISMATCH'), 'download'), /파일 정보의 무결성/);
  assert.match(fileErrorMessage(new Error('SIGNATURE_INVALID'), 'download'), /전자서명 검증/);
  assert.match(fileErrorMessage(new DOMException('secret-marker', 'OperationError'), 'download'), /복호화하지 못해/);
  assert.doesNotMatch(fileErrorMessage(new Error('secret-marker'), 'download'), /secret-marker/);
  assert.doesNotMatch(fileErrorMessage(new DOMException('secret-marker', 'OperationError')), /복호화하지 못해/);
});
