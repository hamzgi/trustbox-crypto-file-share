"""Cross-check the actual v2 browser module against the Python API validator."""
import base64
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from app.core.crypto import canonical, verify_completion
from app.core.errors import ApiError
from app.core.file_models import CompleteRequest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = r"""
import {encryptFileV2} from './packages/crypto/file-encrypt/src/v2.ts';
import {canonicalBytes} from './packages/crypto/file-encrypt/src/index.ts';
const b64=x=>Buffer.from(x).toString('base64');
const rsa={modulusLength:3072,publicExponent:Uint8Array.of(1,0,1),hash:'SHA-256'};
const signing=await crypto.subtle.generateKey({...rsa,name:'RSA-PSS'},true,['sign','verify']);
const owner=await crypto.subtle.generateKey({...rsa,name:'RSA-OAEP'},true,['encrypt','decrypt']);
let chunk;
const artifact=await encryptFileV2({file:new Blob(['synthetic cross-language test']),
 fileId:'00000000-0000-4000-8000-000000000099',signingKeyId:'v1',signingKey:signing.privateKey,
 recipientPublicKey:owner.publicKey,metadata:canonicalBytes({filename:'시험.txt'}),
 onChunk:async value=>{chunk=value.bytes.slice()}});
const fek=await crypto.subtle.decrypt('RSA-OAEP',owner.privateKey,Buffer.from(artifact.encryptedFek,'base64'));
process.stdout.write(JSON.stringify({artifact:{...artifact,recipientKeyVersion:'v1'},chunk:b64(chunk),
 fek:b64(fek),signingJwk:await crypto.subtle.exportKey('jwk',signing.publicKey)}));
"""


def test_real_browser_module_matches_python_v2():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for the browser interoperability test")
    result = subprocess.run([node, "--experimental-strip-types", "--import", "./tests/upload/register-types.mjs",
                             "--input-type=module", "-e", SCRIPT], cwd=ROOT, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, "Synthetic browser fixture failed"
    fixture = json.loads(result.stdout)
    artifact = fixture["artifact"]
    payload = CompleteRequest(**artifact)
    assert verify_completion(payload, fixture["signingJwk"]) == hashlib.sha256(base64.b64decode(artifact["manifestBytes"])).digest()
    file_id = artifact["manifest"]["fileId"]
    fek = base64.b64decode(fixture["fek"])
    derive = lambda info: HKDF(algorithm=hashes.SHA256(), length=32, salt=file_id.encode(), info=info).derive(fek)
    chunk_key = derive(b"trustbox:v2:chunk-aes-gcm")
    metadata_key = derive(b"trustbox:v2:metadata-aes-gcm")
    chunk = artifact["manifest"]["chunks"][0]
    aad = canonical(["trustbox:file-chunk", 2, file_id, 0, artifact["manifest"]["plainSize"]])
    assert AESGCM(chunk_key).decrypt(base64.b64decode(chunk["iv"]), base64.b64decode(fixture["chunk"]), aad) == b"synthetic cross-language test"
    metadata = artifact["metadataEnvelope"]
    plaintext = AESGCM(metadata_key).decrypt(base64.b64decode(metadata["iv"]), base64.b64decode(metadata["ciphertext"]),
        canonical(["trustbox:file-metadata", 2, file_id]))
    assert json.loads(plaintext)["filename"] == "시험.txt"
    artifact["signature"] = base64.b64encode(bytes(384)).decode()
    with pytest.raises(ApiError):
        verify_completion(CompleteRequest(**artifact), fixture["signingJwk"])
