"""Exercise the unchanged PM module in Node Web Crypto against Python models."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.auth import CurrentUser, get_current_user
from app.core.crypto import verify_completion
from app.core.errors import ApiError, ErrorCode
from app.core.file_models import CompleteRequest
from app.infrastructure.supabase import get_user_data_api
from app.main import app

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = r"""
const fs=require('node:fs'), Module=require('node:module');
const ts=require(process.argv[1]);
const compiled=ts.transpileModule(fs.readFileSync(process.argv[2],'utf8'),{
 compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const m=new Module('key-vault-fixture'); m._compile(compiled,'key-vault-fixture.cjs');
const vault=m.exports;
const b64=x=>Buffer.from(x).toString('base64');
function canonical(value) {
 if(Array.isArray(value)) return '['+value.map(canonical).join(',')+']';
 if(value && typeof value==='object') return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}';
 return JSON.stringify(value);
}
(async()=>{
 const keys=await vault.generateUserKeyPairs();
 const pub=await vault.exportPublicKeyBundle(keys);
 const bundle=await vault.encryptPrivateKeyBundle('synthetic-test-password',keys);
 const restored=await vault.decryptPrivateKeyBundle('synthetic-test-password',bundle);
 let wrongPasswordRejected=false;
 try { await vault.decryptPrivateKeyBundle('wrong-password',bundle); } catch { wrongPasswordRejected=true; }
 const fek=crypto.getRandomValues(new Uint8Array(32));
 const fileId='00000000-0000-4000-8000-000000000099';
 const hkdf=await crypto.subtle.importKey('raw',fek,'HKDF',false,['deriveKey']);
 const derive=info=>crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:new TextEncoder().encode(fileId),info:new TextEncoder().encode(info)},hkdf,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const chunkKey=await derive('trustbox:v2:chunk-aes-gcm'), metadataKey=await derive('trustbox:v2:metadata-aes-gcm');
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const metaIv=crypto.getRandomValues(new Uint8Array(12));
 const plaintext=new TextEncoder().encode('browser interoperability');
 const aad=new TextEncoder().encode(canonical(['trustbox:file-chunk',2,fileId,0,plaintext.length]));
 const metadataAad=new TextEncoder().encode(canonical(['trustbox:file-metadata',2,fileId]));
 const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},chunkKey,plaintext);
 const envelope={iv:b64(metaIv),ciphertext:b64(await crypto.subtle.encrypt({name:'AES-GCM',iv:metaIv,additionalData:metadataAad},metadataKey,new TextEncoder().encode('{"filename":"test"}')))};
 const manifest={formatVersion:2,fileId,chunkSize:8388608,
 plainSize:plaintext.length,chunkCount:1,chunks:[{index:0,iv:b64(iv),cipherSha256:b64(await crypto.subtle.digest('SHA-256',ciphertext))}],
 signingKeyId:'v1',metadataSha256:b64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(canonical(envelope))))};
 const raw=new TextEncoder().encode(canonical(manifest));
 const signature=await crypto.subtle.sign({name:'RSA-PSS',saltLength:32},restored.signingPrivateKey,raw);
 const wrapped=await crypto.subtle.encrypt({name:'RSA-OAEP'},keys.encryption.publicKey,fek);
 const unwrapped=await crypto.subtle.decrypt({name:'RSA-OAEP'},restored.encryptionPrivateKey,wrapped);
 const unwrappedHkdf=await crypto.subtle.importKey('raw',unwrapped,'HKDF',false,['deriveKey']);
 const decryptKey=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:new TextEncoder().encode(fileId),info:new TextEncoder().encode('trustbox:v2:chunk-aes-gcm')},unwrappedHkdf,{name:'AES-GCM',length:256},false,['decrypt']);
 const decrypted=await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:aad},decryptKey,ciphertext);
 if(!Buffer.from(decrypted).equals(Buffer.from(plaintext))) throw Error('roundtrip failed');
 process.stdout.write(JSON.stringify({keyring:{...pub,encryptedPrivateKeyBundle:bundle},wrongPasswordRejected,
 completion:{manifest,manifestBytes:b64(raw),signature:b64(signature),encryptedFek:b64(wrapped),recipientKeyVersion:'v1',metadataEnvelope:envelope}}));
})().catch(()=>{process.stderr.write('Browser interoperability fixture failed');process.exitCode=1;});
"""


@pytest.fixture(scope="module")
def browser_payload():
    node=shutil.which("node")
    candidates=list((ROOT/"node_modules/.pnpm").glob("typescript@*/node_modules/typescript/lib/typescript.js"))
    if not node or not candidates:
        pytest.skip("Install frontend TypeScript dependencies and Node for browser interoperability tests")
    result=subprocess.run([node,"-e",SCRIPT,str(candidates[0]),str(ROOT/"packages/crypto/key-vault/src/index.ts")],
        capture_output=True,text=True,timeout=45,check=False)
    assert result.returncode == 0, "Browser interoperability fixture failed"
    return json.loads(result.stdout)


def test_pm_keyring_export_is_accepted_by_backend(browser_payload):
    class Repository:
        async def request(self,*args,**kwargs): return None
    app.dependency_overrides[get_current_user]=lambda: CurrentUser(
        user_id="00000000-0000-4000-8000-000000000099",access_token=SecretStr("synthetic"))
    app.dependency_overrides[get_user_data_api]=lambda:Repository()
    try:
        with TestClient(app) as client:
            result=client.post("/v1/keyring",json=browser_payload["keyring"])
        assert result.status_code == 201,result.text
    finally:
        app.dependency_overrides.clear()
    assert browser_payload["wrongPasswordRejected"] is True


def test_webcrypto_signature_and_metadata_encoding_match_backend(browser_payload):
    digest=verify_completion(CompleteRequest(**browser_payload["completion"]),
        browser_payload["keyring"]["signingPublicKeyJwk"])
    assert len(digest) == 32


def test_browser_created_keyring_uses_create_only_api(browser_payload):
    class Repository:
        row = None
        async def request(self, method, resource, *, json=None, prefer=None, **kwargs):
            assert method == "POST" and resource == "user_keyrings" and prefer == "return=representation"
            if self.row is not None:
                raise ApiError(ErrorCode.CONFLICT)
            self.row = json
            return [self.row]
    db = Repository()
    app.dependency_overrides[get_current_user] = lambda: CurrentUser(
        user_id="00000000-0000-4000-8000-000000000099", access_token=SecretStr("synthetic"))
    app.dependency_overrides[get_user_data_api] = lambda: db
    try:
        with TestClient(app) as client:
            result = client.post("/v1/keyring/initial", json=browser_payload["keyring"])
            assert result.status_code == 201, result.text
            assert result.json()["userId"] == "00000000-0000-4000-8000-000000000099"
            original = db.row.copy()
            assert client.post("/v1/keyring/initial", json=browser_payload["keyring"]).status_code == 409
            assert db.row == original
    finally:
        app.dependency_overrides.clear()
