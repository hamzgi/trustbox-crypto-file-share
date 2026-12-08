import base64
import copy
import hashlib
import json
import os
from uuid import uuid4

import jwt
import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import ValidationError

from app.core.crypto import canonical, verify_completion
from app.core.file_models import CompleteRequest, UploadRequest
from app.core.errors import ApiError


def b64(data):
    return base64.b64encode(data).decode()


@pytest.fixture(scope="module")
def crypto_keys():
    return [rsa.generate_private_key(public_exponent=65537, key_size=3072) for _ in range(3)]


def fixture_payload(keys, file_id=None):
    signer, alice, bob = keys
    fek = AESGCM.generate_key(bit_length=256)
    file_id = str(file_id or uuid4())
    iv, meta_iv = os.urandom(12), os.urandom(12)
    derive = lambda info: HKDF(algorithm=hashes.SHA256(), length=32, salt=file_id.encode(), info=info).derive(fek)
    chunk_key = derive(b"trustbox:v2:chunk-aes-gcm")
    metadata_key = derive(b"trustbox:v2:metadata-aes-gcm")
    ciphertext = AESGCM(chunk_key).encrypt(iv, b"test file", canonical(["trustbox:file-chunk",2,file_id,0,9]))
    envelope = {"iv": b64(meta_iv), "ciphertext": b64(AESGCM(metadata_key).encrypt(meta_iv,b'{"filename":"test"}',canonical(["trustbox:file-metadata",2,file_id])))}
    manifest = {"formatVersion":2,"fileId":file_id,"plainSize":9,"chunkSize":8388608,
        "chunkCount":1,"chunks":[{"index":0,"iv":b64(iv),"cipherSha256":b64(hashlib.sha256(ciphertext).digest())}],
        "signingKeyId":"v1","metadataSha256":b64(hashlib.sha256(canonical(envelope)).digest())}
    raw = canonical(manifest)
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None)
    payload = {"manifest":manifest,"manifestBytes":b64(raw),"metadataEnvelope":envelope,
        "signature":b64(signer.sign(raw,padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32),hashes.SHA256())),
        "encryptedFek":b64(alice.public_key().encrypt(fek,oaep)),"recipientKeyVersion":"v1"}
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signer.public_key()))
    return payload, jwk, fek, ciphertext, oaep


def test_real_crypto_share_and_decrypt(crypto_keys):
    payload,jwk,fek,ciphertext,oaep = fixture_payload(crypto_keys)
    assert verify_completion(CompleteRequest(**payload),jwk) == hashlib.sha256(base64.b64decode(payload["manifestBytes"])).digest()
    bob = crypto_keys[2]
    wrapped = bob.public_key().encrypt(fek,oaep)
    restored = bob.decrypt(wrapped,oaep)
    file_id = payload["manifest"]["fileId"]
    chunk_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=file_id.encode(), info=b"trustbox:v2:chunk-aes-gcm").derive(restored)
    aad = canonical(["trustbox:file-chunk",2,file_id,0,9])
    assert AESGCM(chunk_key).decrypt(base64.b64decode(payload["manifest"]["chunks"][0]["iv"]),ciphertext,aad) == b"test file"
    with pytest.raises(ValueError):
        crypto_keys[1].decrypt(wrapped,oaep)
    tampered = bytes([ciphertext[0]^1]) + ciphertext[1:]
    assert hashlib.sha256(tampered).digest() != hashlib.sha256(ciphertext).digest()
    with pytest.raises(InvalidTag):
        AESGCM(chunk_key).decrypt(base64.b64decode(payload["manifest"]["chunks"][0]["iv"]),tampered,aad)


@pytest.mark.parametrize("change", ["signature","bytes","metadata","key"])
def test_tamper_rejected(crypto_keys,change):
    payload,jwk,*_ = fixture_payload(crypto_keys)
    if change == "signature": payload["signature"] = b64(b"x"*384)
    if change == "bytes": payload["manifestBytes"] = b64(b"{}")
    if change == "metadata": payload["metadataEnvelope"]["ciphertext"] = b64(b"x"*32)
    if change == "key": jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(crypto_keys[1].public_key()))
    with pytest.raises(ApiError):
        verify_completion(CompleteRequest(**payload),jwk)


@pytest.mark.parametrize("change", ["nonce","index","hash","fek"])
def test_malformed_manifest_rejected(crypto_keys,change):
    payload,*_ = fixture_payload(crypto_keys)
    chunk = payload["manifest"]["chunks"][0]
    if change == "nonce": chunk["iv"] = b64(b"short")
    if change == "index": chunk["index"] = 1
    if change == "hash": chunk["cipherSha256"] = b64(b"short")
    if change == "fek": payload["encryptedFek"] = b64(b"plaintext-key")
    with pytest.raises(ValidationError): CompleteRequest(**payload)


@pytest.mark.parametrize("size,count", [(0,1),(1,1),(8388608,1),(8388609,2)])
def test_chunk_counts(size,count):
    assert UploadRequest(plainSize=size,chunkCount=count).chunk_count == count


@pytest.mark.parametrize("size,count", [(0,0),(1,0),(-1,0),(8388609,1)])
def test_inconsistent_sizes_rejected(size,count):
    with pytest.raises(ValidationError): UploadRequest(plainSize=size,chunkCount=count)


@pytest.mark.parametrize("size,count",[(True,1),(1,True),("1",1),(1.0,1)])
def test_noninteger_upload_sizes_rejected(size,count):
    with pytest.raises(ValidationError): UploadRequest(plainSize=size,chunkCount=count)


def test_duplicate_chunk_nonce_is_rejected(crypto_keys):
    payload,*_=fixture_payload(crypto_keys)
    manifest=payload["manifest"]
    manifest.update(plainSize=8388609,chunkCount=2)
    duplicate={**manifest["chunks"][0],"index":1}
    manifest["chunks"].append(duplicate)
    with pytest.raises(ValidationError,match="Repeated GCM nonce"):
        CompleteRequest(**payload)


def test_gcm_library_does_not_enforce_nonce_uniqueness():
    # A controlled demonstration on synthetic data, not an attack on user files.
    aes=AESGCM(AESGCM.generate_key(bit_length=256))
    nonce=os.urandom(12)
    first,second=b"synthetic-first!",b"synthetic-other!"
    c1,c2=aes.encrypt(nonce,first,None),aes.encrypt(nonce,second,None)
    assert bytes(a^b for a,b in zip(c1[:-16],c2[:-16])) == bytes(a^b for a,b in zip(first,second))


@pytest.mark.parametrize("target",["metadata","ciphertext_hash"])
def test_rewriting_hash_and_manifest_cannot_replace_signature(crypto_keys,target):
    payload,jwk,*_=fixture_payload(crypto_keys)
    if target == "metadata":
        payload["metadataEnvelope"]["ciphertext"]=b64(b"x"*32)
        payload["manifest"]["metadataSha256"]=b64(hashlib.sha256(canonical(payload["metadataEnvelope"])).digest())
    else:
        payload["manifest"]["chunks"][0]["cipherSha256"]=b64(hashlib.sha256(b"tampered synthetic data").digest())
    payload["manifestBytes"]=b64(canonical(payload["manifest"]))
    with pytest.raises(ApiError): verify_completion(CompleteRequest(**payload),jwk)


def test_each_recipient_gets_own_oaep_envelope(crypto_keys):
    payload,_,fek,_,oaep=fixture_payload(crypto_keys)
    alice_envelope=base64.b64decode(payload["encryptedFek"])
    bob_envelope=crypto_keys[2].public_key().encrypt(fek,oaep)
    assert alice_envelope != bob_envelope
    assert crypto_keys[1].decrypt(alice_envelope,oaep) == fek
    assert crypto_keys[2].decrypt(bob_envelope,oaep) == fek
    with pytest.raises(ValueError): crypto_keys[1].decrypt(bob_envelope,oaep)
    changed=bytes([bob_envelope[0]^1])+bob_envelope[1:]
    with pytest.raises(ValueError): crypto_keys[2].decrypt(changed,oaep)


def test_single_bit_signature_change_is_rejected(crypto_keys):
    payload,jwk,*_=fixture_payload(crypto_keys)
    original=base64.b64decode(payload["signature"])
    payload["signature"]=b64(original[:-1]+bytes([original[-1]^1]))
    with pytest.raises(ApiError): verify_completion(CompleteRequest(**payload),jwk)
