"""Reproducible local CPU measurements, NEVER a hosted R2/API benchmark.

Run from repository root with the API test virtualenv. Only synthetic data is
used. Crypto generation/decryption below is a reference fixture, not a team
browser implementation. Actual backend seal/validation/verification functions
run against an in-memory object store. No environment, keys or file data are
written to the result; only timings, sizes and runtime metadata are persisted.
"""
import argparse
import base64
import hashlib
import io
import json
import os
import platform
import random
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"apps/api"))
import cryptography
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from app.core.crypto import canonical, verify_completion
from app.core.file_models import CompleteRequest
from app.infrastructure.storage import R2Storage

CHUNK=8388608
B64=lambda data:base64.b64encode(data).decode()


class MemoryObjects:
    def __init__(self): self.objects={}
    def head_object(self,*,Bucket,Key):
        return {"ContentLength":len(self.objects[Key]),"ETag":'"synthetic"'}
    def copy_object(self,*,Bucket,Key,CopySource,CopySourceIfMatch):
        assert CopySourceIfMatch == '"synthetic"'
        self.objects[Key]=self.objects[CopySource["Key"]]
    def get_object(self,*,Bucket,Key): return {"Body":io.BytesIO(self.objects[Key])}


def sample(size,keys,source):
    signer,alice,bob=keys
    client=MemoryObjects()
    storage=R2Storage(SimpleNamespace(r2_bucket="synthetic",r2_url_ttl_seconds=120,require_storage=lambda:None),client)
    fek=AESGCM.generate_key(bit_length=256)
    file_id=str(uuid4())
    derive=lambda info: HKDF(algorithm=hashes.SHA256(),length=32,salt=file_id.encode(),info=info).derive(fek)
    aes=AESGCM(derive(b"trustbox:v2:chunk-aes-gcm")); metadata_aes=AESGCM(derive(b"trustbox:v2:metadata-aes-gcm"))
    entries=[]; timings={name:0.0 for name in [
        "reference_aes_encrypt_ms","cipher_sha256_ms","backend_seal_verify_ms",
        "reference_aes_decrypt_ms","reference_pss_sign_ms","backend_signature_verify_ms",
        "backend_schema_validate_ms","reference_oaep_wrap_two_ms","reference_oaep_unwrap_ms"]}
    total_cipher=0
    for index in range(max(1,(size+CHUNK-1)//CHUNK)):
        offset=index*CHUNK
        plain=source[:min(CHUNK,size-offset)]
        # Unique per fresh FEK; counter is a deterministic test fixture only.
        iv=index.to_bytes(12,"big")
        aad=canonical(["trustbox:file-chunk",2,file_id,index,len(plain)])
        start=time.perf_counter(); cipher=aes.encrypt(iv,plain,aad)
        timings["reference_aes_encrypt_ms"]+=(time.perf_counter()-start)*1000
        start=time.perf_counter(); digest=hashlib.sha256(cipher).digest()
        timings["cipher_sha256_ms"]+=(time.perf_counter()-start)*1000
        client.objects[f"staging/{file_id}/{index}"]=cipher
        start=time.perf_counter()
        storage.seal(f"staging/{file_id}/{index}",f"sealed/{file_id}/{index}",len(cipher),digest)
        timings["backend_seal_verify_ms"]+=(time.perf_counter()-start)*1000
        start=time.perf_counter(); restored=aes.decrypt(iv,cipher,aad)
        timings["reference_aes_decrypt_ms"]+=(time.perf_counter()-start)*1000
        assert restored == plain
        entries.append({"index":index,"iv":B64(iv),"cipherSha256":B64(digest)})
        total_cipher+=len(cipher)
    metadata_iv=(2**96-1).to_bytes(12,"big")
    metadata={"iv":B64(metadata_iv),"ciphertext":B64(metadata_aes.encrypt(metadata_iv,b'{"filename":"synthetic"}',canonical(["trustbox:file-metadata",2,file_id])))}
    manifest={"formatVersion":2,"fileId":file_id,"plainSize":size,"chunkSize":CHUNK,"chunkCount":len(entries),
        "chunks":entries,"signingKeyId":"v1","metadataSha256":B64(hashlib.sha256(canonical(metadata)).digest())}
    raw=canonical(manifest)
    start=time.perf_counter()
    signature=signer.sign(raw,padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32),hashes.SHA256())
    timings["reference_pss_sign_ms"]=(time.perf_counter()-start)*1000
    oaep=padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None)
    start=time.perf_counter(); wrapped=[key.public_key().encrypt(fek,oaep) for key in (alice,bob)]
    timings["reference_oaep_wrap_two_ms"]=(time.perf_counter()-start)*1000
    start=time.perf_counter(); unwrapped=bob.decrypt(wrapped[1],oaep)
    timings["reference_oaep_unwrap_ms"]=(time.perf_counter()-start)*1000
    assert unwrapped == fek
    request={"manifest":manifest,"manifestBytes":B64(raw),"signature":B64(signature),
        "encryptedFek":B64(wrapped[0]),"recipientKeyVersion":"v1","metadataEnvelope":metadata}
    start=time.perf_counter(); payload=CompleteRequest(**request)
    timings["backend_schema_validate_ms"]=(time.perf_counter()-start)*1000
    jwk=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signer.public_key()))
    start=time.perf_counter(); result=verify_completion(payload,jwk)
    timings["backend_signature_verify_ms"]=(time.perf_counter()-start)*1000
    assert result == hashlib.sha256(raw).digest()
    assert total_cipher == size+16*len(entries)
    return {"plain_bytes":size,"cipher_bytes":total_cipher,"chunks":len(entries),"timings_ms":timings}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats",type=int,default=5)
    parser.add_argument("--sizes-bytes",type=int,nargs="+",default=[1024,1048576,8388608,33554432,134217728])
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    if not 1 <= args.repeats <= 100 or any(not 0 <= size <= 1024**3 for size in args.sizes_bytes):
        parser.error("Use 1-100 repeats and synthetic sizes between zero and 1 GiB")
    keys=[rsa.generate_private_key(public_exponent=65537,key_size=3072) for _ in range(3)]
    source=os.urandom(CHUNK)
    sample(CHUNK,keys,source) # one unreported warm-up
    grouped={size:[] for size in args.sizes_bytes}
    order=[]; scheduler=random.Random(0) # scheduling only, never key material
    for _ in range(args.repeats):
        sizes=list(grouped); scheduler.shuffle(sizes); order.append(sizes)
        for size in sizes: grouped[size].append(sample(size,keys,source))
    rows=[]
    for size,runs in grouped.items():
        rows.append({"plain_bytes":size,"cipher_bytes":runs[0]["cipher_bytes"],"chunks":runs[0]["chunks"],
            "metrics_ms":{name:{"median":statistics.median(r["timings_ms"][name] for r in runs),
                "min":min(r["timings_ms"][name] for r in runs),"max":max(r["timings_ms"][name] for r in runs)}
                for name in runs[0]["timings_ms"]},"samples_ms":[r["timings_ms"] for r in runs]})
    report={"measured_at_utc":datetime.now(timezone.utc).isoformat(),"scope":"local CPU; in-memory S3 double; no network/API/DB latency",
        "crypto_scope":"cryptography reference fixtures, not team browser upload/download modules",
        "runtime":{"python":platform.python_version(),"cryptography":cryptography.__version__,"os":platform.system(),"architecture":platform.machine()},
        "chunk_bytes":CHUNK,"repeats":args.repeats,"warmup_runs":1,"rsa_key_generation_timed":False,
        "input_generation_timed":False,"measurement_order_bytes":order,
        "measurement_order_note":"Sizes shuffled each repeat with deterministic scheduling seed 0; host load is uncontrolled",
        "rows":rows}
    output=json.dumps(report,indent=2,ensure_ascii=True)+"\n"
    if args.output:
        args.output.parent.mkdir(parents=True,exist_ok=True); args.output.write_text(output,encoding="utf-8")
    print(output,end="")


if __name__ == "__main__": main()
