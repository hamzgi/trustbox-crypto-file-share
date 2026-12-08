"""Public-key verification only. No FEK, private key or plaintext processing."""
import hashlib
import json

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from .file_models import binary
from .errors import ApiError, ErrorCode


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def public_rsa(jwk, algorithm):
    if (set(jwk) - {"kty", "n", "e", "alg", "use", "key_ops", "ext", "kid"}
            or jwk.get("kty") != "RSA" or jwk.get("alg", algorithm) != algorithm):
        raise ValueError("Invalid public RSA key")
    if (jwk.get("use", "sig" if algorithm == "PS256" else "enc") != ("sig" if algorithm == "PS256" else "enc")
            or set(jwk.get("key_ops", ["verify"] if algorithm == "PS256" else ["encrypt"])) != ({"verify"} if algorithm == "PS256" else {"encrypt"})):
        raise ValueError("Invalid key purpose")
    key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
    if key.key_size != 3072 or key.public_numbers().e != 65537:
        raise ValueError("Invalid RSA parameters")
    return key


def verify_completion(payload, signing_jwk):
    try:
        raw = binary(payload.manifest_bytes)
        if raw != canonical(payload.manifest.model_dump(mode="json", by_alias=True)):
            raise ValueError("Manifest encoding mismatch")
        if hashlib.sha256(canonical(payload.metadata_envelope)).digest() != binary(payload.manifest.metadata_sha256, 32):
            raise ValueError("Metadata digest mismatch")
        key = public_rsa(signing_jwk, "PS256")
        key.verify(binary(payload.signature, 384), raw,
                   padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        return hashlib.sha256(raw).digest()
    except (ValueError, TypeError, KeyError, InvalidSignature):
        raise ApiError(ErrorCode.VALIDATION_ERROR) from None
