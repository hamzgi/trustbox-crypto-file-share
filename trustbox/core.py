"""Cryptographic package creation and verification for TrustBox.

All cryptographic operations in this module run on an Alice or Bob client.
The storage server only receives the opaque package returned by ``create_package``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


AES_KEY_BYTES = 32
GCM_NONCE_BYTES = 12
FORMAT_VERSION = 1
ALGORITHMS = {
    "encryption": "AES-256-GCM",
    "key_wrap": "RSA-OAEP-SHA256",
    "signature": "RSA-PSS-SHA256",
}
MAX_PACKAGE_COMPONENT_BYTES = 32 * 1024 * 1024


class TrustBoxError(Exception):
    """Base error for a TrustBox client operation."""


class VerificationError(TrustBoxError):
    """A package failed at a named, user-facing verification stage."""

    def __init__(self, stage: str, detail: str):
        self.stage = stage
        self.detail = detail
        super().__init__(f"{stage}: {detail}")


@dataclass(frozen=True)
class VerificationEvent:
    label: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class EncryptedPackage:
    object_id: str
    ciphertext: bytes
    wrapped_key: bytes
    manifest: dict[str, Any]
    signature: bytes


@dataclass(frozen=True)
class DecryptionResult:
    plaintext: bytes
    filename: str
    trace: list[VerificationEvent] = field(default_factory=list)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_manifest(manifest: Mapping[str, Any]) -> bytes:
    """Return the exact canonical JSON byte sequence covered by the signature."""
    return json.dumps(
        dict(manifest),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def manifest_json(manifest: Mapping[str, Any]) -> bytes:
    """Return a readable on-disk representation; the signature covers canonical JSON."""
    return json.dumps(dict(manifest), ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")


def parse_manifest(raw: bytes) -> dict[str, Any]:
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VerificationError("기본 입력 검사", "manifest.json 형식이 올바르지 않습니다.") from exc
    if not isinstance(decoded, dict):
        raise VerificationError("기본 입력 검사", "manifest.json은 JSON 객체여야 합니다.")
    return decoded


def _safe_filename(filename: str) -> str:
    # The filename is public metadata in this classroom demo. Do not allow a
    # package to choose a path outside the receiver's download directory.
    cleaned = Path(filename).name.strip()
    return cleaned or "restored-file.bin"


def _utc_timestamp() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _validate_uuid(value: Any) -> str:
    if not isinstance(value, str):
        raise VerificationError("기본 입력 검사", "object_id가 문자열이 아닙니다.")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as exc:
        raise VerificationError("기본 입력 검사", "object_id가 유효한 UUIDv4 형식이 아닙니다.") from exc
    if parsed.version != 4 or str(parsed) != value.lower():
        raise VerificationError("기본 입력 검사", "object_id는 표준 UUIDv4여야 합니다.")
    return value


def _require_string(manifest: Mapping[str, Any], key: str, *, max_length: int = 1024) -> str:
    value = manifest.get(key)
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise VerificationError("기본 입력 검사", f"manifest의 `{key}` 값이 올바르지 않습니다.")
    return value


def _validate_components(package: EncryptedPackage) -> None:
    for name, value in (
        ("ciphertext.bin", package.ciphertext),
        ("wrapped_key.bin", package.wrapped_key),
        ("signature.bin", package.signature),
    ):
        if not isinstance(value, bytes) or not value:
            raise VerificationError("기본 입력 검사", f"{name} 파일이 비어 있거나 올바르지 않습니다.")
        if len(value) > MAX_PACKAGE_COMPONENT_BYTES:
            raise VerificationError("기본 입력 검사", f"{name} 파일이 허용 크기를 초과했습니다.")


def validate_manifest_shape(manifest: Mapping[str, Any]) -> None:
    required = (
        "version",
        "object_id",
        "sender_key_id",
        "recipient_key_id",
        "encryption",
        "key_wrap",
        "signature",
        "nonce_b64",
        "ciphertext_sha256",
        "wrapped_key_sha256",
        "created_at",
        "original_filename",
    )
    for key in required:
        if key not in manifest:
            raise VerificationError("기본 입력 검사", f"manifest에 `{key}` 필드가 없습니다.")
    if manifest["version"] != FORMAT_VERSION:
        raise VerificationError("기본 입력 검사", "지원하지 않는 패키지 버전입니다.")
    _validate_uuid(manifest["object_id"])
    for key in required:
        if key != "version":
            _require_string(manifest, key)
    try:
        nonce = base64.b64decode(manifest["nonce_b64"], validate=True)
    except (ValueError, TypeError) as exc:
        raise VerificationError("기본 입력 검사", "nonce_b64가 올바른 Base64 값이 아닙니다.") from exc
    if len(nonce) != GCM_NONCE_BYTES:
        raise VerificationError("기본 입력 검사", "AES-GCM nonce 길이가 올바르지 않습니다.")
    for digest_key in ("ciphertext_sha256", "wrapped_key_sha256"):
        digest = manifest[digest_key]
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest.lower()):
            raise VerificationError("기본 입력 검사", f"{digest_key} 값이 SHA-256 hex 형식이 아닙니다.")


def _pss_padding() -> padding.PSS:
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=hashes.SHA256().digest_size,
    )


def generate_rsa_private_key() -> rsa.RSAPrivateKey:
    """Generate a 3072-bit demo RSA key pair with a standard public exponent."""
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def write_private_key(path: Path, private_key: rsa.RSAPrivateKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def write_public_key(path: Path, public_key: rsa.RSAPublicKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def load_private_key(path: Path) -> rsa.RSAPrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise TrustBoxError(f"개인키를 읽을 수 없습니다: {path}") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TrustBoxError(f"RSA 개인키가 아닙니다: {path}")
    return key


def load_public_key(path: Path) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise TrustBoxError(f"공개키를 읽을 수 없습니다: {path}") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise TrustBoxError(f"RSA 공개키가 아닙니다: {path}")
    return key


def create_package(
    plaintext: bytes,
    *,
    original_filename: str,
    sender_key_id: str,
    recipient_key_id: str,
    sender_private_key: rsa.RSAPrivateKey,
    recipient_public_key: rsa.RSAPublicKey,
    object_id: str | None = None,
) -> EncryptedPackage:
    """Create a signed encrypted package wholly inside Alice's client."""
    if not plaintext:
        raise TrustBoxError("빈 파일은 암호화할 수 없습니다.")
    if len(plaintext) > MAX_PACKAGE_COMPONENT_BYTES:
        raise TrustBoxError("데모에서 허용하는 최대 파일 크기(32 MiB)를 초과했습니다.")

    package_id = object_id or str(uuid.uuid4())
    _validate_uuid(package_id)
    aes_key = os.urandom(AES_KEY_BYTES)
    nonce = os.urandom(GCM_NONCE_BYTES)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, None)
    wrapped_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    manifest: dict[str, Any] = {
        "version": FORMAT_VERSION,
        "object_id": package_id,
        "sender_key_id": sender_key_id,
        "recipient_key_id": recipient_key_id,
        **ALGORITHMS,
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_sha256": sha256_hex(ciphertext),
        "wrapped_key_sha256": sha256_hex(wrapped_key),
        "created_at": _utc_timestamp(),
        "original_filename": _safe_filename(original_filename),
    }
    signature = sender_private_key.sign(canonical_manifest(manifest), _pss_padding(), hashes.SHA256())
    return EncryptedPackage(package_id, ciphertext, wrapped_key, manifest, signature)


def _append_pass(trace: list[VerificationEvent], label: str, detail: str) -> None:
    trace.append(VerificationEvent(label, True, detail))


def _append_fail(trace: list[VerificationEvent], error: VerificationError) -> None:
    trace.append(VerificationEvent(error.stage, False, error.detail))


def verify_and_decrypt_package(
    package: EncryptedPackage,
    *,
    expected_object_id: str,
    expected_sender_key_id: str,
    expected_recipient_key_id: str,
    trusted_sender_public_key: rsa.RSAPublicKey,
    recipient_private_key: rsa.RSAPrivateKey,
) -> DecryptionResult:
    """Verify a Bob package in the documented order, then decrypt it."""
    trace: list[VerificationEvent] = []
    try:
        _validate_components(package)
        validate_manifest_shape(package.manifest)
        _append_pass(trace, "기본 입력 검사", "필수 파일, JSON 형식, UUIDv4 및 nonce 길이가 올바릅니다.")

        try:
            trusted_sender_public_key.verify(
                package.signature,
                canonical_manifest(package.manifest),
                _pss_padding(),
                hashes.SHA256(),
            )
        except InvalidSignature as exc:
            raise VerificationError("Alice 전자서명", "서명 검증에 실패했습니다. manifest가 서명 후 변경되었을 수 있습니다.") from exc
        _append_pass(trace, "Alice 전자서명", "로컬 신뢰 목록의 Alice 공개키로 RSA-PSS 서명을 검증했습니다.")

        if package.manifest["sender_key_id"] != expected_sender_key_id:
            raise VerificationError("발신자 확인", "서명은 유효하지만 예상한 Alice key ID와 일치하지 않습니다.")
        if package.manifest["object_id"] != expected_object_id or package.object_id != expected_object_id:
            raise VerificationError("object ID 확인", "요청한 object ID와 서명된 manifest의 ID가 다릅니다.")
        if package.manifest["recipient_key_id"] != expected_recipient_key_id:
            raise VerificationError("수신자 확인", "이 패키지는 현재 Bob 프로필을 수신자로 지정하지 않았습니다.")
        _append_pass(trace, "발신자·수신자·object ID", "Alice → Bob으로 지정된 동일 object ID 패키지입니다.")

        for field, expected_value in ALGORITHMS.items():
            if package.manifest[field] != expected_value:
                raise VerificationError("알고리즘 확인", f"허용되지 않은 `{field}` 값입니다: {package.manifest[field]}")
        _append_pass(trace, "알고리즘 확인", "AES-256-GCM, RSA-OAEP-SHA256, RSA-PSS-SHA256을 확인했습니다.")

        if not secrets.compare_digest(sha256_hex(package.ciphertext), package.manifest["ciphertext_sha256"]):
            raise VerificationError("암호문 해시", "암호문 해시가 서명된 manifest와 다릅니다. 복호화를 중단합니다.")
        if not secrets.compare_digest(sha256_hex(package.wrapped_key), package.manifest["wrapped_key_sha256"]):
            raise VerificationError("포장 키 해시", "포장된 AES 키의 해시가 서명된 manifest와 다릅니다. 복호화를 중단합니다.")
        _append_pass(trace, "암호문·포장 키 해시", "실제 패키지 바이트가 서명된 manifest의 해시와 일치합니다.")

        try:
            aes_key = recipient_private_key.decrypt(
                package.wrapped_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        except ValueError as exc:
            raise VerificationError("AES 키 해제", "현재 Bob 개인키로 AES 키를 해제할 수 없습니다.") from exc
        if len(aes_key) != AES_KEY_BYTES:
            raise VerificationError("AES 키 해제", "해제된 AES 키 길이가 올바르지 않습니다.")
        _append_pass(trace, "AES 키 해제", "Bob의 RSA 개인키로 RSA-OAEP 포장 키를 해제했습니다.")

        nonce = base64.b64decode(package.manifest["nonce_b64"], validate=True)
        try:
            plaintext = AESGCM(aes_key).decrypt(nonce, package.ciphertext, None)
        except InvalidTag as exc:
            raise VerificationError("AES-GCM 인증", "GCM 인증 태그 검증에 실패했습니다. 평문 파일을 만들지 않습니다.") from exc
        _append_pass(trace, "AES-GCM 인증", "인증 태그를 검증하고 파일을 복호화했습니다.")
        return DecryptionResult(plaintext, _safe_filename(package.manifest["original_filename"]), trace)
    except VerificationError as exc:
        _append_fail(trace, exc)
        exc.trace = trace  # type: ignore[attr-defined]
        raise


def tamper_ciphertext(package: EncryptedPackage) -> EncryptedPackage:
    """Return a copy with a single ciphertext byte flipped for the integrated attack demo."""
    changed = bytearray(package.ciphertext)
    changed[0] ^= 0x01
    return EncryptedPackage(package.object_id, bytes(changed), package.wrapped_key, dict(package.manifest), package.signature)


def tamper_manifest_recipient(package: EncryptedPackage) -> EncryptedPackage:
    """Return a copy with an unsigned recipient change for the signature attack demo."""
    changed_manifest = dict(package.manifest)
    changed_manifest["recipient_key_id"] = "mallory-2026"
    return EncryptedPackage(package.object_id, package.ciphertext, package.wrapped_key, changed_manifest, package.signature)


def gcm_tamper_experiment(
    package: EncryptedPackage,
    *,
    recipient_private_key: rsa.RSAPrivateKey,
) -> list[VerificationEvent]:
    """Demonstrate AES-GCM InvalidTag after deliberately bypassing package hash checks.

    This is a controlled cryptographic experiment, not the normal integrated
    verification flow. The normal flow stops earlier at the signed hash check.
    """
    trace: list[VerificationEvent] = []
    try:
        aes_key = recipient_private_key.decrypt(
            package.wrapped_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        nonce = base64.b64decode(package.manifest["nonce_b64"], validate=True)
        changed = bytearray(package.ciphertext)
        changed[0] ^= 0x01
        try:
            AESGCM(aes_key).decrypt(nonce, bytes(changed), None)
        except InvalidTag:
            trace.append(
                VerificationEvent(
                    "AES-GCM 원리 실험",
                    True,
                    "의도적으로 변조한 암호문을 직접 복호화하자 InvalidTag가 발생했습니다.",
                )
            )
            return trace
        raise TrustBoxError("GCM 변조 실험이 예상과 다르게 성공했습니다.")
    except (ValueError, TrustBoxError) as exc:
        trace.append(VerificationEvent("AES-GCM 원리 실험", False, str(exc)))
        return trace
