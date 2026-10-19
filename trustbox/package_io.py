"""Safe serialisation of the four opaque files exchanged with the storage server."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

from .core import EncryptedPackage, TrustBoxError, manifest_json, parse_manifest


PACKAGE_FILES = ("ciphertext.bin", "wrapped_key.bin", "manifest.json", "signature.bin")
MAX_ZIP_BYTES = 40 * 1024 * 1024


def package_to_zip(package: EncryptedPackage) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("ciphertext.bin", package.ciphertext)
        archive.writestr("wrapped_key.bin", package.wrapped_key)
        archive.writestr("manifest.json", manifest_json(package.manifest))
        archive.writestr("signature.bin", package.signature)
    return buffer.getvalue()


def package_from_zip(blob: bytes, *, expected_object_id: str) -> EncryptedPackage:
    if not blob or len(blob) > MAX_ZIP_BYTES:
        raise TrustBoxError("서버에서 받은 패키지 크기가 올바르지 않습니다.")
    try:
        with zipfile.ZipFile(io.BytesIO(blob), "r") as archive:
            names = set(archive.namelist())
            if names != set(PACKAGE_FILES):
                raise TrustBoxError("패키지에 예상하지 않은 파일이 있거나 필수 파일이 없습니다.")
            contents = {name: archive.read(name) for name in PACKAGE_FILES}
    except zipfile.BadZipFile as exc:
        raise TrustBoxError("서버 응답이 유효한 TrustBox 패키지 ZIP이 아닙니다.") from exc
    manifest = parse_manifest(contents["manifest.json"])
    return EncryptedPackage(
        expected_object_id,
        contents["ciphertext.bin"],
        contents["wrapped_key.bin"],
        manifest,
        contents["signature.bin"],
    )


def write_package_directory(package: EncryptedPackage, destination: Path) -> None:
    """Write a local inspection copy; never use input-controlled file names."""
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "ciphertext.bin").write_bytes(package.ciphertext)
    (destination / "wrapped_key.bin").write_bytes(package.wrapped_key)
    (destination / "manifest.json").write_bytes(manifest_json(package.manifest))
    (destination / "signature.bin").write_bytes(package.signature)
