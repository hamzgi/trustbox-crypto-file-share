"""Backend integration models; browser encryption implementation remains team-owned."""
import base64
import binascii
from typing import Literal
from uuid import UUID

from pydantic import Field, model_validator
from .schemas import ApiModel


def binary(value: str, length: int | None = None) -> bytes:
    try:
        if not isinstance(value, str):
            raise ValueError()
        data = base64.b64decode(value, validate=True)
        if base64.b64encode(data).decode() != value or (length is not None and len(data) != length):
            raise ValueError()
        return data
    except (ValueError, binascii.Error):
        raise ValueError("Invalid canonical Base64") from None


MVP_MAX_PLAINTEXT_FILE_BYTES = 64 * 1024 * 1024


class UploadRequest(ApiModel):
    plain_size: int = Field(strict=True, ge=0, le=MVP_MAX_PLAINTEXT_FILE_BYTES)
    chunk_size: Literal[8388608] = 8388608
    chunk_count: int = Field(strict=True, ge=1, le=10000)

    @model_validator(mode="after")
    def sizes(self):
        if self.chunk_count != max(1, (self.plain_size + self.chunk_size - 1) // self.chunk_size):
            raise ValueError("Invalid chunk count")
        return self


class Chunk(ApiModel):
    index: int = Field(strict=True, ge=0)
    iv: str
    cipher_sha256: str

    @model_validator(mode="after")
    def encoded(self):
        binary(self.iv, 12)
        binary(self.cipher_sha256, 32)
        return self


class Manifest(UploadRequest):
    format_version: Literal[2]
    file_id: UUID
    chunks: list[Chunk] = Field(max_length=10000)
    signing_key_id: str = Field(min_length=1, max_length=64)
    metadata_sha256: str

    @model_validator(mode="after")
    def indexes(self):
        binary(self.metadata_sha256, 32)
        if [c.index for c in self.chunks] != list(range(self.chunk_count)):
            raise ValueError("Invalid chunk indexes")
        if len({c.iv for c in self.chunks}) != self.chunk_count:
            raise ValueError("Repeated GCM nonce")
        return self


class PermissionRequest(ApiModel):
    recipient_user_id: UUID
    encrypted_fek: str
    recipient_key_version: str = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def encoded(self):
        binary(self.encrypted_fek, 384)
        if not self.recipient_key_version.strip():
            raise ValueError("Empty version")
        return self


class CompleteRequest(ApiModel):
    manifest: Manifest
    manifest_bytes: str = Field(max_length=4000000)
    signature: str
    encrypted_fek: str
    recipient_key_version: str = Field(min_length=1, max_length=64)
    metadata_envelope: dict

    @model_validator(mode="after")
    def encoded(self):
        binary(self.manifest_bytes)
        binary(self.signature, 384)
        binary(self.encrypted_fek, 384)
        if not self.recipient_key_version.strip():
            raise ValueError("Empty version")
        # Opaque AES-GCM metadata, no plaintext filename or free-form fields.
        if set(self.metadata_envelope) != {"iv", "ciphertext"}:
            raise ValueError("Invalid metadata envelope")
        iv = self.metadata_envelope["iv"]
        binary(iv, 12)
        if not 16 <= len(binary(self.metadata_envelope["ciphertext"])) <= 65552:
            raise ValueError("Missing GCM tag")
        return self
