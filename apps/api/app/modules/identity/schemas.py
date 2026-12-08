from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def to_camel(value: str) -> str:
    head, *tail = value.split("_")
    return head + "".join(word.title() for word in tail)


class CamelCaseModel(BaseModel):
    """HTTP transport uses the TypeScript/Web Crypto camelCase contract."""

    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, extra="forbid", hide_input_in_errors=True)


class KdfParameters(CamelCaseModel):
    algorithm: Literal["PBKDF2"]
    hash: Literal["SHA-256"]
    iterations: int = Field(ge=600_000, le=10_000_000)
    salt: str = Field(min_length=1)


class EncryptedPrivateKeyBundle(CamelCaseModel):
    """Opaque encrypted browser payload; API must never decrypt this value."""

    format_version: Literal[1]
    kdf: KdfParameters
    iv: str = Field(min_length=1)
    ciphertext: str = Field(min_length=1, max_length=100000)


class KeyringUpsertRequest(CamelCaseModel):
    encryption_public_key_jwk: dict[str, Any]
    signing_public_key_jwk: dict[str, Any]
    encrypted_private_key_bundle: EncryptedPrivateKeyBundle
    key_version: str = Field(default="v1", min_length=1, max_length=64)

    @field_validator("key_version")
    @classmethod
    def nonempty_version(cls, value):
        if not value.strip():
            raise ValueError("Empty key version")
        return value


class KeyringResponse(CamelCaseModel):
    user_id: str
    encryption_public_key_jwk: dict[str, Any]
    signing_public_key_jwk: dict[str, Any]
    encrypted_private_key_bundle: EncryptedPrivateKeyBundle
    key_version: str
