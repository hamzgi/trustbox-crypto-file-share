from fastapi import APIRouter, Depends, status
from pydantic import ValidationError
from app.core.auth import CurrentUser, get_current_user
from app.core.crypto import public_rsa
from app.core.file_models import binary
from app.core.errors import ApiError, ErrorCode
from app.infrastructure.supabase import get_user_data_api

from .schemas import KeyringResponse, KeyringUpsertRequest

router = APIRouter(prefix="/v1/keyring", tags=["identity"])


def validated_keyring_data(payload: KeyringUpsertRequest, user: CurrentUser) -> dict:
    try:
        public_rsa(payload.encryption_public_key_jwk, "RSA-OAEP-256")
        public_rsa(payload.signing_public_key_jwk, "PS256")
        if payload.encryption_public_key_jwk["n"] == payload.signing_public_key_jwk["n"]:
            raise ValueError()
        bundle = payload.encrypted_private_key_bundle
        binary(bundle.iv, 12)
        binary(bundle.kdf.salt, 16)
        if len(binary(bundle.ciphertext)) < 16:
            raise ValueError()
    except (ValueError, TypeError, KeyError):
        raise ApiError(ErrorCode.VALIDATION_ERROR) from None
    data = payload.model_dump(mode="json")
    data["encrypted_private_key_bundle"] = bundle.model_dump(mode="json", by_alias=True)
    data["user_id"] = str(user.user_id)
    return data


@router.post("", response_model=KeyringResponse, status_code=status.HTTP_201_CREATED)
async def create_or_replace_keyring(payload: KeyringUpsertRequest,
        user: CurrentUser = Depends(get_current_user), db=Depends(get_user_data_api)) -> KeyringResponse:
    data = validated_keyring_data(payload, user)
    # SQL trigger rejects key replacement until version history exists.
    await db.request("POST", "user_keyrings", json=data,
        params={"on_conflict": "user_id"}, prefer="resolution=merge-duplicates")
    return KeyringResponse(**data)


@router.post("/initial", response_model=KeyringResponse, status_code=status.HTTP_201_CREATED)
async def create_initial_keyring(payload: KeyringUpsertRequest,
        user: CurrentUser = Depends(get_current_user), db=Depends(get_user_data_api)) -> KeyringResponse:
    """Create only: DB uniqueness resolves concurrent requests without replacing keys."""
    data = validated_keyring_data(payload, user)
    rows = await db.request("POST", "user_keyrings", json=data, prefer="return=representation")
    if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
            or str(rows[0].get("user_id")) != str(user.user_id)):
        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
    try:
        # PostgREST returns DB-managed columns (such as created_at/updated_at)
        # in addition to the public API contract. Never expose those implicitly.
        return KeyringResponse(**{name: rows[0][name] for name in KeyringResponse.model_fields})
    except (KeyError, ValidationError, TypeError):
        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None


@router.get("/me", response_model=KeyringResponse)
async def read_my_keyring(user: CurrentUser = Depends(get_current_user), db=Depends(get_user_data_api)) -> KeyringResponse:
    rows = await db.request("GET", "user_keyrings", params={"select": "*", "user_id": f"eq.{user.user_id}", "limit": "1"})
    if not rows:
        raise ApiError(ErrorCode.NOT_FOUND)
    return KeyringResponse(**{name: rows[0][name] for name in KeyringResponse.model_fields})
