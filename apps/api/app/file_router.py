import hashlib
from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Response
from starlette.concurrency import run_in_threadpool

from app.core.auth import CurrentUser, get_current_user
from app.core.config import get_settings
from app.core.crypto import verify_completion, canonical
from app.core.errors import ApiError, ErrorCode
from app.core.file_models import CompleteRequest, PermissionRequest, UploadRequest, binary
from app.infrastructure.storage import get_storage
from app.infrastructure.supabase import get_user_data_api, finalize_verified_upload

router = APIRouter(prefix="/v1", tags=["files"])


async def one(db, table, **filters):
    rows = await db.request("GET", table, params={"select": "*", **filters, "limit": "1"})
    if not rows:
        raise ApiError(ErrorCode.NOT_FOUND)
    return rows[0]


@router.post("/uploads", status_code=201)
async def create_upload(payload: UploadRequest, db=Depends(get_user_data_api), storage=Depends(get_storage)):
    result = await db.request("POST", "rpc/create_upload", json={"p_plain_size": payload.plain_size,
        "p_chunk_size": payload.chunk_size, "p_chunk_count": payload.chunk_count})
    upload_id = result["uploadId"]
    return {**result, "expiresIn": storage.ttl, "chunks": [
        {"index": i, "url": await run_in_threadpool(storage.presign, f"staging/{upload_id}/{i}", upload=True),
         "headers": {"Content-Type": "application/octet-stream"}} for i in range(payload.chunk_count)]}


@router.post("/uploads/{upload_id}/complete")
async def complete_upload(upload_id: UUID, payload: CompleteRequest,
        user: CurrentUser = Depends(get_current_user), db=Depends(get_user_data_api),
        storage=Depends(get_storage), settings=Depends(get_settings)):
    session = await one(db, "upload_sessions", id=f"eq.{upload_id}", owner_id=f"eq.{user.user_id}")
    file = await one(db, "files", id=f"eq.{session['file_id']}", owner_id=f"eq.{user.user_id}")
    manifest = payload.manifest
    if (str(manifest.file_id) != file["id"] or any(getattr(manifest, field) != file[field]
            for field in ("plain_size", "chunk_size", "chunk_count"))):
        raise ApiError(ErrorCode.CONFLICT)
    keyring = await one(db, "user_keyrings", user_id=f"eq.{user.user_id}")
    if keyring["key_version"] != manifest.signing_key_id or keyring["key_version"] != payload.recipient_key_version:
        raise ApiError(ErrorCode.CONFLICT)
    digest = verify_completion(payload, keyring["signing_public_key_jwk"])
    fingerprint = hashlib.sha256(canonical(payload.model_dump(mode="json", by_alias=True))).hexdigest()
    if session["status"] == "completed":
        if session.get("completion_fingerprint") != fingerprint:
            raise ApiError(ErrorCode.CONFLICT)
        return {"fileId": file["id"], "status": "ready"}
    if session["status"] != "open" or datetime.fromisoformat(session["expires_at"].replace("Z", "+00:00")) <= datetime.now(timezone.utc):
        raise ApiError(ErrorCode.CONFLICT)
    # Fail before creating objects if the privileged completion capability is absent.
    if not settings.supabase_service_role_key:
        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
    attempt = uuid4()
    chunks = []
    for c in manifest.chunks:
        size = min(manifest.chunk_size, manifest.plain_size - c.index * manifest.chunk_size) + 16
        target = f"sealed/{file['id']}/{attempt}/{c.index}"
        await run_in_threadpool(storage.seal, f"staging/{upload_id}/{c.index}", target, size, binary(c.cipher_sha256, 32))
        chunks.append({"chunk_index": c.index, "object_key": target, "cipher_size": size,
                       "iv": "\\x" + binary(c.iv).hex(), "cipher_sha256": "\\x" + binary(c.cipher_sha256).hex()})
    result = await finalize_verified_upload(settings, {"p_upload_id": str(upload_id), "p_owner_id": str(user.user_id),
        "p_fingerprint": fingerprint, "p_payload": {
            "manifest": manifest.model_dump(mode="json", by_alias=True),
            "manifest_bytes": "\\x" + binary(payload.manifest_bytes).hex(),
            "manifest_sha256": "\\x" + digest.hex(), "signature": "\\x" + binary(payload.signature).hex(),
            "metadata_envelope": payload.metadata_envelope, "signer_key_version": manifest.signing_key_id,
            "encrypted_fek": "\\x" + binary(payload.encrypted_fek).hex(),
            "recipient_key_version": payload.recipient_key_version, "chunks": chunks}})
    return result


@router.get("/files")
async def list_files(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0), db=Depends(get_user_data_api)):
    rows = await db.request("GET", "files", params={"select": "id,owner_id,status,plain_size,created_at",
        "status": "eq.ready", "order": "created_at.desc,id", "limit": str(limit), "offset": str(offset)})
    return {"files": [{"fileId": r["id"], "ownerId": r["owner_id"], "status": r["status"],
        "plainSize": r["plain_size"], "createdAt": r["created_at"]} for r in rows]}


@router.get("/files/{file_id}/download")
async def download(file_id: UUID, user: CurrentUser = Depends(get_current_user),
                   db=Depends(get_user_data_api), storage=Depends(get_storage)):
    file = await one(db, "files", id=f"eq.{file_id}", status="eq.ready")
    permission = await one(db, "file_permissions", file_id=f"eq.{file_id}", user_id=f"eq.{user.user_id}", revoked_at="is.null")
    chunks = []
    while len(chunks) < file["chunk_count"]:
        page = await db.request("GET", "file_chunks", params={"select": "*", "file_id": f"eq.{file_id}",
            "order": "chunk_index", "limit": "1000", "offset": str(len(chunks))})
        if not page:
            break
        chunks.extend(page)
    if len(chunks) != file["chunk_count"]:
        raise ApiError(ErrorCode.CONFLICT)
    if [c["chunk_index"] for c in chunks] != list(range(file["chunk_count"])):
        raise ApiError(ErrorCode.CONFLICT)
    # Recheck authorization after storage operations, immediately before signing.
    for chunk in chunks:
        head = await run_in_threadpool(storage.head, chunk["object_key"])
        if head["ContentLength"] != chunk["cipher_size"]:
            raise ApiError(ErrorCode.CONFLICT)
    permission = await one(db, "file_permissions", file_id=f"eq.{file_id}", user_id=f"eq.{user.user_id}", revoked_at="is.null")
    import base64
    def b64(value):
        return base64.b64encode(bytes.fromhex(value[2:])).decode()
    return {"fileId": str(file_id), "manifest": file["manifest"], "manifestBytes": b64(file["manifest_bytes"]),
        "signature": b64(file["signature"]), "metadataEnvelope": file["metadata_envelope"],
        "encryptedFek": b64(permission["encrypted_fek"]), "recipientKeyVersion": permission["recipient_key_version"],
        "signerUserId": file["signer_user_id"], "signerKeyVersion": file["signer_key_version"],
        "signingPublicKeyJwk": file["signing_public_key_jwk"], "expiresIn": storage.ttl,
        "chunks": [{"index": c["chunk_index"], "url": await run_in_threadpool(storage.presign, c["object_key"])} for c in chunks]}


@router.post("/files/{file_id}/permissions", status_code=201)
async def share(file_id: UUID, payload: PermissionRequest, user: CurrentUser = Depends(get_current_user), db=Depends(get_user_data_api)):
    await one(db, "files", id=f"eq.{file_id}", owner_id=f"eq.{user.user_id}", status="eq.ready")
    result = await db.request("POST", "rpc/grant_file_permission", json={"p_file_id": str(file_id),
        "p_recipient_user_id": str(payload.recipient_user_id), "p_encrypted_fek": "\\x" + binary(payload.encrypted_fek).hex(),
        "p_recipient_key_version": payload.recipient_key_version})
    return {"permissionId": result}


@router.delete("/files/{file_id}/permissions/{user_id}", status_code=204)
async def revoke(file_id: UUID, user_id: UUID, user: CurrentUser = Depends(get_current_user), db=Depends(get_user_data_api)):
    await one(db, "files", id=f"eq.{file_id}", owner_id=f"eq.{user.user_id}")
    if user_id == user.user_id:
        raise ApiError(ErrorCode.VALIDATION_ERROR)
    await db.request("POST", "rpc/revoke_file_permission", json={"p_file_id": str(file_id), "p_recipient_user_id": str(user_id)})
    return Response(status_code=204)
