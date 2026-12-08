"""Local synthetic service: real API routes + JWT/crypto with isolated doubles.

Never connects to Supabase or R2; test endpoints are not included in the app.
"""
import os
import socket
import sys
import time
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "apps/api"), str(ROOT / "tests/backend")]
import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, Request, Response
from pydantic import SecretStr

import app.file_router as file_router
from app.core.auth import CurrentUser, LocalKeyVerifier, get_current_user, get_token_verifier
from app.core.config import Settings, get_settings
for name in list(os.environ):
    if name.lower() in Settings.model_fields:
        del os.environ[name]
Settings.model_config["env_file"] = None
os.environ["APP_ENV"] = "test"
os.environ["AUTH_MODE"] = "unconfigured"
from app.core.errors import ApiError, ErrorCode
from app.infrastructure.storage import R2Storage, get_storage
from app.infrastructure.supabase import get_user_data_api
from app.main import create_app
from test_file_api import Database
from test_storage import Objects, settings as storage_settings


class SyntheticDatabase(Database):
    async def request(self, method, resource, *, params=None, json=None, prefer=None):
        if method == "POST" and resource == "user_keyrings":
            if any(row["user_id"] == self.user for row in self.tables["user_keyrings"]):
                raise ApiError(ErrorCode.CONFLICT)
            self.tables["user_keyrings"].append(json)
            return [json]
        return await super().request(method, resource, params=params, json=json, prefer=prefer)


db = SyntheticDatabase()
objects = Objects()
storage = R2Storage(storage_settings(), objects)
storage.presign = lambda key, upload=False: "https://storage.example/" + quote(key, safe="/") + "?signature=synthetic"
settings = Settings(_env_file=None, app_env="test", auth_mode="local", jwt_issuer="https://auth.example/auth/v1",
                    supabase_service_role_key=SecretStr("synthetic"))
app = create_app(settings)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
verifier = LocalKeyVerifier(settings, key.public_key())
app.dependency_overrides[get_token_verifier] = lambda: verifier
app.dependency_overrides[get_settings] = lambda: settings
app.dependency_overrides[get_storage] = lambda: storage


def user_database(user: CurrentUser = Depends(get_current_user)):
    db.user = str(user.user_id)
    return db


app.dependency_overrides[get_user_data_api] = user_database
file_router.finalize_verified_upload = db.finalize


@app.get("/test/users")
async def users():
    def token(user_id):
        return jwt.encode({"sub": user_id, "iss": settings.jwt_issuer, "aud": "authenticated", "exp": int(time.time()) + 300}, key, algorithm="RS256")
    return {name: {"id": getattr(db, name), "token": token(getattr(db, name))} for name in ("alice", "bob", "charlie")}


@app.post("/test/recipient")
async def recipient(request: Request, user: CurrentUser = Depends(get_current_user)):
    del user
    user_id = (await request.json())["p_user_id"]
    rows = [row for row in db.tables["user_keyrings"] if row["user_id"] == user_id]
    return [{"user_id": row["user_id"], "key_version": row["key_version"],
             "encryption_public_key_jwk": row["encryption_public_key_jwk"]} for row in rows]


@app.put("/test/storage/{object_key:path}")
async def put_object(object_key: str, request: Request):
    if not object_key.startswith("staging/"):
        return Response(status_code=403)
    objects.objects[object_key] = await request.body()
    return Response(status_code=200)


@app.get("/test/storage/{object_key:path}")
async def get_object(object_key: str):
    data = objects.objects.get(object_key)
    return Response(content=data or b"", status_code=200 if data is not None else 404)


@app.post("/test/tamper/{file_id}")
async def tamper(file_id: str):
    target = next(row["object_key"] for row in db.tables["file_chunks"] if row["file_id"] == file_id)
    data = objects.objects[target]
    objects.objects[target] = bytes([data[0] ^ 1]) + data[1:]
    return {"tampered": True}


if __name__ == "__main__":
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    print(f"PORT={sock.getsockname()[1]}", flush=True)
    uvicorn.Server(uvicorn.Config(app, log_level="critical", access_log=False)).run(sockets=[sock])
