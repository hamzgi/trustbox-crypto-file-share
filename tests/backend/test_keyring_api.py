import base64
import json
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.auth import CurrentUser, get_current_user
from app.core.config import Settings
from app.core.errors import ApiError, ErrorCode
from app.infrastructure.supabase import get_user_data_api
from app.main import app, create_app
from test_crypto_integration import crypto_keys


class Keyrings:
    row = None
    async def request(self, method, resource, *, params=None,json=None,prefer=None):
        assert resource == "user_keyrings"
        if method == "POST":
            if prefer == "return=representation" and self.row:
                raise ApiError(ErrorCode.CONFLICT)
            assert prefer in ("resolution=merge-duplicates", "return=representation")
            # Match PostgREST's return=representation: DB defaults are returned
            # alongside the fields supplied by the caller.
            self.row = {**json, "created_at":"internal-created", "updated_at":"internal-updated"}
        return [self.row] if self.row else []


@pytest.fixture
def keyring_api():
    db = Keyrings()
    user_id = str(uuid4())
    app.dependency_overrides[get_current_user] = lambda: CurrentUser(user_id=user_id,access_token=SecretStr("test-only"))
    app.dependency_overrides[get_user_data_api] = lambda: db
    with TestClient(app) as client:
        yield client,db,user_id
    app.dependency_overrides.clear()


def payload(keys):
    b64 = lambda value: base64.b64encode(value).decode()
    encryption_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(keys[1].public_key()))
    # Match Web Crypto RSA-OAEP export; PyJWT exports signature verification usage.
    encryption_jwk.update(key_ops=["encrypt"], alg="RSA-OAEP-256")
    return {"encryptionPublicKeyJwk":encryption_jwk,
        "signingPublicKeyJwk":json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(keys[0].public_key())),
        "encryptedPrivateKeyBundle":{"formatVersion":1,"iv":b64(b"i"*12),"ciphertext":b64(b"c"*32),
            "kdf":{"algorithm":"PBKDF2","hash":"SHA-256","iterations":600000,"salt":b64(b"s"*16)}},"keyVersion":"v1"}


def test_keyring_store_and_read_own_bundle(keyring_api,crypto_keys):
    client,db,user = keyring_api
    assert client.get("/v1/keyring/me").status_code == 404
    response = client.post("/v1/keyring",json=payload(crypto_keys))
    assert response.status_code == 201,response.text
    assert response.json()["userId"] == user
    assert "createdAt" not in response.json() and "updatedAt" not in response.json()
    db.row["created_at"] = "internal-timestamp"
    assert client.get("/v1/keyring/me").json() == response.json()


def test_initial_keyring_insert_never_replaces_existing(keyring_api,crypto_keys):
    client, db, user = keyring_api
    first = payload(crypto_keys)
    response = client.post("/v1/keyring/initial", json=first)
    assert response.status_code == 201, response.text
    assert response.json()["userId"] == user
    assert "createdAt" not in response.json() and "updatedAt" not in response.json()
    stored = db.row.copy()
    second = payload(crypto_keys)
    second["encryptedPrivateKeyBundle"]["ciphertext"] = base64.b64encode(b"changed-ciphertext").decode()
    response = client.post("/v1/keyring/initial", json=second)
    assert response.status_code == 409
    assert db.row == stored


@pytest.mark.parametrize("rows", [None, [], [None], [{"user_id": "another-user"}]])
def test_initial_keyring_rejects_unexpected_storage_response(keyring_api,crypto_keys,rows):
    client, db, _user = keyring_api
    async def unexpected(*args, **kwargs):
        return rows
    db.request = unexpected
    assert client.post("/v1/keyring/initial", json=payload(crypto_keys)).status_code == 503


@pytest.mark.parametrize("change",["private","sameKey","iv","salt","plaintext","userId","keyOps","emptyVersion"])
def test_invalid_keyring_never_persisted(keyring_api,crypto_keys,change):
    client,db,user = keyring_api
    data = payload(crypto_keys)
    if change == "private": data["signingPublicKeyJwk"]["d"] = "private-not-allowed"
    if change == "sameKey": data["encryptionPublicKeyJwk"] = data["signingPublicKeyJwk"]
    if change == "iv": data["encryptedPrivateKeyBundle"]["iv"] = "bad"
    if change == "salt": data["encryptedPrivateKeyBundle"]["kdf"]["salt"] = "bad"
    if change == "plaintext": data["privateKey"] = "not-allowed"
    if change == "userId": data["userId"] = str(uuid4())
    if change == "keyOps": data["signingPublicKeyJwk"]["key_ops"] = ["sign"]
    if change == "emptyVersion": data["keyVersion"] = "  "
    assert client.post("/v1/keyring",json=data).status_code == 422
    assert db.row is None


def test_cors_preflight():
    application = create_app(Settings(_env_file=None,cors_origins=["http://localhost:3000"],
        extra_cors_origins=["https://additional.example"]))
    with TestClient(application) as client:
        good = client.options("/v1/uploads",headers={"Origin":"http://localhost:3000",
            "Access-Control-Request-Method":"POST","Access-Control-Request-Headers":"authorization,content-type"})
        bad = client.options("/v1/uploads",headers={"Origin":"https://untrusted.example",
            "Access-Control-Request-Method":"POST"})
        extra = client.options("/v1/uploads",headers={"Origin":"https://additional.example",
            "Access-Control-Request-Method":"POST","Access-Control-Request-Headers":"authorization,content-type"})
    assert good.status_code == 200
    assert good.headers["Access-Control-Allow-Origin"] == "http://localhost:3000"
    assert extra.status_code == 200
    assert extra.headers["Access-Control-Allow-Origin"] == "https://additional.example"
    assert "Access-Control-Allow-Origin" not in bad.headers
