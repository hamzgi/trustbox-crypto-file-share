import asyncio
import json
import time
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app.core.auth import (CurrentUser, JwksVerifier, LocalKeyVerifier,
                           get_current_user, get_token_verifier)
from app.core.config import Settings
from app.core.errors import install_error_handlers


def claims():
    return {"sub": str(uuid4()), "iss": "https://test.invalid/auth/v1",
            "aud": "authenticated", "exp": int(time.time()) + 300}


def settings(**kwargs):
    return Settings(_env_file=None, app_env="test", auth_mode="local",
                    jwt_issuer="https://test.invalid/auth/v1", **kwargs)


def client_for(verifier):
    app = FastAPI()
    install_error_handlers(app)
    app.dependency_overrides[get_token_verifier] = lambda: verifier

    @app.get("/private")
    async def private(user: CurrentUser = Depends(get_current_user)):
        return {"userId": str(user.user_id)}

    return TestClient(app, raise_server_exceptions=False)


def test_success(signing_key):
    payload = claims()
    token = jwt.encode(payload, signing_key, algorithm="RS256")
    with client_for(LocalKeyVerifier(settings(), signing_key.public_key())) as client:
        response = client.get("/private", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200
        assert response.json()["userId"] == payload["sub"]


@pytest.mark.parametrize("header", [None, "Basic abc", "Bearer", "Bearer a b", ""])
def test_bad_header(signing_key, header):
    with client_for(LocalKeyVerifier(settings(), signing_key.public_key())) as client:
        response = client.get("/private", headers={} if header is None else {"Authorization": header})
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("case", ["tampered", "expired", "wrong_key", "algorithm", "issuer", "audience",
                                     "missing_sub", "missing_iss", "missing_aud", "missing_exp", "uuid", "nbf", "exp_type"])
def test_invalid_tokens(signing_key, case):
    payload = claims()
    key, algorithm = signing_key, "RS256"
    if case == "expired": payload["exp"] = int(time.time()) - 10
    if case == "wrong_key": key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if case == "algorithm": key, algorithm = "test-only-symmetric-key-long-enough", "HS256"
    if case == "issuer": payload["iss"] = "https://wrong.invalid"
    if case == "audience": payload["aud"] = "wrong"
    if case.startswith("missing_"): payload.pop(case.removeprefix("missing_"))
    if case == "uuid": payload["sub"] = "not-a-uuid"
    if case == "nbf": payload["nbf"] = int(time.time()) + 300
    if case == "exp_type": payload["exp"] = str(int(time.time()) + 300)
    token = jwt.encode(payload, key, algorithm=algorithm)
    if case == "tampered":
        head, body, signature = token.split(".")
        body = jwt.utils.base64url_encode(json.dumps({**payload, "sub": str(uuid4())}).encode()).decode()
        token = f"{head}.{body}.{signature}"
    with client_for(LocalKeyVerifier(settings(), signing_key.public_key())) as client:
        response = client.get("/private", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 401
        assert token not in response.text


def test_jwks_uses_only_configured_url(signing_key):
    config = Settings(_env_file=None, app_env="test", auth_mode="jwks",
                      supabase_url="https://test.invalid", supabase_anon_key="test-public-key")
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key()))
    public.update(kid="test-key", alg="RS256", use="sig")
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, json={"keys": [public]})

    token = jwt.encode(claims(), signing_key, algorithm="RS256",
                       headers={"kid": "test-key", "jku": "https://evil.invalid/keys"})
    verifier = JwksVerifier(config, httpx.MockTransport(handler))
    result = asyncio.run(verifier.verify(token))
    assert str(result) == jwt.decode(token, signing_key.public_key(), algorithms=["RS256"], audience="authenticated")["sub"]
    assert seen == ["https://test.invalid/auth/v1/.well-known/jwks.json"]


@pytest.mark.parametrize("mode", ["unknown_key", "timeout", "bad_json"])
def test_jwks_failures(signing_key, mode):
    config = Settings(_env_file=None, app_env="test", auth_mode="jwks",
                      supabase_url="https://test.invalid", supabase_anon_key="test-public-key")
    def handler(request):
        if mode == "timeout": raise httpx.ReadTimeout("secret", request=request)
        return httpx.Response(200, json={"keys": []}) if mode == "unknown_key" else httpx.Response(200, text="not-json")
    token = jwt.encode(claims(), signing_key, algorithm="RS256", headers={"kid": "test-key"})
    with client_for(JwksVerifier(config, httpx.MockTransport(handler))) as client:
        response = client.get("/private", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == (401 if mode == "unknown_key" else 503)
        assert "secret" not in response.text


def test_unconfigured_auth_is_explicit():
    app = FastAPI()
    install_error_handlers(app)
    from app.core.config import get_settings
    app.dependency_overrides[get_settings] = lambda: Settings(_env_file=None)
    @app.get("/private")
    async def private(user: CurrentUser = Depends(get_current_user)):
        return {}
    with TestClient(app) as client:
        assert client.get("/private").status_code == 401
        assert client.get("/private", headers={"Authorization": "Bearer unused"}).status_code == 503


def test_user_serialization_never_includes_token():
    from pydantic import SecretStr
    user = CurrentUser(user_id=uuid4(), access_token=SecretStr("test-secret-marker"))
    assert "access_token" not in user.model_dump()
    assert "test-secret-marker" not in repr(user)
