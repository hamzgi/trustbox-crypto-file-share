import asyncio
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr

from app.core.auth import CurrentUser
from app.core.config import Settings
from app.core.errors import ApiError, ErrorCode
from app.infrastructure.supabase import UserDataApi, server_rpc


def config():
    return Settings(_env_file=None, supabase_url="https://test.invalid", supabase_anon_key="test-public-key")


def test_concurrent_user_isolation():
    seen = []
    async def handler(request):
        await asyncio.sleep(0)
        seen.append((request.headers["authorization"], request.headers["apikey"], str(request.url)))
        return httpx.Response(200, json=[])
    async def run(token):
        user = CurrentUser(user_id=uuid4(), access_token=SecretStr(token))
        async with UserDataApi(config(), user, httpx.MockTransport(handler)) as client:
            assert await client.request("GET", "files", params={"select": "id"}) == []
    async def both(): await asyncio.gather(run("test-user-a"), run("test-user-b"))
    asyncio.run(both())
    assert {row[0] for row in seen} == {"Bearer test-user-a", "Bearer test-user-b"}
    assert all(row[1] == "test-public-key" and row[2] == "https://test.invalid/rest/v1/files?select=id" for row in seen)


@pytest.mark.parametrize("status", [200, 201, 204])
def test_successful_minimal_write_has_no_json_body(status):
    async def run():
        user = CurrentUser(user_id=uuid4(), access_token=SecretStr("test-token"))
        async with UserDataApi(config(), user, httpx.MockTransport(lambda request: httpx.Response(status))) as client:
            assert await client.request("POST", "user_keyrings", json={}) is None
    asyncio.run(run())


def test_empty_successful_read_is_still_an_upstream_error():
    async def run():
        user = CurrentUser(user_id=uuid4(), access_token=SecretStr("test-token"))
        async with UserDataApi(config(), user, httpx.MockTransport(lambda request: httpx.Response(200))) as client:
            with pytest.raises(ApiError) as error:
                await client.request("GET", "user_keyrings")
            assert error.value.code == ErrorCode.UPSTREAM_UNAVAILABLE
    asyncio.run(run())


@pytest.mark.parametrize("failure,expected", [("timeout", ErrorCode.UPSTREAM_UNAVAILABLE),
    (500, ErrorCode.UPSTREAM_UNAVAILABLE), (401, ErrorCode.UNAUTHENTICATED),
    (403, ErrorCode.FORBIDDEN), (409, ErrorCode.CONFLICT), (302, ErrorCode.UPSTREAM_UNAVAILABLE),
    ("bad_json", ErrorCode.UPSTREAM_UNAVAILABLE)])
def test_upstream_failures(failure, expected):
    def handler(request):
        if failure == "timeout": raise httpx.ReadTimeout("test-secret-marker", request=request)
        if failure == "bad_json": return httpx.Response(200, text="test-secret-marker")
        return httpx.Response(failure, text="test-secret-marker")
    async def run():
        user = CurrentUser(user_id=uuid4(), access_token=SecretStr("test-token"))
        async with UserDataApi(config(), user, httpx.MockTransport(handler)) as client:
            with pytest.raises(ApiError) as error: await client.request("GET", "files")
            assert error.value.code == expected
            assert "test-secret-marker" not in str(error.value)
    asyncio.run(run())


def test_no_arbitrary_url():
    async def run():
        user = CurrentUser(user_id=uuid4(), access_token=SecretStr("test-token"))
        async with UserDataApi(config(), user, httpx.MockTransport(lambda r: pytest.fail("Unexpected request"))) as client:
            with pytest.raises(ValueError): await client.request("GET", "https://evil.invalid")
    asyncio.run(run())


@pytest.mark.parametrize("key,is_legacy", [("sb_secret_synthetic", False), ("legacy-synthetic-jwt", True)])
def test_server_rpc_uses_correct_key_header(key, is_legacy):
    settings = Settings(_env_file=None, supabase_url="https://test.invalid", supabase_anon_key="test-public-key",
                        supabase_service_role_key=SecretStr(key))
    def handler(request):
        assert request.headers["apikey"] == key
        assert request.headers.get("authorization") == ("Bearer " + key if is_legacy else None)
        return httpx.Response(200, json={"ok": True})
    result = asyncio.run(server_rpc(settings, "claim_upload_cleanup", {}, transport=httpx.MockTransport(handler)))
    assert result == {"ok": True}


@pytest.mark.parametrize("sqlstate,expected",[("22023",ErrorCode.VALIDATION_ERROR),
    ("23514",ErrorCode.VALIDATION_ERROR),("55000",ErrorCode.CONFLICT),("unknown",ErrorCode.UPSTREAM_UNAVAILABLE)])
def test_database_errors_are_redacted(sqlstate,expected):
    async def run():
        user = CurrentUser(user_id=uuid4(),access_token=SecretStr("test-only"))
        transport = httpx.MockTransport(lambda request: httpx.Response(400,json={"code":sqlstate,"message":"secret-marker"}))
        async with UserDataApi(config(),user,transport) as client:
            with pytest.raises(ApiError) as exc:
                await client.request("POST","rpc/grant_file_permission",json={})
            assert exc.value.code == expected
            assert "secret-marker" not in str(exc.value)
    asyncio.run(run())
