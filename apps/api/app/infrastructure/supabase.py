from collections.abc import AsyncIterator
from typing import Annotated
import re

import httpx
from fastapi import Depends

from app.core.auth import CurrentUser, get_current_user
from app.core.config import Settings, get_settings
from app.core.errors import ApiError, ErrorCode


class UserDataApi:
    """One client per authenticated request. No service-role capability."""
    def __init__(self, settings: Settings, user: CurrentUser, transport: httpx.AsyncBaseTransport | None = None):
        settings.require_database()
        self._client = httpx.AsyncClient(
            base_url=settings.supabase_url.rstrip("/") + "/rest/v1/",
            headers={"apikey": settings.supabase_anon_key.get_secret_value(),
                     "Authorization": "Bearer " + user.access_token.get_secret_value()},
            timeout=settings.http_timeout_seconds, transport=transport,
            follow_redirects=False, trust_env=False,
        )

    async def __aenter__(self):
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *args):
        await self._client.__aexit__(*args)

    async def request(self, method: str, resource: str, *, params=None, json=None, prefer=None):
        # Resource is selected by repository code, never a caller-provided URL.
        if not re.fullmatch(r"(?:rpc/)?[a-z][a-z0-9_]*", resource):
            raise ValueError("Invalid Data API resource")
        try:
            response = await self._client.request(method, resource, params=params, json=json,
                headers={"Prefer": prefer} if prefer else None)
            response.raise_for_status()
            # PostgREST's default return=minimal may send an empty 200 or 201
            # after a successful write; that is not a JSON decoding failure.
            if response.status_code == 204 or (method.upper() in {"POST", "PATCH", "DELETE"} and not response.content):
                return None
            return response.json()
        except httpx.HTTPStatusError as exc:
            code = {401: ErrorCode.UNAUTHENTICATED, 403: ErrorCode.FORBIDDEN,
                    404: ErrorCode.NOT_FOUND, 409: ErrorCode.CONFLICT}.get(exc.response.status_code, ErrorCode.UPSTREAM_UNAVAILABLE)
            if exc.response.status_code == 400:
                try:
                    sqlstate = exc.response.json().get("code")
                    if sqlstate in {"22023", "22P02", "23514", "23502"}:
                        code = ErrorCode.VALIDATION_ERROR
                    elif sqlstate == "55000":
                        code = ErrorCode.CONFLICT
                except (ValueError, AttributeError):
                    pass
            raise ApiError(code) from None
        except (httpx.HTTPError, ValueError):
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None


async def get_user_data_api(
    user: Annotated[CurrentUser, Depends(get_current_user)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AsyncIterator[UserDataApi]:
    async with UserDataApi(settings, user) as client:
        yield client


async def finalize_verified_upload(settings: Settings, payload: dict, *, transport=None):
    """Privileged capability used ONLY after user authorization and R2 verification.

    No table access, arbitrary resource, or user-supplied RPC name is accepted.
    """
    result = await server_rpc(settings, "finalize_verified_upload", payload, transport=transport)
    if (not isinstance(result, dict) or result.get("status") != "ready"
            or result.get("fileId") != payload["p_payload"]["manifest"]["fileId"]):
        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
    return result


async def server_rpc(settings: Settings, name: str, payload: dict, *, transport=None):
    """Server-only allowlist. Never available as a user-selected API resource."""
    if name not in {"finalize_verified_upload", "list_upload_cleanup_candidates", "claim_upload_cleanup"}:
        raise ValueError("Invalid server capability")
    if not settings.supabase_service_role_key:
        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
    settings.require_database()
    key = settings.supabase_service_role_key.get_secret_value()
    # New sb_secret keys authenticate through apikey, not an Authorization JWT.
    # Keep the bearer header only for the legacy service_role JWT.
    headers = {"apikey": key}
    if not key.startswith("sb_secret_"):
        headers["Authorization"] = "Bearer " + key
    try:
        async with httpx.AsyncClient(timeout=settings.http_timeout_seconds,
                follow_redirects=False, trust_env=False, transport=transport) as client:
            response = await client.post(
                settings.supabase_url.rstrip("/") + "/rest/v1/rpc/" + name,
                headers=headers, json=payload)
            if response.status_code == 409:
                raise ApiError(ErrorCode.CONFLICT)
            response.raise_for_status()
            return response.json()
    except (httpx.HTTPError, ValueError):
        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None
