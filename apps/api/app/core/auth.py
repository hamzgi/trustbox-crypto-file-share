from typing import Annotated, Protocol
from uuid import UUID
from math import isfinite

import httpx
import jwt
from fastapi import Depends, Header
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from .config import Settings, get_settings
from .errors import ApiError, ErrorCode


class CurrentUser(BaseModel):
    model_config = ConfigDict(frozen=True)
    user_id: UUID
    access_token: SecretStr = Field(exclude=True, repr=False)


class InvalidToken(Exception):
    pass


class TokenVerifier(Protocol):
    async def verify(self, token: str) -> UUID: ...


def decode_subject(token: str, key, settings: Settings) -> UUID:
    try:
        claims = jwt.decode(
            token, key, algorithms=settings.jwt_algorithms,
            issuer=settings.issuer, audience=settings.jwt_audience,
            options={"require": ["sub", "iss", "aud", "exp"], "verify_nbf": True},
        )
        if not isinstance(claims["sub"], str):
            raise ValueError()
        # NumericDate values must be numeric, never strings or booleans.
        for name in ("exp", "nbf", "iat"):
            if name in claims and (isinstance(claims[name], bool) or not isinstance(claims[name], (int, float)) or not isfinite(claims[name])):
                raise ValueError()
        return UUID(claims["sub"])
    except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
        raise InvalidToken() from None


class LocalKeyVerifier:
    """Real signature verification using an injected local PUBLIC key, never a bypass."""
    def __init__(self, settings: Settings, public_key):
        if settings.app_env == "production" or settings.auth_mode != "local":
            raise ValueError("Local verifier is restricted to local/test environments")
        self.settings, self.public_key = settings, public_key

    async def verify(self, token: str) -> UUID:
        return decode_subject(token, self.public_key, self.settings)


class JwksVerifier:
    """Fetch only the configured project JWKS; ignore token jku/x5u entirely."""
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        if settings.auth_mode != "jwks":
            raise ValueError("JWKS authentication is not configured")
        self.settings, self.transport = settings, transport

    async def verify(self, token: str) -> UUID:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") not in self.settings.jwt_algorithms or not isinstance(header.get("kid"), str) or header.get("crit"):
                raise InvalidToken()
        except jwt.PyJWTError:
            raise InvalidToken() from None
        try:
            async with httpx.AsyncClient(transport=self.transport, timeout=self.settings.http_timeout_seconds, follow_redirects=False, trust_env=False) as client:
                result = await client.get(self.settings.jwks_url)
                result.raise_for_status()
                keys = result.json()["keys"]
            matches = [key for key in keys if key.get("kid") == header["kid"]
                       and key.get("use", "sig") == "sig"
                       and key.get("alg", header["alg"]) == header["alg"]
                       and "verify" in key.get("key_ops", ["verify"])]
            if len(matches) != 1:
                raise InvalidToken()
            key = jwt.PyJWK.from_dict(matches[0], algorithm=header["alg"]).key
        except httpx.HTTPError:
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None
        except (ValueError, KeyError, TypeError, jwt.PyJWTError, AttributeError):
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None
        return decode_subject(token, key, self.settings)


def get_token_verifier(
    settings: Annotated[Settings, Depends(get_settings)],
    authorization: Annotated[str | None, Header()] = None,
) -> TokenVerifier:
    parts = authorization.split() if authorization else []
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise ApiError(ErrorCode.UNAUTHENTICATED)
    if settings.auth_mode != "jwks":
        # Local verification is injected explicitly by tests; no production bypass.
        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
    return JwksVerifier(settings)


async def get_current_user(
    authorization: Annotated[str | None, Header()] = None,
    verifier: TokenVerifier = Depends(get_token_verifier),
) -> CurrentUser:
    if not authorization:
        raise ApiError(ErrorCode.UNAUTHENTICATED)
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise ApiError(ErrorCode.UNAUTHENTICATED)
    try:
        user_id = await verifier.verify(parts[1])
    except InvalidToken:
        raise ApiError(ErrorCode.UNAUTHENTICATED) from None
    return CurrentUser(user_id=user_id, access_token=SecretStr(parts[1]))
