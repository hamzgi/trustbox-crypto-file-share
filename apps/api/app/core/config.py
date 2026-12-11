from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPOSITORY_ENV_FILE = Path(__file__).resolve().parents[4] / ".env"


class ConfigurationError(RuntimeError):
    """Intentionally contains no configuration input values."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=REPOSITORY_ENV_FILE, env_file_encoding="utf-8",
        case_sensitive=False, extra="ignore", hide_input_in_errors=True,
    )
    app_env: Literal["local", "test", "production"] = "local"
    auth_mode: Literal["unconfigured", "jwks", "local"] = "unconfigured"
    supabase_url: str | None = Field(default=None, repr=False)
    supabase_anon_key: SecretStr | None = None
    cors_origins: list[str] = Field(default_factory=list)
    extra_cors_origins: list[str] = Field(default_factory=list)
    jwt_issuer: str | None = Field(default=None, repr=False)
    jwt_audience: str = "authenticated"
    jwt_algorithms: list[Literal["RS256", "ES256"]] = Field(default_factory=lambda: ["RS256", "ES256"])
    http_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    r2_endpoint: str | None = Field(default=None, repr=False)
    r2_bucket: str | None = None
    r2_access_key_id: SecretStr | None = None
    r2_secret_access_key: SecretStr | None = None
    r2_url_ttl_seconds: int = Field(default=120, ge=1, le=300)
    supabase_service_role_key: SecretStr | None = None

    def require_storage(self):
        if not all((self.r2_endpoint, self.r2_bucket, self.r2_access_key_id,
                    self.r2_secret_access_key)):
            raise ConfigurationError("R2 storage is not configured")
        try:
            parsed = urlsplit(self.r2_endpoint)
            port = parsed.port
        except ValueError:
            raise ConfigurationError("Invalid R2 endpoint") from None
        if (parsed.scheme != "https" or not parsed.hostname
                or not parsed.hostname.endswith(".r2.cloudflarestorage.com")
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in {"", "/"} or port not in {None, 443}):
            raise ConfigurationError("Invalid R2 endpoint")

    @model_validator(mode="after")
    def validate_configuration(self):
        if self.app_env == "production" and self.auth_mode == "local":
            raise ValueError("Local authentication is disabled in production")
        if self.supabase_url:
            parsed = urlsplit(self.supabase_url)
            if (parsed.scheme not in {"https", "http"} or not parsed.hostname
                    or parsed.username or parsed.password or parsed.query or parsed.fragment
                    or parsed.path not in {"", "/"}):
                raise ValueError("Invalid Supabase URL")
            if parsed.scheme != "https" and (self.app_env == "production" or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}):
                raise ValueError("HTTPS is required for remote Supabase")
        if not self.jwt_audience or not self.jwt_algorithms:
            raise ValueError("JWT audience and algorithms cannot be empty")
        if self.auth_mode == "jwks":
            self.require_database()
        return self

    @property
    def issuer(self) -> str:
        if self.jwt_issuer:
            return self.jwt_issuer
        if self.supabase_url:
            return self.supabase_url.rstrip("/") + "/auth/v1"
        raise ConfigurationError("JWT issuer is not configured")

    @property
    def jwks_url(self) -> str:
        if not self.supabase_url:
            raise ConfigurationError("JWT verification is not configured")
        return self.supabase_url.rstrip("/") + "/auth/v1/.well-known/jwks.json"

    def require_database(self) -> None:
        if not self.supabase_url or not self.supabase_anon_key or not self.supabase_anon_key.get_secret_value():
            raise ConfigurationError("Supabase user access is not configured")


@lru_cache
def get_settings() -> Settings:
    try:
        return Settings()
    except Exception:
        raise ConfigurationError("Invalid backend configuration") from None
