import pytest
from pydantic import ValidationError

from app.core.auth import LocalKeyVerifier
from app.core.config import ConfigurationError, Settings, get_settings


def test_environment_loading(monkeypatch):
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("SUPABASE_URL", "https://test.invalid")
    monkeypatch.setenv("SUPABASE_ANON_KEY", "test-public-key")
    config = Settings(_env_file=None)
    config.require_database()
    assert config.issuer == "https://test.invalid/auth/v1"
    assert config.jwt_audience == "authenticated"


def test_mock_health_needs_no_external_settings():
    config = Settings(_env_file=None, app_env="test")
    assert config.auth_mode == "unconfigured"
    with pytest.raises(ConfigurationError): config.require_database()


@pytest.mark.parametrize("values", [{"auth_mode": "jwks"}, {"app_env": "production", "auth_mode": "local"},
                                      {"jwt_algorithms": ["HS256"]}, {"auth_mode": "mock"}])
def test_invalid_settings(values):
    with pytest.raises((ValidationError, ConfigurationError)):
        Settings(_env_file=None, **values)


def test_production_local_verifier_blocked():
    with pytest.raises(ValueError):
        LocalKeyVerifier(Settings(_env_file=None, app_env="production"), "unused")


def test_secrets_hidden(monkeypatch):
    config = Settings(_env_file=None, supabase_anon_key="test-secret-marker")
    assert "test-secret-marker" not in repr(config)
    monkeypatch.setenv("SUPABASE_URL", "https://user:test-secret-marker@test.invalid")
    get_settings.cache_clear()
    try:
        with pytest.raises(ConfigurationError) as error: get_settings()
        assert "test-secret-marker" not in str(error.value)
    finally:
        get_settings.cache_clear()
