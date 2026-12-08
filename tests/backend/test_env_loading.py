from pathlib import Path

import pytest

from app.core.config import REPOSITORY_ENV_FILE, Settings, get_settings


@pytest.fixture
def fake_env(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text(
        "SUPABASE_URL=https://test.invalid\n"
        "SUPABASE_ANON_KEY=sb_publishable_test_only\n"
        "AUTH_MODE=jwks\nJWT_AUDIENCE=authenticated\n"
        "NEXT_PUBLIC_SUPABASE_URL=https://test.invalid\n"
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=sb_publishable_test_only\n",
        encoding="utf-8",
    )
    monkeypatch.setitem(Settings.model_config, "env_file", path)
    return path


def test_repository_path_is_derived_from_module():
    assert REPOSITORY_ENV_FILE == Path(__file__).resolve().parents[2] / ".env"
    assert REPOSITORY_ENV_FILE.is_absolute()


@pytest.mark.parametrize("directory", ["root", "apps/api"])
def test_loading_independent_of_cwd(fake_env, tmp_path, monkeypatch, directory):
    cwd = tmp_path / "elsewhere" / directory
    cwd.mkdir(parents=True)
    monkeypatch.chdir(cwd)
    settings = get_settings()
    assert settings.supabase_url == "https://test.invalid"
    assert settings.auth_mode == "jwks"
    assert settings.issuer == "https://test.invalid/auth/v1"
    assert settings.jwt_audience == "authenticated"


def test_os_environment_overrides_file(fake_env, monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://override.invalid")
    monkeypatch.setenv("SUPABASE_ANON_KEY", "sb_publishable_override_test")
    settings = Settings()
    assert settings.supabase_url == "https://override.invalid"
    assert settings.supabase_anon_key.get_secret_value() == "sb_publishable_override_test"


def test_explicit_disable_ignores_file(fake_env):
    settings = Settings(_env_file=None)
    assert settings.supabase_url is None
    assert settings.auth_mode == "unconfigured"


def test_frontend_values_do_not_break_backend(fake_env):
    settings = Settings()
    settings.require_database()
    assert not hasattr(settings, "next_public_supabase_anon_key")


def test_test_fixture_disables_real_file():
    assert Settings.model_config["env_file"] is None
    assert Settings().supabase_anon_key is None
