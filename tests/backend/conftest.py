import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "apps" / "api"))


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch):
    """Never read developer credentials or inherit host configuration in tests."""
    import os
    from app.core.config import Settings, get_settings

    monkeypatch.setitem(Settings.model_config, "env_file", None)
    field_names = {name.lower() for name in Settings.model_fields}
    for name in list(os.environ):
        if name.lower() in field_names:
            monkeypatch.delenv(name)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(scope="session")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
