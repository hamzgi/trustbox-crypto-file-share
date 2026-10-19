"""Local profile configuration for Alice and Bob clients."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .core import TrustBoxError, load_private_key, load_public_key


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PROFILES_DIR = PROJECT_ROOT / "profiles"
DEFAULT_LAN_PROFILES_DIR = PROJECT_ROOT / "lan_profiles"


@dataclass(frozen=True)
class Profile:
    name: str
    display_name: str
    key_id: str
    profiles_root: Path
    storage_url: str
    trusted_keys: dict[str, str]

    @property
    def root(self) -> Path:
        return self.profiles_root / self.name

    @property
    def private_key_path(self) -> Path:
        return self.root / "private" / f"{self.key_id}_private.pem"

    @property
    def public_key_path(self) -> Path:
        return self.root / "public" / f"{self.key_id}_public.pem"

    @property
    def downloads_dir(self) -> Path:
        return self.root / "downloads"

    @property
    def local_packages_dir(self) -> Path:
        return self.root / "packages"

    def trusted_public_key_path(self, key_id: str) -> Path:
        try:
            relative_path = self.trusted_keys[key_id]
        except KeyError as exc:
            raise TrustBoxError(f"프로필 `{self.name}`에 신뢰 공개키 `{key_id}`가 등록되어 있지 않습니다.") from exc
        candidate = (self.root / relative_path).resolve()
        trusted_root = (self.root / "trusted_keys").resolve()
        if trusted_root not in candidate.parents:
            raise TrustBoxError("신뢰 공개키 경로가 trusted_keys 디렉터리 밖을 가리킵니다.")
        return candidate

    def load_private_key(self):
        return load_private_key(self.private_key_path)

    def load_trusted_public_key(self, key_id: str):
        return load_public_key(self.trusted_public_key_path(key_id))


def load_profile(name: str, *, profiles_root: Path = DEFAULT_PROFILES_DIR) -> Profile:
    if name not in {"alice", "bob"}:
        raise TrustBoxError("지원하는 프로필은 alice와 bob뿐입니다.")
    config_path = profiles_root / name / "config.json"
    if not config_path.is_file():
        raise TrustBoxError(
            f"{config_path} 파일이 없습니다. 데모는 `python -m trustbox.bootstrap`, "
            "LAN 기기 모드는 `python -m trustbox.device_setup init`으로 초기화하세요."
        )
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TrustBoxError(f"프로필 설정을 읽을 수 없습니다: {config_path}") from exc
    for key in ("display_name", "key_id", "storage_url", "trusted_keys"):
        if key not in config:
            raise TrustBoxError(f"프로필 설정에 `{key}`가 없습니다.")
    if not isinstance(config["trusted_keys"], dict):
        raise TrustBoxError("프로필의 trusted_keys 설정 형식이 올바르지 않습니다.")
    return Profile(
        name=name,
        display_name=str(config["display_name"]),
        key_id=str(config["key_id"]),
        profiles_root=profiles_root,
        storage_url=str(config["storage_url"]).rstrip("/"),
        trusted_keys={str(key): str(value) for key, value in config["trusted_keys"].items()},
    )
