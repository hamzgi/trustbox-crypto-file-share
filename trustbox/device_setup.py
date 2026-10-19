"""Initialize one TrustBox identity per physical device for LAN demonstrations.

This module intentionally creates only the selected role's private key.  The
other participant receives only the exported public-key PEM file and verifies
its fingerprint through a separate trusted channel.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from cryptography.hazmat.primitives import serialization

from .core import TrustBoxError, generate_rsa_private_key, load_public_key, write_private_key, write_public_key
from .profiles import DEFAULT_LAN_PROFILES_DIR, Profile, load_profile


ROLE_DETAILS = {
    "alice": {
        "display_name": "Alice",
        "key_id": "alice-2026",
        "peer_role": "bob",
        "peer_key_id": "bob-2026",
    },
    "bob": {
        "display_name": "Bob",
        "key_id": "bob-2026",
        "peer_role": "alice",
        "peer_key_id": "alice-2026",
    },
}


@dataclass(frozen=True)
class DeviceInfo:
    role: str
    key_id: str
    storage_url: str
    private_key_path: Path
    public_key_path: Path
    public_key_fingerprint: str
    peer_key_id: str
    trusted_peer_fingerprint: str | None


@dataclass(frozen=True)
class ImportedKeyInfo:
    role: str
    peer_key_id: str
    destination: Path
    fingerprint: str


def _role_detail(role: str) -> dict[str, str]:
    try:
        return ROLE_DETAILS[role]
    except KeyError as exc:
        raise TrustBoxError("역할은 alice 또는 bob이어야 합니다.") from exc


def _write_json(path: Path, content: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _load_config(path: Path) -> dict[str, object]:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TrustBoxError(f"프로필 설정을 읽을 수 없습니다: {path}") from exc
    if not isinstance(config, dict):
        raise TrustBoxError(f"프로필 설정 형식이 올바르지 않습니다: {path}")
    return config


def normalize_storage_url(value: str) -> str:
    normalized = value.strip().rstrip("/")
    parsed = urlparse(normalized)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise TrustBoxError("저장 서버 주소는 http://IP:포트 또는 https://주소 형식이어야 합니다.")
    if parsed.params or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
        raise TrustBoxError("저장 서버 주소에는 경로·쿼리·프래그먼트를 넣지 마세요.")
    return normalized


def public_key_fingerprint(public_key) -> str:
    encoded = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.sha256(encoded).hexdigest().upper()
    return "SHA-256 " + ":".join(digest[index : index + 2] for index in range(0, len(digest), 2))


def initialize_device(role: str, *, profiles_dir: Path, storage_url: str) -> DeviceInfo:
    """Create exactly one local private key without overwriting existing data."""
    detail = _role_detail(role)
    profiles_dir = profiles_dir.resolve()
    profile_root = profiles_dir / role
    peer_root = profiles_dir / detail["peer_role"]
    if profile_root.exists() and any(profile_root.iterdir()):
        raise TrustBoxError(
            f"{profile_root}가 이미 초기화되어 있습니다. 기존 개인키를 덮어쓰지 않습니다."
        )
    if (peer_root / "private").exists():
        raise TrustBoxError(
            "한 LAN 프로필 루트에는 한 역할만 초기화할 수 있습니다. "
            "다른 기기 또는 별도 --profiles-dir을 사용하세요."
        )

    private_key = generate_rsa_private_key()
    private_key_path = profile_root / "private" / f"{detail['key_id']}_private.pem"
    public_key_path = profile_root / "public" / f"{detail['key_id']}_public.pem"
    write_private_key(private_key_path, private_key)
    write_public_key(public_key_path, private_key.public_key())
    (profile_root / "trusted_keys").mkdir(parents=True, exist_ok=True)
    (profile_root / "downloads").mkdir(parents=True, exist_ok=True)
    (profile_root / "packages").mkdir(parents=True, exist_ok=True)
    _write_json(
        profile_root / "config.json",
        {
            "display_name": detail["display_name"],
            "key_id": detail["key_id"],
            "storage_url": normalize_storage_url(storage_url),
            "trusted_keys": {},
        },
    )
    return DeviceInfo(
        role=role,
        key_id=detail["key_id"],
        storage_url=normalize_storage_url(storage_url),
        private_key_path=private_key_path,
        public_key_path=public_key_path,
        public_key_fingerprint=public_key_fingerprint(private_key.public_key()),
        peer_key_id=detail["peer_key_id"],
        trusted_peer_fingerprint=None,
    )


def _profile_for_role(role: str, profiles_dir: Path) -> Profile:
    _role_detail(role)
    return load_profile(role, profiles_root=profiles_dir.resolve())


def import_peer_public_key(
    role: str,
    *,
    public_key_path: Path,
    profiles_dir: Path,
    replace: bool = False,
) -> ImportedKeyInfo:
    """Store only the expected peer's public key in this device's trust list."""
    detail = _role_detail(role)
    profile = _profile_for_role(role, profiles_dir)
    source = public_key_path.resolve()
    public_key = load_public_key(source)
    destination = profile.root / "trusted_keys" / f"{detail['peer_key_id']}_public.pem"
    if destination.exists() and not replace:
        raise TrustBoxError(
            f"신뢰 공개키가 이미 등록되어 있습니다: {destination}. "
            "키를 교체하려면 지문을 다시 확인한 후 --replace를 사용하세요."
        )
    write_public_key(destination, public_key)

    config_path = profile.root / "config.json"
    config = _load_config(config_path)
    trusted_keys = config.get("trusted_keys")
    if not isinstance(trusted_keys, dict):
        raise TrustBoxError("프로필의 trusted_keys 설정 형식이 올바르지 않습니다.")
    trusted_keys[detail["peer_key_id"]] = f"trusted_keys/{destination.name}"
    config["trusted_keys"] = trusted_keys
    _write_json(config_path, config)
    return ImportedKeyInfo(
        role=role,
        peer_key_id=detail["peer_key_id"],
        destination=destination,
        fingerprint=public_key_fingerprint(public_key),
    )


def set_storage_url(role: str, *, profiles_dir: Path, storage_url: str) -> str:
    profile = _profile_for_role(role, profiles_dir)
    config_path = profile.root / "config.json"
    config = _load_config(config_path)
    normalized = normalize_storage_url(storage_url)
    config["storage_url"] = normalized
    _write_json(config_path, config)
    return normalized


def show_device_info(role: str, *, profiles_dir: Path) -> DeviceInfo:
    detail = _role_detail(role)
    profile = _profile_for_role(role, profiles_dir)
    own_public_key = load_public_key(profile.public_key_path)
    trusted_peer_fingerprint: str | None = None
    try:
        peer_public_key = profile.load_trusted_public_key(detail["peer_key_id"])
    except TrustBoxError:
        peer_public_key = None
    if peer_public_key is not None:
        trusted_peer_fingerprint = public_key_fingerprint(peer_public_key)
    return DeviceInfo(
        role=role,
        key_id=profile.key_id,
        storage_url=profile.storage_url,
        private_key_path=profile.private_key_path,
        public_key_path=profile.public_key_path,
        public_key_fingerprint=public_key_fingerprint(own_public_key),
        peer_key_id=detail["peer_key_id"],
        trusted_peer_fingerprint=trusted_peer_fingerprint,
    )


def _add_common_role_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--role", choices=tuple(ROLE_DETAILS), required=True)
    parser.add_argument("--profiles-dir", type=Path, default=DEFAULT_LAN_PROFILES_DIR)


def _print_device_info(info: DeviceInfo) -> None:
    print(f"역할: {info.role} ({info.key_id})")
    print(f"저장 서버: {info.storage_url}")
    print(f"공개키 파일(상대에게 전달 가능): {info.public_key_path}")
    print(f"내 공개키 지문: {info.public_key_fingerprint}")
    if info.trusted_peer_fingerprint:
        print(f"등록된 {info.peer_key_id} 지문: {info.trusted_peer_fingerprint}")
    else:
        print(f"등록된 {info.peer_key_id} 공개키: 없음")


def main() -> None:
    parser = argparse.ArgumentParser(description="TrustBox LAN device setup")
    commands = parser.add_subparsers(dest="command", required=True)

    init_parser = commands.add_parser("init", help="현재 기기에 한 역할의 개인키를 생성합니다.")
    _add_common_role_arguments(init_parser)
    init_parser.add_argument("--storage-url", required=True)

    import_parser = commands.add_parser("import-key", help="상대방의 공개키를 신뢰 목록에 등록합니다.")
    _add_common_role_arguments(import_parser)
    import_parser.add_argument("--public-key", type=Path, required=True)
    import_parser.add_argument("--replace", action="store_true")

    show_parser = commands.add_parser("show", help="공개키 경로와 지문을 표시합니다.")
    _add_common_role_arguments(show_parser)

    server_parser = commands.add_parser("set-server", help="저장 서버 주소를 변경합니다.")
    _add_common_role_arguments(server_parser)
    server_parser.add_argument("--storage-url", required=True)

    args = parser.parse_args()
    profiles_dir = args.profiles_dir.resolve()
    try:
        if args.command == "init":
            info = initialize_device(args.role, profiles_dir=profiles_dir, storage_url=args.storage_url)
            print("현재 기기용 TrustBox 프로필을 생성했습니다. 개인키는 이 기기에만 남아 있습니다.")
            _print_device_info(info)
            return
        if args.command == "import-key":
            imported = import_peer_public_key(
                args.role,
                profiles_dir=profiles_dir,
                public_key_path=args.public_key,
                replace=args.replace,
            )
            print(f"{imported.peer_key_id} 공개키를 등록했습니다: {imported.destination}")
            print(f"등록된 공개키 지문: {imported.fingerprint}")
            print("상대방이 표시한 지문과 대면·통화 등 별도 채널에서 반드시 비교하세요.")
            return
        if args.command == "show":
            _print_device_info(show_device_info(args.role, profiles_dir=profiles_dir))
            return
        if args.command == "set-server":
            updated = set_storage_url(args.role, profiles_dir=profiles_dir, storage_url=args.storage_url)
            print(f"저장 서버 주소를 변경했습니다: {updated}")
            return
    except TrustBoxError as exc:
        raise SystemExit(f"오류: {exc}") from exc


if __name__ == "__main__":
    main()
