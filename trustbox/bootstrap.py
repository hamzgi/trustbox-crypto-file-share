"""Create Alice/Bob demo profiles without placing private keys on the server."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .core import generate_rsa_private_key, write_private_key, write_public_key
from .profiles import DEFAULT_PROFILES_DIR


def _write_json(path: Path, content: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def create_demo_profiles(*, profiles_dir: Path = DEFAULT_PROFILES_DIR, storage_url: str = "http://127.0.0.1:8000") -> None:
    alice_private_path = profiles_dir / "alice" / "private" / "alice-2026_private.pem"
    bob_private_path = profiles_dir / "bob" / "private" / "bob-2026_private.pem"
    existing = [path for path in (alice_private_path, bob_private_path) if path.exists()]
    if existing:
        display = ", ".join(str(path) for path in existing)
        raise SystemExit(f"기존 개인키를 덮어쓰지 않습니다: {display}")

    alice_private = generate_rsa_private_key()
    bob_private = generate_rsa_private_key()
    write_private_key(alice_private_path, alice_private)
    write_private_key(bob_private_path, bob_private)

    write_public_key(profiles_dir / "alice" / "trusted_keys" / "bob-2026_public.pem", bob_private.public_key())
    write_public_key(profiles_dir / "bob" / "trusted_keys" / "alice-2026_public.pem", alice_private.public_key())

    _write_json(
        profiles_dir / "alice" / "config.json",
        {
            "display_name": "Alice",
            "key_id": "alice-2026",
            "storage_url": storage_url,
            "trusted_keys": {"bob-2026": "trusted_keys/bob-2026_public.pem"},
        },
    )
    _write_json(
        profiles_dir / "bob" / "config.json",
        {
            "display_name": "Bob",
            "key_id": "bob-2026",
            "storage_url": storage_url,
            "trusted_keys": {"alice-2026": "trusted_keys/alice-2026_public.pem"},
        },
    )
    for profile in ("alice", "bob"):
        (profiles_dir / profile / "downloads").mkdir(parents=True, exist_ok=True)
        (profiles_dir / profile / "packages").mkdir(parents=True, exist_ok=True)

    sample = profiles_dir / "alice" / "sample_files" / "trustbox-demo.txt"
    sample.parent.mkdir(parents=True, exist_ok=True)
    sample.write_text(
        "TrustBox 데모 파일입니다.\n"
        "이 평문은 Alice 클라이언트에서만 암호화되며 저장 서버에는 올라가지 않습니다.\n",
        encoding="utf-8",
    )
    print(f"Alice/Bob 프로필과 키를 생성했습니다: {profiles_dir}")
    print(f"Alice 샘플 파일: {sample}")


def main() -> None:
    parser = argparse.ArgumentParser(description="TrustBox Alice/Bob demo profile bootstrap")
    parser.add_argument("--profiles-dir", type=Path, default=DEFAULT_PROFILES_DIR)
    parser.add_argument("--storage-url", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    create_demo_profiles(profiles_dir=args.profiles_dir.resolve(), storage_url=args.storage_url)


if __name__ == "__main__":
    main()
