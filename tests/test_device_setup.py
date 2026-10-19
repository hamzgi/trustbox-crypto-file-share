from __future__ import annotations

import pytest

from trustbox.core import TrustBoxError, create_package, verify_and_decrypt_package
from trustbox.device_setup import (
    import_peer_public_key,
    initialize_device,
    show_device_info,
)
from trustbox.profiles import load_profile


def test_independent_lan_devices_exchange_only_public_keys_and_transfer(tmp_path):
    alice_device = tmp_path / "alice-device"
    bob_device = tmp_path / "bob-device"
    storage_url = "http://192.168.0.20:8000"

    alice_setup = initialize_device("alice", profiles_dir=alice_device, storage_url=storage_url)
    bob_setup = initialize_device("bob", profiles_dir=bob_device, storage_url=storage_url)

    assert alice_setup.private_key_path.is_file()
    assert alice_setup.public_key_path.is_file()
    assert bob_setup.private_key_path.is_file()
    assert bob_setup.public_key_path.is_file()
    assert not (alice_device / "bob" / "private").exists()
    assert not (bob_device / "alice" / "private").exists()

    alice_import = import_peer_public_key(
        "alice",
        profiles_dir=alice_device,
        public_key_path=bob_setup.public_key_path,
    )
    bob_import = import_peer_public_key(
        "bob",
        profiles_dir=bob_device,
        public_key_path=alice_setup.public_key_path,
    )
    assert alice_import.peer_key_id == "bob-2026"
    assert bob_import.peer_key_id == "alice-2026"

    alice = load_profile("alice", profiles_root=alice_device)
    bob = load_profile("bob", profiles_root=bob_device)
    assert alice.storage_url == storage_url
    assert bob.storage_url == storage_url
    assert show_device_info("alice", profiles_dir=alice_device).trusted_peer_fingerprint == bob_setup.public_key_fingerprint
    assert show_device_info("bob", profiles_dir=bob_device).trusted_peer_fingerprint == alice_setup.public_key_fingerprint

    package = create_package(
        b"real LAN device test",
        original_filename="lan.txt",
        sender_key_id=alice.key_id,
        recipient_key_id=bob.key_id,
        sender_private_key=alice.load_private_key(),
        recipient_public_key=alice.load_trusted_public_key("bob-2026"),
    )
    result = verify_and_decrypt_package(
        package,
        expected_object_id=package.object_id,
        expected_sender_key_id="alice-2026",
        expected_recipient_key_id="bob-2026",
        trusted_sender_public_key=bob.load_trusted_public_key("alice-2026"),
        recipient_private_key=bob.load_private_key(),
    )
    assert result.plaintext == b"real LAN device test"


def test_lan_device_setup_never_overwrites_an_existing_identity(tmp_path):
    initialize_device("alice", profiles_dir=tmp_path, storage_url="http://192.168.0.20:8000")
    with pytest.raises(TrustBoxError, match="덮어쓰지"):
        initialize_device("alice", profiles_dir=tmp_path, storage_url="http://192.168.0.20:8000")
