from __future__ import annotations

from fastapi.testclient import TestClient

from trustbox.core import create_package, generate_rsa_private_key
from trustbox.package_io import package_from_zip
from trustbox.storage_server import create_storage_app


def test_storage_accepts_new_package_and_rejects_overwrite(tmp_path):
    alice = generate_rsa_private_key()
    bob = generate_rsa_private_key()
    package = create_package(
        b"opaque storage test",
        original_filename="opaque.txt",
        sender_key_id="alice-2026",
        recipient_key_id="bob-2026",
        sender_private_key=alice,
        recipient_public_key=bob.public_key(),
    )
    client = TestClient(create_storage_app(tmp_path / "storage"))
    files = {
        "ciphertext": ("ciphertext.bin", package.ciphertext),
        "wrapped_key": ("wrapped_key.bin", package.wrapped_key),
        "manifest": ("manifest.json", b'{"public": "metadata"}'),
        "signature": ("signature.bin", package.signature),
    }
    response = client.put(f"/objects/{package.object_id}", files=files)
    assert response.status_code == 201
    assert client.put(f"/objects/{package.object_id}", files=files).status_code == 409

    listing = client.get("/objects")
    assert listing.status_code == 200
    assert listing.json() == {"objects": [{"object_id": package.object_id}]}
    assert "manifest" not in listing.text

    downloaded = client.get(f"/objects/{package.object_id}")
    assert downloaded.status_code == 200
    assert downloaded.headers["content-type"].startswith("application/zip")
    restored = package_from_zip(downloaded.content, expected_object_id=package.object_id)
    assert restored.ciphertext == package.ciphertext
