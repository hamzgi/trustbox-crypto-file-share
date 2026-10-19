from __future__ import annotations

import pytest

from trustbox.core import (
    VerificationError,
    create_package,
    gcm_tamper_experiment,
    generate_rsa_private_key,
    tamper_ciphertext,
    tamper_manifest_recipient,
    verify_and_decrypt_package,
)
from trustbox.package_io import package_from_zip, package_to_zip


@pytest.fixture()
def package_context():
    alice_private = generate_rsa_private_key()
    bob_private = generate_rsa_private_key()
    package = create_package(
        b"TrustBox core test plaintext",
        original_filename="demo.txt",
        sender_key_id="alice-2026",
        recipient_key_id="bob-2026",
        sender_private_key=alice_private,
        recipient_public_key=bob_private.public_key(),
    )
    return alice_private, bob_private, package


def verify(package, alice_public, bob_private):
    return verify_and_decrypt_package(
        package,
        expected_object_id=package.object_id,
        expected_sender_key_id="alice-2026",
        expected_recipient_key_id="bob-2026",
        trusted_sender_public_key=alice_public,
        recipient_private_key=bob_private,
    )


def test_normal_package_verifies_and_decrypts(package_context):
    alice_private, bob_private, package = package_context
    result = verify(package, alice_private.public_key(), bob_private)
    assert result.plaintext == b"TrustBox core test plaintext"
    assert result.filename == "demo.txt"
    assert all(event.passed for event in result.trace)
    assert result.trace[-1].label == "AES-GCM 인증"


def test_ciphertext_tamper_stops_at_signed_hash(package_context):
    alice_private, bob_private, package = package_context
    with pytest.raises(VerificationError) as error:
        verify(tamper_ciphertext(package), alice_private.public_key(), bob_private)
    assert error.value.stage == "암호문 해시"
    assert any(event.label == "Alice 전자서명" and event.passed for event in error.value.trace)


def test_manifest_tamper_fails_signature(package_context):
    alice_private, bob_private, package = package_context
    with pytest.raises(VerificationError) as error:
        verify(tamper_manifest_recipient(package), alice_private.public_key(), bob_private)
    assert error.value.stage == "Alice 전자서명"


def test_wrong_recipient_cannot_unwrap_aes_key(package_context):
    alice_private, _, package = package_context
    unrelated_private = generate_rsa_private_key()
    with pytest.raises(VerificationError) as error:
        verify(package, alice_private.public_key(), unrelated_private)
    assert error.value.stage == "AES 키 해제"


def test_gcm_attack_experiment_reports_invalid_tag(package_context):
    _, bob_private, package = package_context
    trace = gcm_tamper_experiment(package, recipient_private_key=bob_private)
    assert len(trace) == 1
    assert trace[0].passed
    assert "InvalidTag" in trace[0].detail


def test_zip_package_round_trip(package_context):
    _, _, package = package_context
    restored = package_from_zip(package_to_zip(package), expected_object_id=package.object_id)
    assert restored.manifest == package.manifest
    assert restored.ciphertext == package.ciphertext
    assert restored.wrapped_key == package.wrapped_key
    assert restored.signature == package.signature
