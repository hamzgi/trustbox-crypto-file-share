from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from trustbox.saas_admin import create_initial_admin
from trustbox.saas_app import create_saas_app
from trustbox.saas_database import connect_database


def csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def login(client: TestClient, email: str, password: str) -> None:
    page = client.get("/login")
    response = client.post(
        "/login",
        data={"email": email, "password": password, "csrf_token": csrf_token(page.text)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/files"


def test_invited_users_upload_share_revoke_and_download(tmp_path):
    data_dir = tmp_path / "service-data"
    create_initial_admin(data_dir, "admin@example.com", "Workspace Admin", "long-test-password-2026")
    app = create_saas_app(data_dir, https_only=False)
    admin_client = TestClient(app)
    login(admin_client, "admin@example.com", "long-test-password-2026")

    admin_page = admin_client.get("/admin/users")
    invite_response = admin_client.post(
        "/admin/invitations",
        data={
            "email": "colleague@example.com",
            "role": "member",
            "csrf_token": csrf_token(admin_page.text),
        },
    )
    assert invite_response.status_code == 200
    invite_url_match = re.search(r'href="([^"]*accept-invite\?token=[^"]+)"', invite_response.text)
    assert invite_url_match is not None
    invite_url = invite_url_match.group(1)
    token = parse_qs(urlparse(invite_url).query)["token"][0]

    member_client = TestClient(app)
    invite_page = member_client.get(f"/accept-invite?token={token}")
    accept_response = member_client.post(
        "/accept-invite",
        data={
            "token": token,
            "display_name": "Team Colleague",
            "password": "colleague-password-2026",
            "password_confirmation": "colleague-password-2026",
            "csrf_token": csrf_token(invite_page.text),
        },
        follow_redirects=False,
    )
    assert accept_response.status_code == 303
    assert member_client.get(f"/accept-invite?token={token}").status_code == 410

    admin_page = admin_client.get("/upload")
    file_bytes = b"confidential team file\n" * 100_000
    upload_response = admin_client.post(
        "/files/upload",
        data={"csrf_token": csrf_token(admin_page.text), "recipient_ids": "2"},
        files={"shared_file": ("../../quarterly report.txt", file_bytes)},
        follow_redirects=False,
    )
    assert upload_response.status_code == 303
    with connect_database(app.state.database_path) as connection:
        file_row = connection.execute("SELECT id, original_filename FROM files").fetchone()
        member_row = connection.execute("SELECT id FROM users WHERE email = ?", ("colleague@example.com",)).fetchone()
    assert file_row["original_filename"] == "quarterly report.txt"
    file_id = file_row["id"]
    encrypted_path = data_dir / "encrypted-files" / f"{file_id}.bin"
    assert file_bytes not in encrypted_path.read_bytes()
    assert not list((data_dir / "upload-temp").iterdir())

    member_page = member_client.get("/files")
    assert "quarterly report.txt" in member_page.text
    assert member_client.get("/admin/audit").status_code == 403
    downloaded = member_client.get(f"/files/{file_id}/download")
    assert downloaded.status_code == 200
    assert downloaded.content == file_bytes
    assert downloaded.headers["content-type"] == "application/octet-stream"

    original_ciphertext = encrypted_path.read_bytes()
    encrypted_path.write_bytes(b"altered" + original_ciphertext[7:])
    assert member_client.get(f"/files/{file_id}/download").status_code == 500
    encrypted_path.write_bytes(original_ciphertext)

    admin_details = admin_client.get(f"/files/{file_id}")
    removed_share = admin_client.post(
        f"/files/{file_id}/share",
        data={"csrf_token": csrf_token(admin_details.text)},
        follow_redirects=False,
    )
    assert removed_share.status_code == 303
    assert member_client.get(f"/files/{file_id}/download").status_code == 404
    audit_page = admin_client.get("/admin/audit")
    assert "파일 업로드" in audit_page.text
    assert "파일 다운로드" in audit_page.text
    assert "파일 공유 취소" in audit_page.text

    assert member_row is not None
    admin_page = admin_client.get("/admin/users")
    reset_response = admin_client.post(
        f"/admin/users/{member_row['id']}/password-reset",
        data={"csrf_token": csrf_token(admin_page.text)},
    )
    assert reset_response.status_code == 200
    reset_url_match = re.search(r'href="([^"]*reset-password\?token=[^"]+)"', reset_response.text)
    assert reset_url_match is not None
    reset_url = reset_url_match.group(1)
    reset_token = parse_qs(urlparse(reset_url).query)["token"][0]
    reset_page = member_client.get(f"/reset-password?token={reset_token}")
    reset_submission = {
        "token": reset_token,
        "password": "new-colleague-password-2026",
        "password_confirmation": "new-colleague-password-2026",
        "csrf_token": csrf_token(reset_page.text),
    }
    reset_complete = member_client.post("/reset-password", data=reset_submission, follow_redirects=False)
    assert reset_complete.status_code == 303
    assert member_client.get(f"/reset-password?token={reset_token}").status_code == 410
    old_password_page = member_client.get("/login")
    old_password = member_client.post(
        "/login",
        data={
            "email": "colleague@example.com",
            "password": "colleague-password-2026",
            "csrf_token": csrf_token(old_password_page.text),
        },
    )
    assert old_password.status_code == 401
    new_password = member_client.post(
        "/login",
        data={
            "email": "colleague@example.com",
            "password": "new-colleague-password-2026",
            "csrf_token": csrf_token(old_password.text),
        },
        follow_redirects=False,
    )
    assert new_password.status_code == 303
    assert "비밀번호 재설정" in admin_client.get("/admin/audit").text

    admin_page = admin_client.get("/admin/users")
    deactivated = admin_client.post(
        f"/admin/users/{member_row['id']}/status",
        data={"active": "0", "csrf_token": csrf_token(admin_page.text)},
        follow_redirects=False,
    )
    assert deactivated.status_code == 303
    assert member_client.get("/files", follow_redirects=False).headers["location"] == "/login"

    key_path = data_dir / "master.key"
    original_key = key_path.read_bytes()
    key_path.unlink()
    with pytest.raises(RuntimeError, match="저장된 파일이 있지만"):
        create_saas_app(data_dir, https_only=False)
    assert not key_path.exists()
    key_path.write_bytes(original_key)
    key_path.chmod(0o600)


def test_saas_routes_require_sessions_and_csrf(tmp_path):
    app = create_saas_app(tmp_path / "service-data", https_only=False)
    client = TestClient(app)

    assert client.get("/files", follow_redirects=False).status_code == 303
    login_page = client.get("/login")
    assert "TrustBox" in login_page.text
    blocked = client.post("/login", data={"email": "a@example.com", "password": "wrong", "csrf_token": "invalid"})
    assert blocked.status_code == 403


def test_saas_default_security_headers_and_cookie_settings(tmp_path):
    app = create_saas_app(tmp_path / "service-data")
    client = TestClient(app)
    response = client.get("/login")

    assert response.status_code == 200
    assert "HttpOnly" in response.headers["set-cookie"]
    assert "Secure" in response.headers["set-cookie"]
    assert "SameSite=strict" in response.headers["set-cookie"]
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "max-age=31536000" in response.headers["strict-transport-security"]
    rejected_host = client.get("/login", headers={"host": "attacker.invalid"})
    assert rejected_host.status_code == 400
