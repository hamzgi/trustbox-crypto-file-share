"""Single-organization, invitation-only TrustBox file-sharing service.

This application is intended to run behind an HTTPS reverse proxy. Files use
server-managed envelope encryption, so operators who control the data volume
and master key can restore them.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sqlite3
import tempfile
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .saas_database import connect_database, initialize_database, prepare_data_directory, remove_expired_sessions
from .saas_security import (
    INVITATION_LIFETIME_SECONDS,
    MAX_IP_LOGIN_FAILURES,
    PASSWORD_HASHER,
    PASSWORD_RESET_LIFETIME_SECONDS,
    SESSION_COOKIE,
    clear_login_failures,
    create_master_key,
    create_session,
    decrypt_file,
    encrypt_file,
    hash_token,
    load_session,
    login_ip_bucket,
    login_bucket,
    login_is_blocked,
    record_login_failure,
    require_csrf,
    validate_email,
    validate_password,
    verify_password,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_DIR = Path(__file__).resolve().parent / "templates" / "saas"
STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_FILENAME_LENGTH = 255
MAX_SHARE_RECIPIENTS = 100
DUMMY_PASSWORD_HASH = PASSWORD_HASHER.hash(secrets.token_urlsafe(32))


def _clean_filename(filename: str | None) -> str:
    candidate = (filename or "file").replace("\\", "/").split("/")[-1].strip()
    if not candidate or candidate in {".", ".."}:
        candidate = "file"
    if len(candidate) > MAX_FILENAME_LENGTH:
        raise ValueError(f"파일명은 {MAX_FILENAME_LENGTH}자 이하여야 합니다.")
    if any(ord(character) < 32 for character in candidate):
        raise ValueError("파일명에 제어 문자를 사용할 수 없습니다.")
    return candidate


def _format_size(byte_size: int) -> str:
    if byte_size < 1024:
        return f"{byte_size} B"
    if byte_size < 1024 * 1024:
        return f"{byte_size / 1024:.1f} KB"
    return f"{byte_size / (1024 * 1024):.1f} MB"


def _format_timestamp(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%d %H:%M UTC")


def _write_encrypted_file(path: Path, content: bytes) -> None:
    temporary_path = path.with_suffix(".part")
    file_descriptor = os.open(temporary_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(file_descriptor, "wb") as encrypted_file:
            encrypted_file.write(content)
            encrypted_file.flush()
            os.fsync(encrypted_file.fileno())
        os.replace(temporary_path, path)
    except OSError:
        temporary_path.unlink(missing_ok=True)
        raise


def _record_audit(
    connection: sqlite3.Connection,
    actor_id: int | None,
    action: str,
    *,
    file_id: str | None = None,
    target_user_id: int | None = None,
    created_at: int | None = None,
) -> None:
    connection.execute(
        "INSERT INTO audit_events(actor_id, action, file_id, target_user_id, created_at) VALUES (?, ?, ?, ?, ?)",
        (actor_id, action, file_id, target_user_id, created_at if created_at is not None else int(time.time())),
    )


def _accessible_file(database_path: Path, file_id: str, user_id: int) -> sqlite3.Row | None:
    with connect_database(database_path) as connection:
        return connection.execute(
            """SELECT files.*, users.display_name AS owner_name
               FROM files JOIN users ON users.id = files.owner_id
               WHERE files.id = ? AND (
                   files.owner_id = ? OR EXISTS (
                       SELECT 1 FROM file_shares
                       WHERE file_shares.file_id = files.id AND file_shares.user_id = ?
                   )
               )""",
            (file_id, user_id, user_id),
        ).fetchone()


def create_saas_app(data_dir: Path, *, https_only: bool = True) -> FastAPI:
    data_dir = prepare_data_directory(data_dir)
    tempfile.tempdir = str(data_dir / "upload-temp")
    database_path = initialize_database(data_dir)
    master_key = create_master_key(data_dir)
    remove_expired_sessions(database_path, int(time.time()))
    encrypted_dir = data_dir / "encrypted-files"
    templates = Jinja2Templates(directory=str(TEMPLATE_DIR))

    app = FastAPI(
        title="TrustBox Workspace",
        description="Invitation-only company file sharing with server-managed encryption.",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
    )
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    allowed_hosts = [
        host.strip().casefold()
        for host in os.environ.get("TRUSTBOX_ALLOWED_HOSTS", "localhost,127.0.0.1,testserver").split(",")
        if host.strip()
    ]
    if not allowed_hosts:
        raise ValueError("TRUSTBOX_ALLOWED_HOSTS에 하나 이상의 호스트를 설정하세요.")
    public_url = os.environ.get("TRUSTBOX_PUBLIC_URL", "").rstrip("/")
    if public_url:
        parsed_public_url = urlsplit(public_url)
        if (
            parsed_public_url.scheme not in ({"https"} if https_only else {"http", "https"})
            or not parsed_public_url.hostname
            or parsed_public_url.path not in {"", "/"}
            or parsed_public_url.query
            or parsed_public_url.fragment
            or parsed_public_url.username
            or parsed_public_url.password
        ):
            raise ValueError("TRUSTBOX_PUBLIC_URL은 올바른 서비스 URL이어야 합니다.")
        public_host = parsed_public_url.hostname.casefold()
        host_is_allowed = "*" in allowed_hosts or public_host in allowed_hosts or any(
            host.startswith("*.") and public_host.endswith(host[1:]) for host in allowed_hosts
        )
        if not host_is_allowed:
            raise ValueError("TRUSTBOX_PUBLIC_URL의 호스트를 TRUSTBOX_ALLOWED_HOSTS에도 등록하세요.")
    app.state.public_url = public_url or None
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)
    app.state.data_dir = data_dir
    app.state.database_path = database_path
    app.state.master_key = master_key
    app.state.https_only = https_only

    @app.middleware("http")
    async def session_and_security_headers(request: Request, call_next):
        session = load_session(database_path, request.cookies.get(SESSION_COOKIE))
        new_cookie = None
        if session is None and request.method == "GET" and request.url.path in {"/login", "/accept-invite", "/reset-password"}:
            new_cookie, session = create_session(database_path, None)
        request.state.saas_session = session
        request.state.new_session_cookie = new_cookie

        response = await call_next(request)
        if new_cookie:
            response.set_cookie(
                SESSION_COOKIE,
                new_cookie,
                max_age=8 * 60 * 60,
                httponly=True,
                secure=https_only,
                samesite="strict",
                path="/",
            )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; img-src 'self' data:; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        if https_only:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    def session_for(request: Request):
        return getattr(request.state, "saas_session", None)

    def user_for(request: Request):
        session = session_for(request)
        return session.user if session else None

    def check_csrf(request: Request, submitted_token: str) -> None:
        if not require_csrf(session_for(request), submitted_token):
            raise HTTPException(status_code=403, detail="요청이 만료되었습니다. 페이지를 새로고침하고 다시 시도하세요.")

    def page(request: Request, template_name: str, *, status_code: int = 200, **context):
        session = session_for(request)
        page_context = {
            "request": request,
            "user": user_for(request),
            "csrf_token": session.csrf_token if session else "",
            "message": None,
            "format_timestamp": _format_timestamp,
            **context,
        }
        return templates.TemplateResponse(
            request=request,
            name=template_name,
            context=page_context,
            status_code=status_code,
        )

    def login_redirect():
        return RedirectResponse("/login", status_code=303)

    def admin_required(request: Request):
        user = user_for(request)
        if user is None:
            return None, login_redirect()
        if user["role"] != "admin":
            raise HTTPException(status_code=403, detail="관리자 권한이 필요합니다.")
        return user, None

    @app.get("/", response_class=HTMLResponse)
    async def home(request: Request):
        if user_for(request) is None:
            return login_redirect()
        return RedirectResponse("/files", status_code=303)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "trustbox-workspace"}

    @app.get("/login", response_class=HTMLResponse)
    async def login_form(request: Request):
        if user_for(request) is not None:
            return RedirectResponse("/files", status_code=303)
        return page(request, "login.html")

    @app.post("/login", response_class=HTMLResponse)
    async def login(
        request: Request,
        email: str = Form(...),
        password: str = Form(...),
        csrf_token: str = Form(...),
    ):
        session = session_for(request)
        check_csrf(request, csrf_token)
        try:
            normalized_email = validate_email(email)
        except ValueError:
            normalized_email = email.strip().casefold()[:254]
        remote_address = request.client.host if request.client else "unknown"
        bucket_hash = login_bucket(normalized_email, remote_address)
        ip_bucket_hash = login_ip_bucket(remote_address)
        if login_is_blocked(database_path, bucket_hash) or login_is_blocked(database_path, ip_bucket_hash):
            return page(
                request,
                "login.html",
                status_code=429,
                error="로그인 시도가 일시적으로 제한되었습니다. 잠시 후 다시 시도하세요.",
                email=email,
            )
        with connect_database(database_path) as connection:
            user = connection.execute("SELECT * FROM users WHERE email = ?", (normalized_email,)).fetchone()
        stored_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
        password_matches = len(password) <= 128 and verify_password(stored_hash, password)
        if not user or not user["active"] or not password_matches:
            record_login_failure(database_path, bucket_hash)
            record_login_failure(database_path, ip_bucket_hash, max_failures=MAX_IP_LOGIN_FAILURES)
            with connect_database(database_path) as connection:
                _record_audit(connection, user["id"] if user else None, "login_failed")
            return page(
                request,
                "login.html",
                status_code=401,
                error="이메일 또는 비밀번호를 확인하세요.",
                email=email,
            )

        clear_login_failures(database_path, bucket_hash)
        with connect_database(database_path) as connection:
            _record_audit(connection, user["id"], "login_succeeded")
        if PASSWORD_HASHER.check_needs_rehash(user["password_hash"]):
            updated_hash = PASSWORD_HASHER.hash(password)
            with connect_database(database_path) as connection:
                connection.execute("UPDATE users SET password_hash = ? WHERE id = ?", (updated_hash, user["id"]))
        if session is not None:
            with connect_database(database_path) as connection:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (session.token_hash,))
        raw_token, _ = create_session(database_path, user["id"])
        response = RedirectResponse("/files", status_code=303)
        response.set_cookie(
            SESSION_COOKIE,
            raw_token,
            max_age=8 * 60 * 60,
            httponly=True,
            secure=https_only,
            samesite="strict",
            path="/",
        )
        return response

    @app.post("/logout")
    async def logout(request: Request, csrf_token: str = Form(...)):
        session = session_for(request)
        check_csrf(request, csrf_token)
        if session:
            with connect_database(database_path) as connection:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (session.token_hash,))
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(SESSION_COOKIE, path="/", secure=https_only, httponly=True, samesite="strict")
        return response

    @app.get("/files", response_class=HTMLResponse)
    async def list_files(request: Request):
        user = user_for(request)
        if user is None:
            return login_redirect()
        with connect_database(database_path) as connection:
            files = connection.execute(
                """SELECT files.id, files.original_filename, files.byte_size, files.created_at,
                          users.display_name AS owner_name, files.owner_id = ? AS is_owner,
                          GROUP_CONCAT(shared_users.display_name, ', ') AS shared_with
                   FROM files JOIN users ON users.id = files.owner_id
                   LEFT JOIN file_shares ON file_shares.file_id = files.id
                   LEFT JOIN users AS shared_users ON shared_users.id = file_shares.user_id
                   WHERE files.owner_id = ? OR EXISTS (
                       SELECT 1 FROM file_shares access
                       WHERE access.file_id = files.id AND access.user_id = ?
                   )
                   GROUP BY files.id
                   ORDER BY files.created_at DESC""",
                (user["id"], user["id"], user["id"]),
            ).fetchall()
        return page(request, "files.html", files=files, format_size=_format_size)

    @app.get("/upload", response_class=HTMLResponse)
    async def upload_form(request: Request):
        user = user_for(request)
        if user is None:
            return login_redirect()
        with connect_database(database_path) as connection:
            members = connection.execute(
                "SELECT id, display_name, email FROM users WHERE active = 1 AND id != ? ORDER BY display_name, email",
                (user["id"],),
            ).fetchall()
        return page(request, "upload.html", members=members)

    @app.post("/files/upload", response_class=HTMLResponse)
    async def upload_file(
        request: Request,
        shared_file: UploadFile = File(...),
        recipient_ids: list[int] | None = Form(default=None),
        csrf_token: str = Form(...),
    ):
        user = user_for(request)
        if user is None:
            return login_redirect()
        check_csrf(request, csrf_token)
        try:
            filename = _clean_filename(shared_file.filename)
        except ValueError as error:
            return page(request, "upload.html", error=str(error), members=[], status_code=422)
        content = await shared_file.read(MAX_FILE_BYTES + 1)
        await shared_file.close()
        if len(content) > MAX_FILE_BYTES:
            with connect_database(database_path) as connection:
                members = connection.execute(
                    "SELECT id, display_name, email FROM users WHERE active = 1 AND id != ? ORDER BY display_name, email",
                    (user["id"],),
                ).fetchall()
            return page(
                request,
                "upload.html",
                error=f"파일은 {MAX_FILE_BYTES // (1024 * 1024)} MiB 이하여야 합니다.",
                members=members,
                status_code=413,
            )

        selected_ids = sorted(set(recipient_ids or []))
        if len(selected_ids) > MAX_SHARE_RECIPIENTS:
            with connect_database(database_path) as connection:
                members = connection.execute(
                    "SELECT id, display_name, email FROM users WHERE active = 1 AND id != ? ORDER BY display_name, email",
                    (user["id"],),
                ).fetchall()
            return page(request, "upload.html", error="한 파일은 최대 100명과 공유할 수 있습니다.", members=members, status_code=422)
        with connect_database(database_path) as connection:
            if selected_ids:
                placeholders = ",".join("?" for _ in selected_ids)
                active_rows = connection.execute(
                    f"SELECT id FROM users WHERE active = 1 AND id IN ({placeholders})",
                    selected_ids,
                ).fetchall()
                if len(active_rows) != len(selected_ids) or user["id"] in selected_ids:
                    members = connection.execute(
                        "SELECT id, display_name, email FROM users WHERE active = 1 AND id != ? ORDER BY display_name, email",
                        (user["id"],),
                    ).fetchall()
                    return page(
                        request,
                        "upload.html",
                        error="공유 대상을 다시 선택하세요.",
                        members=members,
                        status_code=422,
                    )

        file_id = str(uuid.uuid4())
        encrypted, nonce, wrapped_key, key_nonce = encrypt_file(master_key, file_id, content)
        encrypted_path = encrypted_dir / f"{file_id}.bin"
        try:
            _write_encrypted_file(encrypted_path, encrypted)
            now = int(time.time())
            with connect_database(database_path) as connection:
                connection.execute(
                    """INSERT INTO files(
                         id, owner_id, original_filename, content_type, byte_size, nonce,
                         wrapped_key, key_nonce, created_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        file_id,
                        user["id"],
                        filename,
                        shared_file.content_type or "application/octet-stream",
                        len(content),
                        nonce,
                        wrapped_key,
                        key_nonce,
                        now,
                    ),
                )
                connection.executemany(
                    "INSERT INTO file_shares(file_id, user_id, created_at) VALUES (?, ?, ?)",
                    [(file_id, recipient_id, now) for recipient_id in selected_ids],
                )
                for recipient_id in selected_ids:
                    _record_audit(
                        connection,
                        user["id"],
                        "file_share_granted",
                        file_id=file_id,
                        target_user_id=recipient_id,
                        created_at=now,
                    )
                _record_audit(connection, user["id"], "file_uploaded", file_id=file_id, created_at=now)
        except Exception:
            encrypted_path.unlink(missing_ok=True)
            raise
        return RedirectResponse("/files", status_code=303)

    @app.get("/files/{file_id}", response_class=HTMLResponse)
    async def file_details(request: Request, file_id: str):
        user = user_for(request)
        if user is None:
            return login_redirect()
        file_row = _accessible_file(database_path, file_id, user["id"])
        if file_row is None or file_row["owner_id"] != user["id"]:
            raise HTTPException(status_code=404, detail="파일을 찾을 수 없습니다.")
        with connect_database(database_path) as connection:
            members = connection.execute(
                """SELECT users.id, users.display_name, users.email,
                          EXISTS(SELECT 1 FROM file_shares WHERE file_shares.file_id = ? AND file_shares.user_id = users.id) AS selected
                   FROM users WHERE users.active = 1 AND users.id != ? ORDER BY users.display_name, users.email""",
                (file_id, user["id"]),
            ).fetchall()
        return page(
            request,
            "file_details.html",
            file=file_row,
            members=members,
            format_size=_format_size,
        )

    @app.post("/files/{file_id}/share")
    async def update_shares(
        request: Request,
        file_id: str,
        recipient_ids: list[int] | None = Form(default=None),
        csrf_token: str = Form(...),
    ):
        user = user_for(request)
        if user is None:
            return login_redirect()
        check_csrf(request, csrf_token)
        file_row = _accessible_file(database_path, file_id, user["id"])
        if file_row is None or file_row["owner_id"] != user["id"]:
            raise HTTPException(status_code=404, detail="파일을 찾을 수 없습니다.")
        selected_ids = sorted(set(recipient_ids or []))
        with connect_database(database_path) as connection:
            if len(selected_ids) > MAX_SHARE_RECIPIENTS:
                raise HTTPException(status_code=422, detail="한 파일은 최대 100명과 공유할 수 있습니다.")
            if selected_ids:
                placeholders = ",".join("?" for _ in selected_ids)
                active_rows = connection.execute(
                    f"SELECT id FROM users WHERE active = 1 AND id IN ({placeholders})",
                    selected_ids,
                ).fetchall()
                if len(active_rows) != len(selected_ids) or user["id"] in selected_ids:
                    raise HTTPException(status_code=422, detail="공유 대상을 다시 선택하세요.")
            current_rows = connection.execute("SELECT user_id FROM file_shares WHERE file_id = ?", (file_id,)).fetchall()
            current_ids = {row["user_id"] for row in current_rows}
            now = int(time.time())
            selected_set = set(selected_ids)
            for recipient_id in sorted(selected_set - current_ids):
                _record_audit(connection, user["id"], "file_share_granted", file_id=file_id, target_user_id=recipient_id, created_at=now)
            for recipient_id in sorted(current_ids - selected_set):
                _record_audit(connection, user["id"], "file_share_revoked", file_id=file_id, target_user_id=recipient_id, created_at=now)
            connection.execute("DELETE FROM file_shares WHERE file_id = ?", (file_id,))
            connection.executemany(
                "INSERT INTO file_shares(file_id, user_id, created_at) VALUES (?, ?, ?)",
                [(file_id, recipient_id, now) for recipient_id in selected_ids],
            )
        return RedirectResponse(f"/files/{quote(file_id)}", status_code=303)

    @app.get("/files/{file_id}/download")
    async def download_file(request: Request, file_id: str):
        user = user_for(request)
        if user is None:
            return login_redirect()
        try:
            uuid.UUID(file_id)
        except ValueError as error:
            raise HTTPException(status_code=404, detail="파일을 찾을 수 없습니다.") from error
        file_row = _accessible_file(database_path, file_id, user["id"])
        if file_row is None:
            raise HTTPException(status_code=404, detail="파일을 찾을 수 없습니다.")
        encrypted_path = encrypted_dir / f"{file_id}.bin"
        try:
            encrypted = encrypted_path.read_bytes()
            plaintext = decrypt_file(
                master_key,
                file_id,
                encrypted,
                file_row["nonce"],
                file_row["wrapped_key"],
                file_row["key_nonce"],
            )
        except FileNotFoundError as error:
            raise HTTPException(status_code=404, detail="파일 데이터가 없습니다.") from error
        except Exception as error:
            raise HTTPException(status_code=500, detail="파일을 복호화하지 못했습니다.") from error
        with connect_database(database_path) as connection:
            _record_audit(connection, user["id"], "file_downloaded", file_id=file_id)
        encoded_filename = quote(file_row["original_filename"], safe="")
        return Response(
            content=plaintext,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f"attachment; filename*=UTF-8''{encoded_filename}"},
        )

    @app.post("/files/{file_id}/delete")
    async def delete_file(request: Request, file_id: str, csrf_token: str = Form(...)):
        user = user_for(request)
        if user is None:
            return login_redirect()
        check_csrf(request, csrf_token)
        file_row = _accessible_file(database_path, file_id, user["id"])
        if file_row is None or file_row["owner_id"] != user["id"]:
            raise HTTPException(status_code=404, detail="파일을 찾을 수 없습니다.")
        with connect_database(database_path) as connection:
            _record_audit(connection, user["id"], "file_deleted", file_id=file_id)
            connection.execute("DELETE FROM files WHERE id = ? AND owner_id = ?", (file_id, user["id"]))
        (encrypted_dir / f"{file_id}.bin").unlink(missing_ok=True)
        return RedirectResponse("/files", status_code=303)

    @app.get("/admin/users", response_class=HTMLResponse)
    async def admin_users(request: Request):
        user, redirect = admin_required(request)
        if redirect:
            return redirect
        with connect_database(database_path) as connection:
            users = connection.execute(
                "SELECT id, email, display_name, role, active, created_at FROM users ORDER BY created_at"
            ).fetchall()
            invitations = connection.execute(
                """SELECT invitations.email, invitations.role, invitations.expires_at, users.display_name AS invited_by
                   FROM invitations JOIN users ON users.id = invitations.created_by
                   WHERE invitations.expires_at > ? ORDER BY invitations.created_at DESC""",
                (int(time.time()),),
            ).fetchall()
        return page(request, "admin.html", users=users, invitations=invitations)

    @app.get("/admin/audit", response_class=HTMLResponse)
    async def admin_audit(request: Request):
        user, redirect = admin_required(request)
        if redirect:
            return redirect
        with connect_database(database_path) as connection:
            events = connection.execute(
                """SELECT audit_events.action, audit_events.file_id, audit_events.created_at,
                          actor.display_name AS actor_name, target.display_name AS target_name
                   FROM audit_events
                   LEFT JOIN users AS actor ON actor.id = audit_events.actor_id
                   LEFT JOIN users AS target ON target.id = audit_events.target_user_id
                   ORDER BY audit_events.created_at DESC, audit_events.id DESC
                   LIMIT 250"""
            ).fetchall()
        labels = {
            "login_succeeded": "로그인",
            "login_failed": "로그인 실패",
            "invitation_created": "사용자 초대",
            "invitation_accepted": "초대 수락",
            "file_uploaded": "파일 업로드",
            "file_share_granted": "파일 공유 허용",
            "file_share_revoked": "파일 공유 취소",
            "file_downloaded": "파일 다운로드",
            "file_deleted": "파일 삭제",
            "user_deactivated": "계정 비활성화",
            "user_activated": "계정 활성화",
            "password_reset_requested": "비밀번호 재설정 링크 생성",
            "password_reset": "비밀번호 재설정",
        }
        return page(request, "audit.html", events=events, action_label=labels)

    @app.post("/admin/invitations", response_class=HTMLResponse)
    async def create_invitation(
        request: Request,
        email: str = Form(...),
        role: str = Form("member"),
        csrf_token: str = Form(...),
    ):
        user, redirect = admin_required(request)
        if redirect:
            return redirect
        check_csrf(request, csrf_token)
        try:
            normalized_email = validate_email(email)
            if role not in {"member", "admin"}:
                raise ValueError("역할을 선택하세요.")
        except ValueError as error:
            return await admin_users_with_error(request, str(error), user)
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        try:
            with connect_database(database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "DELETE FROM invitations WHERE email = ? AND expires_at <= ?",
                    (normalized_email, now),
                )
                existing = connection.execute(
                    "SELECT 1 FROM users WHERE email = ? UNION SELECT 1 FROM invitations WHERE email = ? AND expires_at > ? LIMIT 1",
                    (normalized_email, normalized_email, now),
                ).fetchone()
                if existing:
                    return await admin_users_with_error(request, "이미 등록되었거나 유효한 초대가 있는 이메일입니다.", user)
                connection.execute(
                    "INSERT INTO invitations(token_hash, email, role, created_by, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (hash_token(token), normalized_email, role, user["id"], now + INVITATION_LIFETIME_SECONDS, now),
                )
                _record_audit(connection, user["id"], "invitation_created", created_at=now)
        except sqlite3.IntegrityError:
            return await admin_users_with_error(request, "이미 등록되었거나 유효한 초대가 있는 이메일입니다.", user)
        invite_base_url = public_url or str(request.base_url).rstrip("/")
        invite_url = f"{invite_base_url}/accept-invite?token={quote(token)}"
        return await admin_users_with_error(request, "초대 링크는 한 번만 표시됩니다. 사내 채널로 안전하게 전달하세요.", user, invite_url=invite_url)

    async def admin_users_with_error(
        request: Request,
        message: str,
        user,
        invite_url: str | None = None,
        password_reset_url: str | None = None,
    ):
        with connect_database(database_path) as connection:
            users = connection.execute(
                "SELECT id, email, display_name, role, active, created_at FROM users ORDER BY created_at"
            ).fetchall()
            invitations = connection.execute(
                """SELECT invitations.email, invitations.role, invitations.expires_at, users.display_name AS invited_by
                   FROM invitations JOIN users ON users.id = invitations.created_by
                   WHERE invitations.expires_at > ? ORDER BY invitations.created_at DESC""",
                (int(time.time()),),
            ).fetchall()
        return page(
            request,
            "admin.html",
            users=users,
            invitations=invitations,
            message=message,
            invite_url=invite_url,
            password_reset_url=password_reset_url,
        )

    @app.post("/admin/users/{target_user_id}/password-reset", response_class=HTMLResponse)
    async def create_password_reset(
        request: Request,
        target_user_id: int,
        csrf_token: str = Form(...),
    ):
        user, redirect = admin_required(request)
        if redirect:
            return redirect
        check_csrf(request, csrf_token)
        now = int(time.time())
        token = secrets.token_urlsafe(32)
        with connect_database(database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            target = connection.execute(
                "SELECT id, active FROM users WHERE id = ?", (target_user_id,)
            ).fetchone()
            if target is None:
                raise HTTPException(status_code=404, detail="사용자를 찾을 수 없습니다.")
            if not target["active"]:
                raise HTTPException(status_code=422, detail="비활성 계정의 비밀번호를 재설정할 수 없습니다.")
            connection.execute("DELETE FROM password_resets WHERE user_id = ? OR expires_at <= ?", (target_user_id, now))
            connection.execute(
                "INSERT INTO password_resets(token_hash, user_id, created_by, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
                (hash_token(token), target_user_id, user["id"], now + PASSWORD_RESET_LIFETIME_SECONDS, now),
            )
            _record_audit(connection, user["id"], "password_reset_requested", target_user_id=target_user_id, created_at=now)
        reset_url = f"{public_url or str(request.base_url).rstrip('/')}/reset-password?token={quote(token)}"
        return await admin_users_with_error(
            request,
            "재설정 링크는 한 시간 뒤 만료되며 한 번만 사용할 수 있습니다.",
            user,
            password_reset_url=reset_url,
        )

    @app.post("/admin/users/{target_user_id}/status")
    async def update_user_status(
        request: Request,
        target_user_id: int,
        active: int = Form(...),
        csrf_token: str = Form(...),
    ):
        user, redirect = admin_required(request)
        if redirect:
            return redirect
        check_csrf(request, csrf_token)
        if active not in {0, 1}:
            raise HTTPException(status_code=422, detail="잘못된 계정 상태입니다.")
        if target_user_id == user["id"] and active == 0:
            raise HTTPException(status_code=422, detail="현재 로그인한 관리자 계정은 비활성화할 수 없습니다.")
        with connect_database(database_path) as connection:
            target = connection.execute("SELECT id, role, active FROM users WHERE id = ?", (target_user_id,)).fetchone()
            if target is None:
                raise HTTPException(status_code=404, detail="사용자를 찾을 수 없습니다.")
            if target["role"] == "admin" and target["active"] and not active:
                active_admins = connection.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1"
                ).fetchone()[0]
                if active_admins <= 1:
                    raise HTTPException(status_code=422, detail="활성 관리자가 한 명 이상 남아 있어야 합니다.")
            connection.execute("UPDATE users SET active = ? WHERE id = ?", (active, target_user_id))
            if not active:
                connection.execute("DELETE FROM sessions WHERE user_id = ?", (target_user_id,))
                revoked_shares = connection.execute(
                    """SELECT file_shares.file_id, file_shares.user_id
                       FROM file_shares JOIN files ON files.id = file_shares.file_id
                       WHERE files.owner_id = ?""",
                    (target_user_id,),
                ).fetchall()
                for share in revoked_shares:
                    _record_audit(
                        connection,
                        user["id"],
                        "file_share_revoked",
                        file_id=share["file_id"],
                        target_user_id=share["user_id"],
                    )
                connection.execute(
                    "DELETE FROM file_shares WHERE file_id IN (SELECT id FROM files WHERE owner_id = ?)",
                    (target_user_id,),
                )
            _record_audit(
                connection,
                user["id"],
                "user_activated" if active else "user_deactivated",
                target_user_id=target_user_id,
            )
        return RedirectResponse("/admin/users", status_code=303)

    @app.get("/accept-invite", response_class=HTMLResponse)
    async def accept_invitation_form(request: Request, token: str):
        with connect_database(database_path) as connection:
            invitation = connection.execute(
                "SELECT email, role FROM invitations WHERE token_hash = ? AND expires_at > ?",
                (hash_token(token), int(time.time())),
            ).fetchone()
        if invitation is None:
            return page(request, "invite.html", error="초대 링크가 만료되었거나 이미 사용되었습니다.", token="", email="", status_code=410)
        if user_for(request) is not None:
            return RedirectResponse("/files", status_code=303)
        return page(request, "invite.html", token=token, email=invitation["email"])

    @app.post("/accept-invite", response_class=HTMLResponse)
    async def accept_invitation(
        request: Request,
        token: str = Form(...),
        display_name: str = Form(...),
        password: str = Form(...),
        password_confirmation: str = Form(...),
        csrf_token: str = Form(...),
    ):
        check_csrf(request, csrf_token)
        display_name = display_name.strip()
        if not display_name or len(display_name) > 100:
            return page(request, "invite.html", error="이름을 1~100자로 입력하세요.", token=token, email="", status_code=422)
        if password != password_confirmation:
            return page(request, "invite.html", error="비밀번호가 서로 다릅니다.", token=token, email="", status_code=422)
        try:
            validate_password(password)
        except ValueError as error:
            return page(request, "invite.html", error=str(error), token=token, email="", status_code=422)
        now = int(time.time())
        try:
            with connect_database(database_path) as connection:
                invitation = connection.execute(
                    "SELECT email, role FROM invitations WHERE token_hash = ? AND expires_at > ?",
                    (hash_token(token), now),
                ).fetchone()
                if invitation is None:
                    return page(
                        request,
                        "invite.html",
                        error="초대 링크가 만료되었거나 이미 사용되었습니다.",
                        token="",
                        email="",
                        status_code=410,
                    )
                cursor = connection.execute(
                    "INSERT INTO users(email, display_name, password_hash, role, active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                    (invitation["email"], display_name, PASSWORD_HASHER.hash(password), invitation["role"], now),
                )
                connection.execute("DELETE FROM invitations WHERE token_hash = ?", (hash_token(token),))
                new_user_id = cursor.lastrowid
                _record_audit(
                    connection,
                    new_user_id,
                    "invitation_accepted",
                    target_user_id=new_user_id,
                    created_at=now,
                )
        except sqlite3.IntegrityError:
            return page(
                request,
                "invite.html",
                error="이 이메일의 계정이 이미 만들어졌습니다.",
                token="",
                email="",
                status_code=409,
            )
        old_session = session_for(request)
        if old_session:
            with connect_database(database_path) as connection:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (old_session.token_hash,))
        raw_token, _ = create_session(database_path, new_user_id)
        response = RedirectResponse("/files", status_code=303)
        response.set_cookie(
            SESSION_COOKIE,
            raw_token,
            max_age=8 * 60 * 60,
            httponly=True,
            secure=https_only,
            samesite="strict",
            path="/",
        )
        return response

    @app.get("/reset-password", response_class=HTMLResponse)
    async def reset_password_form(request: Request, token: str):
        with connect_database(database_path) as connection:
            reset = connection.execute(
                """SELECT users.email FROM password_resets
                   JOIN users ON users.id = password_resets.user_id
                   WHERE password_resets.token_hash = ? AND password_resets.expires_at > ? AND users.active = 1""",
                (hash_token(token), int(time.time())),
            ).fetchone()
        if reset is None:
            return page(
                request,
                "reset_password.html",
                error="재설정 링크가 만료되었거나 이미 사용되었습니다.",
                token="",
                email="",
                status_code=410,
            )
        return page(request, "reset_password.html", token=token, email=reset["email"])

    @app.post("/reset-password", response_class=HTMLResponse)
    async def reset_password(
        request: Request,
        token: str = Form(...),
        password: str = Form(...),
        password_confirmation: str = Form(...),
        csrf_token: str = Form(...),
    ):
        check_csrf(request, csrf_token)
        if password != password_confirmation:
            return page(request, "reset_password.html", error="비밀번호가 서로 다릅니다.", token=token, email="", status_code=422)
        try:
            validate_password(password)
        except ValueError as error:
            return page(request, "reset_password.html", error=str(error), token=token, email="", status_code=422)
        now = int(time.time())
        with connect_database(database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            reset = connection.execute(
                """SELECT users.id, users.active FROM password_resets
                   JOIN users ON users.id = password_resets.user_id
                   WHERE password_resets.token_hash = ? AND password_resets.expires_at > ?""",
                (hash_token(token), now),
            ).fetchone()
            if reset is None or not reset["active"]:
                return page(
                    request,
                    "reset_password.html",
                    error="재설정 링크가 만료되었거나 이미 사용되었습니다.",
                    token="",
                    email="",
                    status_code=410,
                )
            connection.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (PASSWORD_HASHER.hash(password), reset["id"]),
            )
            connection.execute("DELETE FROM sessions WHERE user_id = ?", (reset["id"],))
            connection.execute("DELETE FROM password_resets WHERE token_hash = ?", (hash_token(token),))
            _record_audit(
                connection,
                reset["id"],
                "password_reset",
                target_user_id=reset["id"],
                created_at=now,
            )
        return RedirectResponse("/login", status_code=303)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="TrustBox internal file-sharing service")
    default_data_dir = Path(os.environ.get("TRUSTBOX_DATA_DIR", PROJECT_ROOT / "var" / "trustbox"))
    parser.add_argument("--data-dir", type=Path, default=default_data_dir)
    parser.add_argument("--host", default=os.environ.get("TRUSTBOX_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("TRUSTBOX_PORT", "8000")))
    parser.add_argument(
        "--allow-http-cookies",
        action="store_true",
        help="Use only for local development over HTTP. Production requires HTTPS cookies.",
    )
    args = parser.parse_args()

    import uvicorn

    uvicorn.run(
        create_saas_app(args.data_dir, https_only=not args.allow_http_cookies),
        host=args.host,
        port=args.port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
