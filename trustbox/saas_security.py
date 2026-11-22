"""Password, session, and envelope-encryption helpers for TrustBox SaaS."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .saas_database import connect_database


SESSION_COOKIE = "trustbox_session"
SESSION_LIFETIME_SECONDS = 8 * 60 * 60
INVITATION_LIFETIME_SECONDS = 72 * 60 * 60
PASSWORD_RESET_LIFETIME_SECONDS = 60 * 60
MAX_LOGIN_FAILURES = 10
MAX_IP_LOGIN_FAILURES = 60
LOGIN_WINDOW_SECONDS = 15 * 60
PASSWORD_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


@dataclass(frozen=True)
class Session:
    token_hash: str
    csrf_token: str
    user: dict[str, Any] | None


def validate_email(email: str) -> str:
    normalized = email.strip().casefold()
    if len(normalized) > 254 or not EMAIL_PATTERN.fullmatch(normalized):
        raise ValueError("올바른 회사 이메일 주소를 입력하세요.")
    return normalized


def validate_password(password: str) -> None:
    if len(password) < 12:
        raise ValueError("비밀번호는 12자 이상이어야 합니다.")
    if len(password) > 128:
        raise ValueError("비밀번호는 128자 이하여야 합니다.")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_master_key(data_dir: Path) -> bytes:
    key_path = data_dir / "master.key"
    if not key_path.exists():
        database_path = data_dir / "trustbox.sqlite3"
        if database_path.exists():
            connection = sqlite3.connect(database_path)
            try:
                table = connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'files'"
                ).fetchone()
                if table and connection.execute("SELECT 1 FROM files LIMIT 1").fetchone():
                    raise RuntimeError("저장된 파일이 있지만 master.key가 없습니다. 새 키를 만들지 않았습니다.")
            finally:
                connection.close()
    try:
        file_descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        key = key_path.read_bytes()
        if len(key) != 32:
            raise RuntimeError("master.key가 올바른 32바이트 키가 아닙니다.")
        try:
            key_path.chmod(0o600)
        except OSError:
            pass
        return key

    key = AESGCM.generate_key(bit_length=256)
    try:
        with os.fdopen(file_descriptor, "wb") as key_file:
            key_file.write(key)
            key_file.flush()
            os.fsync(key_file.fileno())
    except OSError:
        key_path.unlink(missing_ok=True)
        raise
    return key


def encrypt_file(master_key: bytes, file_id: str, plaintext: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    data_key = AESGCM.generate_key(bit_length=256)
    file_aad = f"trustbox:file:v1:{file_id}".encode("ascii")
    file_nonce = os.urandom(12)
    ciphertext = AESGCM(data_key).encrypt(file_nonce, plaintext, file_aad)
    key_nonce = os.urandom(12)
    wrapped_key = AESGCM(master_key).encrypt(key_nonce, data_key, file_aad)
    return ciphertext, file_nonce, wrapped_key, key_nonce


def decrypt_file(
    master_key: bytes,
    file_id: str,
    ciphertext: bytes,
    file_nonce: bytes,
    wrapped_key: bytes,
    key_nonce: bytes,
) -> bytes:
    file_aad = f"trustbox:file:v1:{file_id}".encode("ascii")
    data_key = AESGCM(master_key).decrypt(key_nonce, wrapped_key, file_aad)
    return AESGCM(data_key).decrypt(file_nonce, ciphertext, file_aad)


def create_session(database_path: Path, user_id: int | None, now: int | None = None) -> tuple[str, Session]:
    created_at = int(time.time()) if now is None else now
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    token_digest = hash_token(raw_token)
    with connect_database(database_path) as connection:
        connection.execute(
            "INSERT INTO sessions(token_hash, csrf_token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
            (token_digest, csrf_token, user_id, created_at + SESSION_LIFETIME_SECONDS, created_at),
        )
    return raw_token, Session(token_digest, csrf_token, None)


def load_session(database_path: Path, raw_token: str | None, now: int | None = None) -> Session | None:
    if not raw_token or len(raw_token) > 128:
        return None
    current_time = int(time.time()) if now is None else now
    token_digest = hash_token(raw_token)
    with connect_database(database_path) as connection:
        row = connection.execute(
            """SELECT sessions.token_hash, sessions.csrf_token, sessions.user_id,
                      users.email, users.display_name, users.role, users.active
               FROM sessions LEFT JOIN users ON users.id = sessions.user_id
               WHERE sessions.token_hash = ? AND sessions.expires_at > ?""",
            (token_digest, current_time),
        ).fetchone()
        if row is None:
            connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_digest,))
            return None
        connection.execute(
            "UPDATE sessions SET expires_at = ? WHERE token_hash = ?",
            (current_time + SESSION_LIFETIME_SECONDS, token_digest),
        )
        if row["user_id"] is not None and not row["active"]:
            connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_digest,))
            return None
        user = None
        if row["user_id"] is not None:
            user = {
                "id": row["user_id"],
                "email": row["email"],
                "display_name": row["display_name"],
                "role": row["role"],
                "active": row["active"],
            }
        return Session(row["token_hash"], row["csrf_token"], user)


def require_csrf(session: Session | None, submitted_token: str) -> bool:
    return bool(session and hmac.compare_digest(session.csrf_token, submitted_token))


def login_bucket(email: str, remote_address: str) -> str:
    return hash_token(f"{email.casefold()}\0{remote_address}")


def login_ip_bucket(remote_address: str) -> str:
    return hash_token(f"ip\0{remote_address}")


def login_is_blocked(database_path: Path, bucket_hash: str, now: int | None = None) -> bool:
    current_time = int(time.time()) if now is None else now
    with connect_database(database_path) as connection:
        row = connection.execute(
            "SELECT blocked_until FROM login_attempts WHERE bucket_hash = ?", (bucket_hash,)
        ).fetchone()
    return bool(row and row["blocked_until"] > current_time)


def record_login_failure(
    database_path: Path,
    bucket_hash: str,
    now: int | None = None,
    max_failures: int = MAX_LOGIN_FAILURES,
) -> None:
    current_time = int(time.time()) if now is None else now
    with connect_database(database_path) as connection:
        row = connection.execute(
            "SELECT failures, window_started FROM login_attempts WHERE bucket_hash = ?", (bucket_hash,)
        ).fetchone()
        if row is None or row["window_started"] <= current_time - LOGIN_WINDOW_SECONDS:
            failures = 1
            window_started = current_time
        else:
            failures = row["failures"] + 1
            window_started = row["window_started"]
        blocked_until = current_time + LOGIN_WINDOW_SECONDS if failures >= max_failures else 0
        connection.execute(
            """INSERT INTO login_attempts(bucket_hash, failures, window_started, blocked_until)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(bucket_hash) DO UPDATE SET
                 failures = excluded.failures,
                 window_started = excluded.window_started,
                 blocked_until = excluded.blocked_until""",
            (bucket_hash, failures, window_started, blocked_until),
        )


def clear_login_failures(database_path: Path, bucket_hash: str) -> None:
    with connect_database(database_path) as connection:
        connection.execute("DELETE FROM login_attempts WHERE bucket_hash = ?", (bucket_hash,))


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
