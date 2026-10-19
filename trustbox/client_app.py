"""Local web UI for an Alice or Bob TrustBox client profile."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .core import (
    MAX_PACKAGE_COMPONENT_BYTES,
    EncryptedPackage,
    TrustBoxError,
    VerificationError,
    VerificationEvent,
    create_package,
    gcm_tamper_experiment,
    manifest_json,
    tamper_ciphertext,
    tamper_manifest_recipient,
    verify_and_decrypt_package,
)
from .package_io import package_from_zip, write_package_directory
from .profiles import DEFAULT_PROFILES_DIR, Profile, load_profile


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent / "static"
HTTP_TIMEOUT = 30.0


def _event(label: str, detail: str, passed: bool = True) -> VerificationEvent:
    return VerificationEvent(label, passed, detail)


def _trace_dict(events: list[VerificationEvent]) -> list[dict[str, str | bool]]:
    return [{"label": item.label, "detail": item.detail, "passed": item.passed} for item in events]


def _error_trace(error: Exception) -> list[VerificationEvent]:
    trace = getattr(error, "trace", None)
    if isinstance(trace, list):
        return trace
    if isinstance(error, VerificationError):
        return [_event(error.stage, error.detail, False)]
    return [_event("처리 오류", str(error), False)]


def _upload_to_storage(profile: Profile, package: EncryptedPackage) -> None:
    url = f"{profile.storage_url}/objects/{package.object_id}"
    files = {
        "ciphertext": ("ciphertext.bin", package.ciphertext, "application/octet-stream"),
        "wrapped_key": ("wrapped_key.bin", package.wrapped_key, "application/octet-stream"),
        "manifest": ("manifest.json", manifest_json(package.manifest), "application/json"),
        "signature": ("signature.bin", package.signature, "application/octet-stream"),
    }
    try:
        response = httpx.put(url, files=files, timeout=HTTP_TIMEOUT)
    except httpx.HTTPError as exc:
        raise TrustBoxError(f"저장 서버에 연결하지 못했습니다: {exc}") from exc
    if response.status_code != 201:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        raise TrustBoxError(f"저장 서버 업로드 실패 ({response.status_code}): {detail}")


def _download_from_storage(profile: Profile, object_id: str) -> EncryptedPackage:
    url = f"{profile.storage_url}/objects/{object_id}"
    try:
        response = httpx.get(url, timeout=HTTP_TIMEOUT)
    except httpx.HTTPError as exc:
        raise TrustBoxError(f"저장 서버에 연결하지 못했습니다: {exc}") from exc
    if response.status_code != 200:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        raise TrustBoxError(f"패키지 다운로드 실패 ({response.status_code}): {detail}")
    return package_from_zip(response.content, expected_object_id=object_id)


def _list_storage_objects(profile: Profile) -> list[dict[str, str]]:
    """List opaque package IDs without asking the storage server to parse them."""
    url = f"{profile.storage_url}/objects"
    try:
        response = httpx.get(url, timeout=HTTP_TIMEOUT)
    except httpx.HTTPError as exc:
        raise TrustBoxError(f"저장 서버에 연결하지 못했습니다: {exc}") from exc
    if response.status_code != 200:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        raise TrustBoxError(f"암호화 패키지 목록을 불러오지 못했습니다 ({response.status_code}): {detail}")
    try:
        objects = response.json().get("objects")
    except ValueError as exc:
        raise TrustBoxError("저장 서버가 올바른 패키지 목록을 반환하지 않았습니다.") from exc
    if not isinstance(objects, list):
        raise TrustBoxError("저장 서버의 패키지 목록 형식이 올바르지 않습니다.")
    return [
        {"object_id": item["object_id"]}
        for item in objects
        if isinstance(item, dict) and isinstance(item.get("object_id"), str)
    ]


def _write_restored_file(profile: Profile, object_id: str, filename: str, plaintext: bytes) -> Path:
    profile.downloads_dir.mkdir(parents=True, exist_ok=True)
    destination = profile.downloads_dir / f"{object_id[:8]}_{filename}"
    destination.write_bytes(plaintext)
    return destination


def _page_context(profile: Profile, **extra: Any) -> dict[str, Any]:
    context: dict[str, Any] = {
        "profile": profile,
        "is_alice": profile.name == "alice",
        "is_bob": profile.name == "bob",
        "storage_url": profile.storage_url,
    }
    context.update(extra)
    return context


def create_client_app(profile_name: str, *, profiles_root: Path = DEFAULT_PROFILES_DIR) -> FastAPI:
    profile = load_profile(profile_name, profiles_root=profiles_root.resolve())
    templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
    app = FastAPI(title=f"TrustBox {profile.display_name} Local Client", version="1.0.0")
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.state.profile = profile

    def render(request: Request, template_name: str, **extra: Any):
        if template_name == "receive.html":
            try:
                extra.setdefault("available_packages", _list_storage_objects(profile))
                extra.setdefault("inbox_error", None)
            except TrustBoxError as exc:
                extra.setdefault("available_packages", [])
                extra.setdefault("inbox_error", str(exc))
        return templates.TemplateResponse(
            request=request,
            name=template_name,
            context=_page_context(profile, **extra),
        )

    def require_profile(expected: str) -> None:
        if profile.name != expected:
            raise HTTPException(status_code=404, detail=f"이 화면은 {expected} 프로필에서만 사용할 수 있습니다.")

    @app.get("/")
    async def home(request: Request):
        return render(request, "index.html")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "profile": profile.name, "key_id": profile.key_id}

    @app.get("/send")
    async def send_form(request: Request):
        require_profile("alice")
        return render(request, "send.html", result=None)

    @app.post("/send")
    async def send_file(
        request: Request,
        shared_file: UploadFile = File(...),
        recipient_key_id: str = Form("bob-2026"),
    ):
        require_profile("alice")
        trace: list[VerificationEvent] = []
        try:
            plaintext = await shared_file.read(MAX_PACKAGE_COMPONENT_BYTES + 1)
            await shared_file.close()
            if not plaintext:
                raise TrustBoxError("업로드할 파일을 선택하세요.")
            if len(plaintext) > MAX_PACKAGE_COMPONENT_BYTES:
                raise TrustBoxError("데모에서 허용하는 최대 파일 크기(32 MiB)를 초과했습니다.")
            sender_private_key = profile.load_private_key()
            recipient_public_key = profile.load_trusted_public_key(recipient_key_id)
            package = create_package(
                plaintext,
                original_filename=shared_file.filename or "shared-file.bin",
                sender_key_id=profile.key_id,
                recipient_key_id=recipient_key_id,
                sender_private_key=sender_private_key,
                recipient_public_key=recipient_public_key,
            )
            trace.extend(
                [
                    _event("object ID 생성", f"Alice가 UUIDv4 object ID를 생성했습니다: {package.object_id}"),
                    _event("AES-256-GCM 암호화", f"평문 {len(plaintext):,} byte를 Alice 로컬에서 암호화했습니다."),
                    _event("RSA-OAEP 키 포장", "Bob의 사전 신뢰 공개키로 AES 파일 키를 포장했습니다."),
                    _event("RSA-PSS 전자서명", "canonical manifest에 Alice 개인키로 전자서명했습니다."),
                ]
            )
            write_package_directory(package, profile.local_packages_dir / package.object_id)
            _upload_to_storage(profile, package)
            trace.append(_event("저장 서버 업로드", "서버에는 암호문, 포장 키, 공개 manifest, 서명만 저장했습니다."))
            return render(
                request,
                "send.html",
                result={
                    "success": True,
                    "title": "암호화 패키지를 저장했습니다",
                    "summary": "Bob 화면에 아래 object ID를 입력해 검증·복호화하세요.",
                    "object_id": package.object_id,
                    "trace": _trace_dict(trace),
                },
            )
        except (TrustBoxError, OSError) as exc:
            trace.extend(_error_trace(exc))
            return render(
                request,
                "send.html",
                result={
                    "success": False,
                    "title": "암호화 또는 업로드에 실패했습니다",
                    "summary": str(exc),
                    "trace": _trace_dict(trace),
                },
            )

    @app.get("/receive")
    async def receive_form(request: Request):
        require_profile("bob")
        return render(request, "receive.html", result=None, object_id="")

    def _receive(object_id: str) -> tuple[dict[str, Any], list[VerificationEvent]]:
        trace: list[VerificationEvent] = []
        package = _download_from_storage(profile, object_id.strip())
        trace.append(_event("패키지 다운로드", "저장 서버에서 암호화 패키지 ZIP을 받았습니다."))
        sender_public_key = profile.load_trusted_public_key("alice-2026")
        recipient_private_key = profile.load_private_key()
        result = verify_and_decrypt_package(
            package,
            expected_object_id=object_id.strip(),
            expected_sender_key_id="alice-2026",
            expected_recipient_key_id=profile.key_id,
            trusted_sender_public_key=sender_public_key,
            recipient_private_key=recipient_private_key,
        )
        trace.extend(result.trace)
        restored = _write_restored_file(profile, object_id.strip(), result.filename, result.plaintext)
        trace.append(
            _event(
                "평문 로컬 저장",
                f"검증이 모두 성공하여 Bob 로컬 downloads 폴더에 {restored.name} 파일로 복원했습니다.",
            )
        )
        return (
            {
                "success": True,
                "title": "검증과 복호화가 완료되었습니다",
                "summary": "Alice가 서명한 패키지를 Bob 개인키로만 열었습니다.",
                "object_id": object_id.strip(),
                "restored_filename": restored.name,
                "trace": _trace_dict(trace),
            },
            trace,
        )

    @app.post("/receive")
    async def receive_file(request: Request, object_id: str = Form(...)):
        require_profile("bob")
        try:
            result, _ = _receive(object_id)
        except (TrustBoxError, VerificationError, OSError) as exc:
            trace = [_event("패키지 다운로드", "저장 서버에서 패키지를 받았습니다.")] if not isinstance(exc, TrustBoxError) else []
            trace.extend(_error_trace(exc))
            result = {
                "success": False,
                "title": "검증 또는 복호화에 실패했습니다",
                "summary": str(exc),
                "object_id": object_id.strip(),
                "trace": _trace_dict(trace),
            }
        return render(request, "receive.html", result=result, object_id=object_id.strip())

    @app.post("/attack/{attack_kind}")
    async def attack_demo(request: Request, attack_kind: str, object_id: str = Form(...)):
        require_profile("bob")
        object_id = object_id.strip()
        trace: list[VerificationEvent] = []
        titles = {
            "ciphertext": "암호문 1 byte 변조 시연",
            "manifest": "서명 대상 manifest 변조 시연",
            "gcm": "AES-GCM 인증 태그 변조 실험",
        }
        if attack_kind not in titles:
            raise HTTPException(status_code=404, detail="지원하지 않는 공격 시연입니다.")
        try:
            package = _download_from_storage(profile, object_id)
            trace.append(_event("원본 패키지 다운로드", "서버의 원본 패키지를 Bob 로컬 공격 실험용으로 복사했습니다."))
            sender_public_key = profile.load_trusted_public_key("alice-2026")
            recipient_private_key = profile.load_private_key()

            if attack_kind == "ciphertext":
                changed = tamper_ciphertext(package)
                trace.append(_event("공격 수행", "ciphertext.bin의 첫 번째 byte를 Bob 로컬 메모리에서 변경했습니다."))
                try:
                    verify_and_decrypt_package(
                        changed,
                        expected_object_id=object_id,
                        expected_sender_key_id="alice-2026",
                        expected_recipient_key_id=profile.key_id,
                        trusted_sender_public_key=sender_public_key,
                        recipient_private_key=recipient_private_key,
                    )
                except VerificationError as exc:
                    trace.extend(exc.trace)  # type: ignore[attr-defined]
                    return render(
                        request,
                        "receive.html",
                        object_id=object_id,
                        result={
                            "success": True,
                            "attack": True,
                            "title": titles[attack_kind],
                            "summary": "예상대로 서명된 암호문 해시 불일치에서 복호화가 중단되었습니다.",
                            "trace": _trace_dict(trace),
                        },
                    )
                raise TrustBoxError("암호문 변조가 탐지되지 않았습니다.")

            if attack_kind == "manifest":
                changed = tamper_manifest_recipient(package)
                trace.append(_event("공격 수행", "recipient_key_id를 mallory-2026으로 변경했습니다."))
                try:
                    verify_and_decrypt_package(
                        changed,
                        expected_object_id=object_id,
                        expected_sender_key_id="alice-2026",
                        expected_recipient_key_id=profile.key_id,
                        trusted_sender_public_key=sender_public_key,
                        recipient_private_key=recipient_private_key,
                    )
                except VerificationError as exc:
                    trace.extend(exc.trace)  # type: ignore[attr-defined]
                    return render(
                        request,
                        "receive.html",
                        object_id=object_id,
                        result={
                            "success": True,
                            "attack": True,
                            "title": titles[attack_kind],
                            "summary": "예상대로 Alice 전자서명 검증 실패로 복호화가 중단되었습니다.",
                            "trace": _trace_dict(trace),
                        },
                    )
                raise TrustBoxError("manifest 변조가 탐지되지 않았습니다.")

            experiment = gcm_tamper_experiment(package, recipient_private_key=recipient_private_key)
            trace.extend(experiment)
            success = all(event.passed for event in experiment)
            return render(
                request,
                "receive.html",
                object_id=object_id,
                result={
                    "success": success,
                    "attack": True,
                    "title": titles[attack_kind],
                    "summary": (
                        "해시 사전 검사를 의도적으로 생략한 암호 원리 실험에서도 GCM 인증 태그가 변조를 탐지했습니다."
                        if success
                        else "GCM 변조 실험이 예상한 결과를 만들지 못했습니다."
                    ),
                    "trace": _trace_dict(trace),
                },
            )
        except (TrustBoxError, VerificationError, OSError) as exc:
            trace.extend(_error_trace(exc))
            return render(
                request,
                "receive.html",
                object_id=object_id,
                result={
                    "success": False,
                    "attack": True,
                    "title": titles[attack_kind],
                    "summary": str(exc),
                    "trace": _trace_dict(trace),
                },
            )

    @app.get("/open-receive")
    async def open_receive() -> RedirectResponse:
        return RedirectResponse(url="/receive", status_code=303)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="TrustBox local Alice/Bob web client")
    parser.add_argument("--profile", choices=("alice", "bob"), required=True)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--profiles-root", type=Path, default=DEFAULT_PROFILES_DIR)
    args = parser.parse_args()
    default_port = 8101 if args.profile == "alice" else 8102
    import uvicorn

    uvicorn.run(
        create_client_app(args.profile, profiles_root=args.profiles_root),
        host=args.host,
        port=args.port or default_port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
