"""Opaque TrustBox package storage service.

This service neither receives plaintext nor creates, reads, or uses private
keys. It stores four opaque files and serves them as a ZIP download.
"""

from __future__ import annotations

import argparse
import io
import shutil
import threading
import uuid
import zipfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Response, UploadFile


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_STORAGE_DIR = PROJECT_ROOT / "data" / "storage"
MAX_COMPONENT_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 40 * 1024 * 1024
PACKAGE_NAMES = {
    "ciphertext": "ciphertext.bin",
    "wrapped_key": "wrapped_key.bin",
    "manifest": "manifest.json",
    "signature": "signature.bin",
}


def _valid_object_id(object_id: str) -> bool:
    try:
        parsed = uuid.UUID(object_id)
    except ValueError:
        return False
    return parsed.version == 4 and str(parsed) == object_id.lower()


async def _read_upload(upload: UploadFile, label: str) -> bytes:
    data = await upload.read(MAX_COMPONENT_BYTES + 1)
    await upload.close()
    if not data:
        raise HTTPException(status_code=422, detail=f"{label} 파일이 비어 있습니다.")
    if len(data) > MAX_COMPONENT_BYTES:
        raise HTTPException(status_code=413, detail=f"{label} 파일이 허용 크기를 초과했습니다.")
    return data


def create_storage_app(storage_dir: Path = DEFAULT_STORAGE_DIR) -> FastAPI:
    storage_dir = storage_dir.resolve()
    storage_dir.mkdir(parents=True, exist_ok=True)
    creation_lock = threading.Lock()
    app = FastAPI(
        title="TrustBox Opaque Storage",
        description="Stores encrypted TrustBox package files without cryptographic operations.",
        version="1.0.0",
    )
    app.state.storage_dir = storage_dir

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "role": "opaque-package-storage"}

    @app.get("/objects")
    async def list_objects() -> dict[str, list[dict[str, str]]]:
        """Return discoverable opaque package IDs for the classroom demo.

        The storage service deliberately does not open or parse a manifest to
        build this list. It only exposes IDs of complete package folders, so
        cryptographic verification remains Bob's local-client responsibility.
        """
        object_ids: list[str] = []
        for candidate in storage_dir.iterdir():
            if not candidate.is_dir() or not _valid_object_id(candidate.name):
                continue
            if all((candidate / filename).is_file() for filename in PACKAGE_NAMES.values()):
                object_ids.append(candidate.name)
        object_ids.sort(reverse=True)
        return {"objects": [{"object_id": object_id} for object_id in object_ids]}

    @app.put("/objects/{object_id}", status_code=201)
    async def create_object(
        object_id: str,
        ciphertext: UploadFile = File(...),
        wrapped_key: UploadFile = File(...),
        manifest: UploadFile = File(...),
        signature: UploadFile = File(...),
    ) -> dict[str, str]:
        if not _valid_object_id(object_id):
            raise HTTPException(status_code=422, detail="object_id는 표준 UUIDv4여야 합니다.")

        files = {
            "ciphertext": await _read_upload(ciphertext, "ciphertext"),
            "wrapped_key": await _read_upload(wrapped_key, "wrapped_key"),
            "manifest": await _read_upload(manifest, "manifest"),
            "signature": await _read_upload(signature, "signature"),
        }
        if sum(len(data) for data in files.values()) > MAX_TOTAL_BYTES:
            raise HTTPException(status_code=413, detail="패키지 전체가 허용 크기를 초과했습니다.")

        target = storage_dir / object_id
        stage = storage_dir / f".{object_id}.{uuid.uuid4()}.uploading"
        with creation_lock:
            if target.exists():
                raise HTTPException(status_code=409, detail="같은 object_id가 이미 존재합니다. 덮어쓰기를 거부했습니다.")
            try:
                stage.mkdir(parents=False, exist_ok=False)
                for field, filename in PACKAGE_NAMES.items():
                    (stage / filename).write_bytes(files[field])
                stage.rename(target)
            except HTTPException:
                raise
            except OSError as exc:
                raise HTTPException(status_code=500, detail="패키지를 저장하지 못했습니다.") from exc
            finally:
                if stage.exists():
                    shutil.rmtree(stage, ignore_errors=True)
        return {"object_id": object_id, "status": "stored"}

    @app.get("/objects/{object_id}")
    async def get_object(object_id: str) -> Response:
        if not _valid_object_id(object_id):
            raise HTTPException(status_code=422, detail="object_id는 표준 UUIDv4여야 합니다.")
        target = storage_dir / object_id
        if not target.is_dir():
            raise HTTPException(status_code=404, detail="해당 object_id 패키지를 찾을 수 없습니다.")
        paths = {name: target / name for name in PACKAGE_NAMES.values()}
        if not all(path.is_file() for path in paths.values()):
            raise HTTPException(status_code=500, detail="저장된 패키지가 완전하지 않습니다.")

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for filename, path in paths.items():
                archive.writestr(filename, path.read_bytes())
        return Response(
            content=buffer.getvalue(),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{object_id}.zip"'},
        )

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="TrustBox opaque storage server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--storage-dir", type=Path, default=DEFAULT_STORAGE_DIR)
    args = parser.parse_args()
    import uvicorn

    uvicorn.run(create_storage_app(args.storage_dir), host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
