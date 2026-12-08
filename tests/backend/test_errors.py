from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.errors import ApiError, ErrorCode, install_error_handlers
from app.core.schemas import ApiModel


class Payload(ApiModel):
    user_name: str


@pytest.mark.parametrize("code,status", [(ErrorCode.UNAUTHENTICATED, 401), (ErrorCode.FORBIDDEN, 403),
    (ErrorCode.NOT_FOUND, 404), (ErrorCode.CONFLICT, 409), (ErrorCode.VALIDATION_ERROR, 422),
    (ErrorCode.UPSTREAM_UNAVAILABLE, 503)])
def test_error_shape(code, status):
    app = FastAPI()
    install_error_handlers(app)
    @app.get("/error")
    def fail(): raise ApiError(code)
    with TestClient(app) as client:
        response = client.get("/error", headers={"X-Request-ID": "untrusted"})
        assert response.status_code == status
        error = response.json()["error"]
        assert error["code"] == code
        assert str(UUID(error["requestId"])) == response.headers["x-request-id"]


def test_internal_and_validation_details_hidden():
    app = FastAPI()
    install_error_handlers(app)
    @app.get("/crash")
    def crash(): raise RuntimeError("private-key FEK JWT test-secret-marker")
    @app.post("/payload")
    def payload(value: Payload): return value
    with TestClient(app, raise_server_exceptions=False) as client:
        crash = client.get("/crash")
        assert crash.status_code == 500
        assert "test-secret-marker" not in crash.text
        invalid = client.post("/payload", json={"userName": "name", "unexpected": "test-secret-marker"})
        assert invalid.status_code == 422
        assert "test-secret-marker" not in invalid.text
        valid = client.post("/payload", json={"userName": "name"})
        assert valid.json() == {"userName": "name"}


def test_existing_health():
    from app.main import app
    with TestClient(app) as client:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
