from enum import StrEnum
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse

from .schemas import ApiModel


class ErrorCode(StrEnum):
    UNAUTHENTICATED = "UNAUTHENTICATED"
    FORBIDDEN = "FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    UPSTREAM_UNAVAILABLE = "UPSTREAM_UNAVAILABLE"
    INTERNAL_ERROR = "INTERNAL_ERROR"


ERRORS = {
    ErrorCode.UNAUTHENTICATED: (401, "Authentication required"),
    ErrorCode.FORBIDDEN: (403, "Access denied"),
    ErrorCode.NOT_FOUND: (404, "Resource not found"),
    ErrorCode.CONFLICT: (409, "Resource conflict"),
    ErrorCode.VALIDATION_ERROR: (422, "Invalid request"),
    ErrorCode.UPSTREAM_UNAVAILABLE: (503, "External service unavailable"),
    ErrorCode.INTERNAL_ERROR: (500, "Internal server error"),
}


class ApiError(Exception):
    def __init__(self, code: ErrorCode):
        self.code = code
        super().__init__(code.value)


class ErrorDetail(ApiModel):
    code: ErrorCode
    message: str
    request_id: str


class ErrorResponse(ApiModel):
    error: ErrorDetail


def install_error_handlers(app: FastAPI) -> None:
    """Consistent redacted errors for the application and isolated tests."""
    def response(request: Request, code: ErrorCode, status: int | None = None):
        default_status, message = ERRORS[code]
        request_id = getattr(request.state, "request_id", None) or str(uuid4())
        body = ErrorResponse(error=ErrorDetail(code=code, message=message, request_id=request_id))
        headers = {"X-Request-ID": request_id, "Cache-Control": "no-store"}
        if code == ErrorCode.UNAUTHENTICATED:
            headers["WWW-Authenticate"] = "Bearer"
        return JSONResponse(body.model_dump(by_alias=True), status_code=status or default_status, headers=headers)

    @app.middleware("http")
    async def request_id(request: Request, call_next):
        request.state.request_id = str(uuid4())
        result = await call_next(request)
        result.headers["X-Request-ID"] = request.state.request_id
        return result

    @app.exception_handler(ApiError)
    async def api_error(request: Request, exc: ApiError):
        return response(request, exc.code)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return response(request, ErrorCode.VALIDATION_ERROR)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        code = {401: ErrorCode.UNAUTHENTICATED, 403: ErrorCode.FORBIDDEN,
                404: ErrorCode.NOT_FOUND, 409: ErrorCode.CONFLICT,
                422: ErrorCode.VALIDATION_ERROR}.get(exc.status_code, ErrorCode.INTERNAL_ERROR)
        return response(request, code, exc.status_code)

    @app.exception_handler(Exception)
    async def internal_error(request: Request, exc: Exception):
        return response(request, ErrorCode.INTERNAL_ERROR)
