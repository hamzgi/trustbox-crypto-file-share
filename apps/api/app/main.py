from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import ConfigurationError, Settings, get_settings
from app.core.errors import ApiError, ErrorCode, install_error_handlers
from app.file_router import router as file_router
from app.modules.identity.router import router as identity_router


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    application = FastAPI(title="TrustBox API", version="0.1.0",
        description="Authorization and encrypted-file metadata API. Plaintext never enters this service.")
    install_error_handlers(application)

    @application.exception_handler(ConfigurationError)
    async def configuration_error(request, exc):
        return await application.exception_handlers[ApiError](request, ApiError(ErrorCode.UPSTREAM_UNAVAILABLE))

    @application.middleware("http")
    async def private_responses(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    application.add_middleware(CORSMiddleware, allow_origins=[*settings.cors_origins, *settings.extra_cors_origins],
        allow_methods=["GET", "POST", "DELETE"], allow_headers=["Authorization", "Content-Type"],
        expose_headers=["X-Request-ID"], allow_credentials=False)
    application.include_router(file_router)
    application.include_router(identity_router)

    @application.get("/health", tags=["system"])
    async def health_check() -> dict[str, str]:
        return {"status": "ok"}

    return application


app = create_app()
