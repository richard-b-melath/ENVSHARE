from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from .config import settings, validate_security_settings
from .database import init_db
from .security.redaction import setup_secure_logging
from .routes.transfers import router as transfers_router
from .routes.keys import router as keys_router
from .routes.auth import router as auth_router
from .routes.users import router as users_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize DB tables on startup
    validate_security_settings()
    init_db()
    # Initialize aggressive log redaction
    setup_secure_logging()
    yield

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Zero-Knowledge Environment Variable Online Transfer Relay",
    lifespan=lifespan
)

allowed_origins = [
    origin.strip()
    for origin in settings.ALLOWED_ORIGINS.split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_hardening(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > settings.MAX_PAYLOAD_SIZE_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "Request body exceeds the allowed size."},
                )
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={"detail": "Invalid request content length."},
            )

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if settings.ENVIRONMENT == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

app.include_router(auth_router)
app.include_router(users_router)
app.include_router(transfers_router)
app.include_router(keys_router)

@app.get("/health", tags=["Health"])
def health_check():
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "zero_knowledge": True
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)
