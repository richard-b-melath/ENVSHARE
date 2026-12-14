import os
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    APP_NAME: str = "EnvShare Zero-Knowledge Relay"
    APP_VERSION: str = "0.2.1"
    DEBUG: bool = False
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "production").strip().lower()
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./envshare_relay.db")

    # Expirations & Limits
    DEFAULT_EXPIRY_SECONDS: int = 86400  # 24 hours
    MAX_EXPIRY_SECONDS: int = 604800     # 7 days
    MAX_PAYLOAD_SIZE_BYTES: int = 1048576 # 1 MB max transfer payload
    ALLOWED_ORIGINS: str = os.getenv("ALLOWED_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000")
    OTP_LOCKOUT_MINUTES: int = int(os.getenv("OTP_LOCKOUT_MINUTES", "15"))
    OTP_IP_REQUESTS_PER_WINDOW: int = int(os.getenv("OTP_IP_REQUESTS_PER_WINDOW", "10"))
    OTP_VERIFY_IP_ATTEMPTS_PER_WINDOW: int = int(os.getenv("OTP_VERIFY_IP_ATTEMPTS_PER_WINDOW", "30"))

    # Authentication & JWT
    JWT_SECRET_KEY: Optional[str] = os.getenv("JWT_SECRET_KEY")
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRY_MINUTES: int = 10080  # 7 days

    # Email OTP Security
    OTP_EXPIRY_MINUTES: int = 10
    OTP_MAX_ATTEMPTS: int = 5
    OTP_RATE_LIMIT_SECONDS: int = 60

    # Resend HTTPS Email API Configuration (Recommended for Render / Production)
    RESEND_API_KEY: Optional[str] = os.getenv("RESEND_API_KEY", None)
    RESEND_FROM_EMAIL: Optional[str] = os.getenv("RESEND_FROM_EMAIL", "EnvShare <onboarding@resend.dev>")

    # Google SMTP Configuration
    SMTP_HOST: Optional[str] = os.getenv("SMTP_HOST", None)
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USERNAME: Optional[str] = os.getenv("SMTP_USERNAME", None)
    SMTP_PASSWORD: Optional[str] = os.getenv("SMTP_PASSWORD", None)
    SMTP_FROM: Optional[str] = os.getenv("SMTP_FROM", None)
    SMTP_TLS: bool = True

settings = Settings()


def validate_security_settings() -> None:
    """Fail closed unless a deployment supplies a strong JWT signing secret."""
    secret = settings.JWT_SECRET_KEY
    insecure_defaults = {
        "envshare-dev-jwt-secret-key-32bytes-long-change-me",
        "replace-with-a-secure-random-32-byte-hex-or-string-in-production",
    }

    if not secret or secret in insecure_defaults or len(secret.strip()) < 32:
        raise RuntimeError(
            "Startup rejected: JWT_SECRET_KEY must be set to a random value of at least 32 characters."
        )
