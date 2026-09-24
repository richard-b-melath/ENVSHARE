import os
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    APP_NAME: str = "EnvShare Zero-Knowledge Relay"
    APP_VERSION: str = "0.2.1"
    DEBUG: bool = False
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./envshare_relay.db")

    # Expirations & Limits
    DEFAULT_EXPIRY_SECONDS: int = 86400  # 24 hours
    MAX_EXPIRY_SECONDS: int = 604800     # 7 days
    MAX_PAYLOAD_SIZE_BYTES: int = 1048576 # 1 MB max transfer payload

    # Authentication & JWT
    JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "envshare-dev-jwt-secret-key-32bytes-long-change-me")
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
