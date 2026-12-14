import os
import secrets


os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("JWT_SECRET_KEY", secrets.token_hex(32))

import pytest


@pytest.fixture(autouse=True)
def reset_rate_limiters():
    try:
        from app.routes.auth import otp_request_limiter, otp_verify_limiter
        otp_request_limiter.clear()
        otp_verify_limiter.clear()
    except Exception:
        pass
    yield
