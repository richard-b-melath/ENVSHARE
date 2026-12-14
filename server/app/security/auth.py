import hmac
import hashlib
import secrets
import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import UserRecord, RevokedTokenRecord

security_bearer = HTTPBearer(auto_error=False)

def normalize_email(email: str) -> str:
    if not email or not isinstance(email, str):
        return ""
    return email.strip().lower()

def generate_otp() -> str:
    """Generates a cryptographically secure 6-digit random OTP."""
    code = secrets.randbelow(900000) + 100000
    return str(code)

def hash_otp(otp: str, email: str) -> str:
    """Computes a SHA-256 HMAC hash of the OTP bound to the normalized email and server secret."""
    norm = normalize_email(email)
    msg = f"{norm}:{otp}:{settings.JWT_SECRET_KEY}".encode("utf-8")
    return hashlib.sha256(msg).hexdigest()

def verify_otp_hash(otp: str, email: str, expected_hash: str) -> bool:
    """Constant-time verification of the OTP hash."""
    computed = hash_otp(otp, email)
    return hmac.compare_digest(computed, expected_hash)

def create_access_token(user_id: str, email: str, expires_delta: Optional[timedelta] = None) -> str:
    """Generates a signed JWT access token for authenticated session."""
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.JWT_EXPIRY_MINUTES)

    payload: Dict[str, Any] = {
        "jti": str(uuid.uuid4()),
        "sub": user_id,
        "email": normalize_email(email),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "iss": "envshare-relay"
    }

    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token

def decode_access_token(token: str) -> Dict[str, Any]:
    """Decodes and cryptographically verifies a JWT access token."""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            issuer="envshare-relay"
        )
        if not payload.get("jti"):
            raise jwt.InvalidTokenError("Session token is missing revocation identifier.")
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token has expired. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session token.",
            headers={"WWW-Authenticate": "Bearer"}
        )

def get_current_user(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    db: Session = Depends(get_db)
) -> UserRecord:
    """FastAPI dependency to extract and verify the authenticated user from Bearer token."""
    if not auth or not auth.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Missing Bearer token.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    payload = decode_access_token(auth.credentials)
    user_id = payload.get("sub")
    jti = payload.get("jti")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    user = db.query(UserRecord).filter(UserRecord.user_id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    revoked = db.query(RevokedTokenRecord).filter(RevokedTokenRecord.jti == jti).first()
    if revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    return user

def get_optional_current_user(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    db: Session = Depends(get_db)
) -> Optional[UserRecord]:
    """FastAPI dependency returning the authenticated user if token present, or None if unauthenticated."""
    if not auth or not auth.credentials:
        return None
    try:
        payload = decode_access_token(auth.credentials)
        user_id = payload.get("sub")
        if not user_id:
            return None
        return db.query(UserRecord).filter(UserRecord.user_id == user_id).first()
    except Exception:
        return None
