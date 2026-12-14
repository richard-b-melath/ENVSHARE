import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import UserRecord, EmailOtpRecord
from ..schemas import (
    RequestOtpRequestSchema,
    RequestOtpResponseSchema,
    VerifyOtpRequestSchema,
    UserResponseSchema,
    AuthResponseSchema
)
from ..security.auth import (
    normalize_email,
    generate_otp,
    hash_otp,
    verify_otp_hash,
    create_access_token,
    get_current_user,
    get_optional_current_user,
    decode_access_token,
    security_bearer
)
from fastapi.security import HTTPAuthorizationCredentials
from ..models import RevokedTokenRecord
from ..security.smtp import send_otp_email
from ..security.rate_limit import SlidingWindowLimiter

otp_request_limiter = SlidingWindowLimiter(
    max_requests=settings.OTP_IP_REQUESTS_PER_WINDOW,
    window_seconds=60,
)
otp_verify_limiter = SlidingWindowLimiter(
    max_requests=settings.OTP_VERIFY_IP_ATTEMPTS_PER_WINDOW,
    window_seconds=60,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])

def format_user_response(user: UserRecord) -> UserResponseSchema:
    return UserResponseSchema(
        user_id=user.user_id,
        email=user.email,
        name=user.name,
        email_verified=user.email_verified,
        encryption_public_key=user.encryption_public_key,
        encryption_key_fingerprint=user.encryption_key_fingerprint,
        created_at=user.created_at.isoformat()
    )

@router.post("/request-otp", response_model=RequestOtpResponseSchema, status_code=status.HTTP_200_OK)
def request_otp(
    req: RequestOtpRequestSchema,
    request: Request,
    db: Session = Depends(get_db),
):
    norm_email = normalize_email(req.email)
    now = datetime.now(timezone.utc)
    client_ip = request.client.host if request.client else "unknown"
    if not otp_request_limiter.is_allowed(f"otp-request:{client_ip}:{norm_email}"):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many verification-code requests. Please try again later.",
        )

    # 1. Rate Limiting Check: ensure cooldown between requests
    recent_otp = (
        db.query(EmailOtpRecord)
        .filter(EmailOtpRecord.normalized_email == norm_email)
        .order_by(EmailOtpRecord.created_at.desc())
        .first()
    )
    if recent_otp:
        created_at_tz = (
            recent_otp.created_at
            if recent_otp.created_at.tzinfo
            else recent_otp.created_at.replace(tzinfo=timezone.utc)
        )
        seconds_elapsed = (now - created_at_tz).total_seconds()
        if seconds_elapsed < settings.OTP_RATE_LIMIT_SECONDS:
            remaining = int(settings.OTP_RATE_LIMIT_SECONDS - seconds_elapsed)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Please wait {remaining} seconds before requesting another verification code."
            )
        if recent_otp.locked_until:
            locked_until = (
                recent_otp.locked_until
                if recent_otp.locked_until.tzinfo
                else recent_otp.locked_until.replace(tzinfo=timezone.utc)
            )
            if locked_until > now:
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail="Too many failed verification attempts. Please try again later.",
                )

    # 2. Invalidate any existing unconsumed OTPs for this email
    unconsumed = (
        db.query(EmailOtpRecord)
        .filter(
            EmailOtpRecord.normalized_email == norm_email,
            EmailOtpRecord.is_consumed == False
        )
        .all()
    )
    for old_otp in unconsumed:
        old_otp.is_consumed = True

    # 3. Generate secure random 6-digit OTP & store hash
    plain_otp = generate_otp()
    otp_hash = hash_otp(plain_otp, norm_email)
    expires_at = now + timedelta(minutes=settings.OTP_EXPIRY_MINUTES)

    otp_record = EmailOtpRecord(
        id=str(uuid.uuid4()),
        normalized_email=norm_email,
        otp_hash=otp_hash,
        created_at=now,
        expires_at=expires_at,
        attempts_count=0,
        is_consumed=False
    )
    db.add(otp_record)
    db.commit()

    # 4. Dispatch verification email via Google SMTP (or mock mailbox in test mode)
    email_sent = send_otp_email(norm_email, plain_otp)
    if not email_sent:
        # Still succeed to prevent email enumeration or transient SMTP failure disruption
        pass

    # 5. Check if user already exists with verified account
    existing_user = db.query(UserRecord).filter(
        UserRecord.normalized_email == norm_email,
        UserRecord.email_verified == True
    ).first()
    is_existing = existing_user is not None

    return RequestOtpResponseSchema(
        message="Verification code sent to your email address.",
        email=norm_email,
        expires_in_minutes=settings.OTP_EXPIRY_MINUTES,
        is_existing_user=is_existing
    )

@router.post("/verify-otp", response_model=AuthResponseSchema, status_code=status.HTTP_200_OK)
def verify_otp(
    req: VerifyOtpRequestSchema,
    request: Request,
    db: Session = Depends(get_db),
):
    norm_email = normalize_email(req.email)
    now = datetime.now(timezone.utc)
    client_ip = request.client.host if request.client else "unknown"
    if not otp_verify_limiter.is_allowed(f"otp-verify:{client_ip}:{norm_email}"):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many verification attempts. Please try again later.",
        )

    # 1. Fetch the latest unconsumed OTP record
    otp_record = (
        db.query(EmailOtpRecord)
        .filter(
            EmailOtpRecord.normalized_email == norm_email,
            EmailOtpRecord.is_consumed == False
        )
        .order_by(EmailOtpRecord.created_at.desc())
        .first()
    )

    if not otp_record:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification code has expired or is invalid. Please request a new code."
        )

    if otp_record.is_expired():
        otp_record.is_consumed = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification code has expired. Please request a new code."
        )

    if otp_record.locked_until:
        locked_until = (
            otp_record.locked_until
            if otp_record.locked_until.tzinfo
            else otp_record.locked_until.replace(tzinfo=timezone.utc)
        )
        if locked_until > now:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Too many failed verification attempts. Please try again later.",
            )

    if otp_record.attempts_count >= settings.OTP_MAX_ATTEMPTS:
        otp_record.is_consumed = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Too many failed attempts. Please request a new code."
        )

    # 2. Check OTP hash
    otp_record.attempts_count += 1
    is_valid = verify_otp_hash(req.otp, norm_email, otp_record.otp_hash)

    if not is_valid:
        if otp_record.attempts_count >= settings.OTP_MAX_ATTEMPTS:
            otp_record.is_consumed = True
            otp_record.locked_until = now + timedelta(minutes=settings.OTP_LOCKOUT_MINUTES)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Too many failed attempts. Please request a new code."
            )
        db.commit()
        remaining_attempts = settings.OTP_MAX_ATTEMPTS - otp_record.attempts_count
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid verification code. {remaining_attempts} attempt(s) remaining."
        )

    # 3. Successful verification -> Invalidate OTP
    otp_record.is_consumed = True

    # 4. Create or update user account
    user = db.query(UserRecord).filter(UserRecord.normalized_email == norm_email).first()
    if user:
        if req.name and req.name.strip():
            user.name = req.name.strip()
        user.email_verified = True
        user.updated_at = now
    else:
        user_id = f"usr_{uuid.uuid4().hex[:16]}"
        display_name = req.name.strip() if req.name and req.name.strip() else norm_email.split("@")[0].capitalize()
        user = UserRecord(
            user_id=user_id,
            email=req.email.strip(),
            normalized_email=norm_email,
            name=display_name,
            email_verified=True,
            created_at=now,
            updated_at=now
        )
        db.add(user)

    db.commit()
    db.refresh(user)

    # 5. Issue JWT access token
    access_token = create_access_token(user.user_id, user.email)

    return AuthResponseSchema(
        user=format_user_response(user),
        access_token=access_token,
        token_type="Bearer"
    )

@router.get("/me", response_model=UserResponseSchema)
def get_current_user_profile(current_user: UserRecord = Depends(get_current_user)):
    return format_user_response(current_user)

@router.post("/logout")
def logout(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    current_user: Optional[UserRecord] = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    user_label = current_user.email if current_user else "session"
    if auth and auth.credentials and current_user:
        try:
            payload = decode_access_token(auth.credentials)
            jti = payload.get("jti")
            expires_at = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)
            if jti:
                existing = db.query(RevokedTokenRecord).filter(RevokedTokenRecord.jti == jti).first()
                if not existing:
                    db.add(RevokedTokenRecord(
                        jti=jti,
                        user_id=current_user.user_id,
                        expires_at=expires_at,
                    ))
                    db.commit()
        except Exception:
            pass
    return {
        "status": "success",
        "logged_out": True,
        "message": f"Successfully logged out {user_label}."
    }
