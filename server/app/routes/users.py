from datetime import datetime, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import or_
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes

from ..database import get_db
from ..models import UserRecord, PublicKeyRecord
from ..schemas import (
    UserResponseSchema,
    RegisterEncryptionKeySchema,
    UserSearchItemSchema,
    UpdateNameRequestSchema
)
from ..security.auth import get_current_user, normalize_email

router = APIRouter(prefix="/users", tags=["Users"])

def format_iso(dt: datetime) -> str:
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()

def validate_p256_public_key(public_key_pem: str) -> str:
    try:
        key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise ValueError("Not an elliptic-curve public key")
        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("Public key must use NIST P-256")
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid P-256 public key."
        ) from exc

    normalized = public_key_pem.replace("\r\n", "\n").strip()
    digest = hashes.Hash(hashes.SHA256())
    digest.update(normalized.encode("utf-8"))
    hex_digest = digest.finalize().hex()
    return f"SHA256:{hex_digest[:32]}"

@router.get("/search", response_model=List[UserSearchItemSchema])
def search_users(
    q: str = Query(..., min_length=1, max_length=128, description="Search query by name, email, or user ID"),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Search for verified EnvShare users to transfer variables to.
    Requires authentication.
    """
    query_str = q.strip()
    query_norm = normalize_email(query_str)

    filters = [
        UserRecord.name.ilike(f"%{query_str}%"),
        UserRecord.user_id.ilike(f"%{query_str}%")
    ]
    if query_norm:
        filters.append(UserRecord.normalized_email.ilike(f"%{query_norm}%"))
        filters.append(UserRecord.email.ilike(f"%{query_str}%"))

    users = (
        db.query(UserRecord)
        .filter(UserRecord.email_verified == True)
        .filter(or_(*filters))
        .limit(20)
        .all()
    )

    return [
        UserSearchItemSchema(
            user_id=u.user_id,
            name=u.name,
            email=u.email,
            encryption_public_key=u.encryption_public_key,
            encryption_key_fingerprint=u.encryption_key_fingerprint
        )
        for u in users
    ]

@router.put("/me/encryption-key", response_model=UserResponseSchema)
def update_my_encryption_key(
    req: RegisterEncryptionKeySchema,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Securely associates the caller's public encryption key with their authenticated identity.
    Only the authenticated user can register or update their own public key.
    """
    now = datetime.now(timezone.utc)
    fingerprint = validate_p256_public_key(req.public_key_pem)
    current_user.encryption_public_key = req.public_key_pem
    current_user.encryption_key_fingerprint = fingerprint
    current_user.updated_at = now

    # Also keep PublicKeyRecord table in sync for backward compatibility (by user_id and email)
    for lookup_id in [current_user.user_id, current_user.normalized_email]:
        pub_key_rec = db.query(PublicKeyRecord).filter(PublicKeyRecord.user_id == lookup_id).first()
        if pub_key_rec:
            pub_key_rec.public_key_pem = req.public_key_pem
            pub_key_rec.fingerprint = fingerprint
            pub_key_rec.updated_at = now
        else:
            pub_key_rec = PublicKeyRecord(
                user_id=lookup_id,
                public_key_pem=req.public_key_pem,
                fingerprint=fingerprint,
                created_at=now,
                updated_at=now
            )
            db.add(pub_key_rec)

    db.commit()
    db.refresh(current_user)

    return UserResponseSchema(
        user_id=current_user.user_id,
        email=current_user.email,
        name=current_user.name,
        email_verified=current_user.email_verified,
        encryption_public_key=current_user.encryption_public_key,
        encryption_key_fingerprint=current_user.encryption_key_fingerprint,
        created_at=format_iso(current_user.created_at)
    )

@router.put("/me/name", response_model=UserResponseSchema)
def update_my_name(
    req: UpdateNameRequestSchema,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Updates the authenticated user's display name.
    Does NOT change email, userId, or encryption keys.
    """
    clean_name = req.name.strip()
    if not clean_name:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Name cannot be empty.")

    current_user.name = clean_name
    current_user.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(current_user)

    return UserResponseSchema(
        user_id=current_user.user_id,
        email=current_user.email,
        name=current_user.name,
        email_verified=current_user.email_verified,
        encryption_public_key=current_user.encryption_public_key,
        encryption_key_fingerprint=current_user.encryption_key_fingerprint,
        created_at=format_iso(current_user.created_at)
    )

@router.get("/{user_id}", response_model=UserSearchItemSchema)
def get_user_profile(
    user_id: str,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Fetches the public profile and encryption key of a recipient user by user_id or email.
    """
    norm = normalize_email(user_id)
    user = db.query(UserRecord).filter(
        or_(
            UserRecord.user_id == user_id,
            UserRecord.normalized_email == norm,
            UserRecord.email == user_id
        )
    ).first()

    if not user:
        raise HTTPException(status_code=404, detail=f"User '{user_id}' not found.")

    return UserSearchItemSchema(
        user_id=user.user_id,
        name=user.name,
        email=user.email,
        encryption_public_key=user.encryption_public_key,
        encryption_key_fingerprint=user.encryption_key_fingerprint
    )
