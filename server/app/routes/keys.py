from datetime import datetime, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import or_

from ..database import get_db
from ..models import PublicKeyRecord, UserRecord
from ..schemas import RegisterKeyRequestSchema, PublicKeyResponseSchema
from ..security.auth import normalize_email

router = APIRouter(prefix="/keys", tags=["Public Keys"])

def format_iso(dt: datetime) -> str:
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()

@router.post("/register", response_model=PublicKeyResponseSchema, status_code=status.HTTP_200_OK)
def register_public_key(req: RegisterKeyRequestSchema, db: Session = Depends(get_db)):
    """Legacy public key registration endpoint (preserved for backward compatibility)."""
    record = db.query(PublicKeyRecord).filter(PublicKeyRecord.user_id == req.user_id).first()
    now = datetime.now(timezone.utc)
    if record:
        record.public_key_pem = req.public_key_pem
        record.fingerprint = req.fingerprint
        record.updated_at = now
    else:
        record = PublicKeyRecord(
            user_id=req.user_id,
            public_key_pem=req.public_key_pem,
            fingerprint=req.fingerprint,
            created_at=now,
            updated_at=now
        )
        db.add(record)
    db.commit()
    db.refresh(record)

    return PublicKeyResponseSchema(
        user_id=record.user_id,
        public_key_pem=record.public_key_pem,
        fingerprint=record.fingerprint,
        created_at=format_iso(record.created_at)
    )

@router.get("/{user_id}", response_model=PublicKeyResponseSchema)
def get_public_key(user_id: str, db: Session = Depends(get_db)):
    """
    Look up public encryption key for a recipient by user_id or email address.
    Searches verified UserRecords first, falling back to legacy PublicKeyRecord table.
    """
    norm = normalize_email(user_id)

    # 1. Search UserRecord by user_id, normalized_email, or email
    user = db.query(UserRecord).filter(
        or_(
            UserRecord.user_id == user_id,
            UserRecord.normalized_email == norm,
            UserRecord.email == user_id
        )
    ).first()

    if user and user.encryption_public_key:
        return PublicKeyResponseSchema(
            user_id=user.user_id,
            public_key_pem=user.encryption_public_key,
            fingerprint=user.encryption_key_fingerprint or "",
            created_at=format_iso(user.created_at)
        )

    # 2. Fallback to PublicKeyRecord
    record = db.query(PublicKeyRecord).filter(
        or_(
            PublicKeyRecord.user_id == user_id,
            PublicKeyRecord.user_id == norm
        )
    ).first()

    if record:
        return PublicKeyResponseSchema(
            user_id=record.user_id,
            public_key_pem=record.public_key_pem,
            fingerprint=record.fingerprint,
            created_at=format_iso(record.created_at)
        )

    raise HTTPException(status_code=404, detail=f"No public key registered for user '{user_id}'.")

@router.get("", response_model=List[PublicKeyResponseSchema])
def list_public_keys(db: Session = Depends(get_db)):
    records = db.query(PublicKeyRecord).all()
    return [
        PublicKeyResponseSchema(
            user_id=r.user_id,
            public_key_pem=r.public_key_pem,
            fingerprint=r.fingerprint,
            created_at=format_iso(r.created_at)
        )
        for r in records
    ]
