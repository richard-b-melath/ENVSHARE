import json
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from ..database import get_db
from ..models import TransferRecord, UserRecord
from ..schemas import (
    CreateTransferRequestSchema,
    TransferResponseSchema,
    AcceptTransferRequestSchema,
    RejectTransferRequestSchema,
    RevokeTransferRequestSchema
)
from ..security.auth import get_current_user, get_optional_current_user

router = APIRouter(prefix="/transfers", tags=["Transfers"])

def format_iso(dt: datetime) -> str:
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

def format_transfer_response(record: TransferRecord) -> TransferResponseSchema:
    return TransferResponseSchema(
        id=record.id,
        sender_id=record.sender_id,
        recipient_id=record.recipient_id,
        status=record.status,
        ciphertext=record.ciphertext,
        iv=record.iv,
        auth_tag=record.auth_tag,
        salt=record.salt,
        ephemeral_public_key=record.ephemeral_public_key,
        key_derivation_mode=record.key_derivation_mode,
        transfer_type=record.transfer_type or "variables",
        variable_count=record.variable_count,
        variable_names=record.variable_names,
        file_count=record.file_count,
        file_names=record.file_names,
        project_name=record.project_name,
        is_one_time=record.is_one_time,
        created_at=format_iso(record.created_at),
        expires_at=format_iso(record.expires_at),
        resolved_at=format_iso(record.resolved_at) if record.resolved_at else None
    )

def is_user_match(target_identifier: str, user: UserRecord) -> bool:
    """Checks if a target identifier matches user_id or email (case-insensitive) of user."""
    target_clean = target_identifier.strip().lower()
    return (
        target_clean == user.user_id.lower() or
        target_clean == user.normalized_email or
        target_clean == user.email.lower()
    )

@router.post("", response_model=TransferResponseSchema, status_code=status.HTTP_201_CREATED)
def create_transfer(
    req: CreateTransferRequestSchema,
    current_user: Optional[UserRecord] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    existing = db.query(TransferRecord).filter(TransferRecord.id == req.id).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Transfer with ID '{req.id}' already exists."
        )

    # Determine authenticated sender_id
    if current_user:
        # Prevent sender impersonation: authenticated user is strictly the sender
        sender_id = current_user.user_id
        if req.sender_id and not is_user_match(req.sender_id, current_user):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Cannot create transfer on behalf of another user identity."
            )
    else:
        sender_id = req.sender_id or "anonymous"

    now = datetime.now(timezone.utc)
    record = TransferRecord(
        id=req.id,
        sender_id=sender_id,
        recipient_id=req.recipient_id,
        status="pending",
        ciphertext=req.ciphertext,
        iv=req.iv,
        auth_tag=req.auth_tag,
        salt=req.salt,
        ephemeral_public_key=req.ephemeral_public_key,
        key_derivation_mode=req.key_derivation_mode,
        transfer_type=req.transfer_type or "variables",
        variable_count=req.variable_count,
        variable_names_json=json.dumps(req.variable_names or []),
        file_count=req.file_count,
        file_names_json=json.dumps(req.file_names or []),
        project_name=req.project_name,
        is_one_time=req.is_one_time,
        created_at=now,
        expires_at=req.expires_at
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return format_transfer_response(record)

@router.get("/{transfer_id}", response_model=TransferResponseSchema)
def get_transfer(
    transfer_id: str,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    record = db.query(TransferRecord).filter(TransferRecord.id == transfer_id).first()
    if not record:
        raise HTTPException(status_code=404, detail=f"Transfer '{transfer_id}' not found.")

    if record.is_expired() and record.status == "pending":
        record.status = "expired"
        record.resolved_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(record)

    if not (
        is_user_match(record.sender_id, current_user)
        or is_user_match(record.recipient_id, current_user)
    ):
        raise HTTPException(status_code=403, detail="Unauthorized: You cannot access this transfer.")

    if record.status == "consumed":
        raise HTTPException(status_code=410, detail="One-time transfer has already been consumed.")

    if record.status == "expired":
        raise HTTPException(status_code=410, detail="Transfer has expired.")

    if record.is_one_time and record.status == "pending":
        now = datetime.now(timezone.utc)
        from sqlalchemy import update
        consumed = db.execute(
            update(TransferRecord)
            .where(
                TransferRecord.id == transfer_id,
                TransferRecord.status == "pending",
                TransferRecord.is_one_time == True
            )
            .values(status="consumed", resolved_at=now)
        )
        if consumed.rowcount != 1:
            db.rollback()
            raise HTTPException(status_code=410, detail="One-time transfer has already been consumed.")
        db.commit()
        db.refresh(record)

    return format_transfer_response(record)

@router.post("/{transfer_id}/accept", response_model=TransferResponseSchema)
def accept_transfer(
    transfer_id: str,
    req: AcceptTransferRequestSchema,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    record = db.query(TransferRecord).filter(TransferRecord.id == transfer_id).first()
    if not record:
        raise HTTPException(status_code=404, detail=f"Transfer '{transfer_id}' not found.")

    if record.is_expired():
        record.status = "expired"
        record.resolved_at = datetime.now(timezone.utc)
        db.commit()
        raise HTTPException(status_code=410, detail="Transfer has expired and cannot be accepted.")

    if record.status not in ("pending", "consumed"):
        raise HTTPException(
            status_code=400,
            detail=f"Transfer cannot be accepted because current status is '{record.status}'."
        )
    if record.status == "consumed" and not record.is_one_time:
        raise HTTPException(status_code=400, detail="Transfer cannot be accepted.")

    # Validate recipient authorization
    if not is_user_match(record.recipient_id, current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized: You are not the intended recipient of this transfer."
        )

    now = datetime.now(timezone.utc)
    record.status = "accepted"
    record.resolved_at = now

    db.commit()
    db.refresh(record)
    return format_transfer_response(record)

@router.post("/{transfer_id}/reject", response_model=TransferResponseSchema)
def reject_transfer(
    transfer_id: str,
    req: RejectTransferRequestSchema,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    record = db.query(TransferRecord).filter(TransferRecord.id == transfer_id).first()
    if not record:
        raise HTTPException(status_code=404, detail=f"Transfer '{transfer_id}' not found.")

    if record.status != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Transfer cannot be rejected because current status is '{record.status}'."
        )

    # Validate recipient authorization
    if not is_user_match(record.recipient_id, current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized: You are not the intended recipient of this transfer."
        )

    now = datetime.now(timezone.utc)
    record.status = "rejected"
    record.rejection_reason = req.reason
    record.resolved_at = now

    db.commit()
    db.refresh(record)
    return format_transfer_response(record)

@router.post("/{transfer_id}/revoke", response_model=TransferResponseSchema)
def revoke_transfer(
    transfer_id: str,
    req: RevokeTransferRequestSchema,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    record = db.query(TransferRecord).filter(TransferRecord.id == transfer_id).first()
    if not record:
        raise HTTPException(status_code=404, detail=f"Transfer '{transfer_id}' not found.")

    if record.status != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Transfer cannot be revoked because current status is '{record.status}'."
        )

    # Validate sender authorization
    if not is_user_match(record.sender_id, current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized: Only the sender can revoke this transfer."
        )

    now = datetime.now(timezone.utc)
    record.status = "revoked"
    record.resolved_at = now

    db.commit()
    db.refresh(record)
    return format_transfer_response(record)

@router.get("/inbound/{recipient_id}", response_model=List[TransferResponseSchema])
def list_inbound_transfers(
    recipient_id: str,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not is_user_match(recipient_id, current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized: Cannot view inbound transfers for another user."
        )

    # Support querying by user_id or email
    filter_conditions = [
        TransferRecord.recipient_id == current_user.user_id,
        TransferRecord.recipient_id == current_user.email,
        TransferRecord.recipient_id == current_user.normalized_email
    ]

    from sqlalchemy import or_
    records = (
        db.query(TransferRecord)
        .filter(or_(*filter_conditions))
        .order_by(TransferRecord.created_at.desc())
        .all()
    )
    now = datetime.now(timezone.utc)
    updated = False
    for r in records:
        if r.status == "pending" and r.is_expired():
            r.status = "expired"
            r.resolved_at = now
            updated = True
    if updated:
        db.commit()

    return [format_transfer_response(r) for r in records]

@router.get("/outbound/{sender_id}", response_model=List[TransferResponseSchema])
def list_outbound_transfers(
    sender_id: str,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not is_user_match(sender_id, current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized: Cannot view outbound transfers for another user."
        )

    filter_conditions = [
        TransferRecord.sender_id == current_user.user_id,
        TransferRecord.sender_id == current_user.email,
        TransferRecord.sender_id == current_user.normalized_email
    ]

    from sqlalchemy import or_
    records = (
        db.query(TransferRecord)
        .filter(or_(*filter_conditions))
        .order_by(TransferRecord.created_at.desc())
        .all()
    )
    now = datetime.now(timezone.utc)
    updated = False
    for r in records:
        if r.status == "pending" and r.is_expired():
            r.status = "expired"
            r.resolved_at = now
            updated = True
    if updated:
        db.commit()

    return [format_transfer_response(r) for r in records]
