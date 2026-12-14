import json
from datetime import datetime, timezone
from sqlalchemy import Column, String, Text, Integer, Boolean, DateTime
from .database import Base

class UserRecord(Base):
    __tablename__ = "users"

    user_id = Column(String(64), primary_key=True, index=True)
    email = Column(String(256), nullable=False, index=True)
    normalized_email = Column(String(256), nullable=False, unique=True, index=True)
    name = Column(String(256), nullable=False)
    email_verified = Column(Boolean, default=False, nullable=False)

    # Public Encryption Identity (ECDH P-256)
    encryption_public_key = Column(Text, nullable=True)
    encryption_key_fingerprint = Column(String(128), nullable=True)

    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


class EmailOtpRecord(Base):
    __tablename__ = "email_otps"

    id = Column(String(64), primary_key=True, index=True)
    normalized_email = Column(String(256), nullable=False, index=True)
    otp_hash = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    attempts_count = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime, nullable=True)
    is_consumed = Column(Boolean, default=False, nullable=False)

    def is_expired(self) -> bool:
        now = datetime.now(timezone.utc)
        exp = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=timezone.utc)
        return now > exp


class TransferRecord(Base):
    __tablename__ = "transfers"

    id = Column(String(64), primary_key=True, index=True)
    sender_id = Column(String(256), nullable=False, index=True)
    recipient_id = Column(String(256), nullable=False, index=True)
    status = Column(String(32), default="pending", nullable=False, index=True)

    # Cryptographic payload & headers (ZERO PLAINTEXT SECRETS)
    ciphertext = Column(Text, nullable=False)
    iv = Column(String(64), nullable=False)
    auth_tag = Column(String(64), nullable=False)
    salt = Column(String(64), nullable=False)
    ephemeral_public_key = Column(Text, nullable=True)
    key_derivation_mode = Column(String(64), nullable=False, default="ecdh-hkdf-p256")

    # Non-sensitive metadata headers
    transfer_type = Column(String(32), default="variables", nullable=False)
    variable_count = Column(Integer, nullable=False, default=0)
    variable_names_json = Column(Text, nullable=False, default="[]")
    file_count = Column(Integer, nullable=False, default=0)
    file_names_json = Column(Text, nullable=False, default="[]")
    project_name = Column(String(256), nullable=True)
    is_one_time = Column(Boolean, default=True, nullable=False)

    # Timestamps
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    resolved_at = Column(DateTime, nullable=True)
    rejection_reason = Column(String(512), nullable=True)

    @property
    def variable_names(self):
        try:
            return json.loads(self.variable_names_json)
        except Exception:
            return []

    @variable_names.setter
    def variable_names(self, val):
        self.variable_names_json = json.dumps(val or [])

    @property
    def file_names(self):
        try:
            return json.loads(self.file_names_json)
        except Exception:
            return []

    @file_names.setter
    def file_names(self, val):
        self.file_names_json = json.dumps(val or [])

    def is_expired(self) -> bool:
        now = datetime.now(timezone.utc)
        exp = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=timezone.utc)
        return now > exp


class PublicKeyRecord(Base):
    __tablename__ = "public_keys"

    user_id = Column(String(256), primary_key=True, index=True)
    public_key_pem = Column(Text, nullable=False)
    fingerprint = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


class RevokedTokenRecord(Base):
    __tablename__ = "revoked_tokens"

    jti = Column(String(64), primary_key=True, index=True)
    user_id = Column(String(64), nullable=False, index=True)
    revoked_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = Column(DateTime, nullable=False)


class AuditLogRecord(Base):
    __tablename__ = "audit_logs"

    id = Column(String(64), primary_key=True, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    actor_id = Column(String(256), nullable=False)
    action = Column(String(64), nullable=False)
    resource_id = Column(String(64), nullable=False)
    metadata_json = Column(Text, nullable=True, default="{}")
