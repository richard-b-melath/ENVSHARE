from datetime import datetime, timezone, timedelta
from typing import List, Optional
from pydantic import BaseModel, Field, ConfigDict, field_validator
from .config import settings

# ----------------- Auth & User Schemas -----------------

class RequestOtpRequestSchema(BaseModel):
    email: str = Field(..., min_length=3, max_length=256, description="User email address")

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, v: str) -> str:
        clean = v.strip().lower()
        if "@" not in clean or "." not in clean.split("@")[-1]:
            raise ValueError("Invalid email format.")
        return clean


class RequestOtpResponseSchema(BaseModel):
    message: str
    email: str
    expires_in_minutes: int
    is_existing_user: bool = False


class UpdateNameRequestSchema(BaseModel):
    name: str = Field(..., min_length=1, max_length=256)


class VerifyOtpRequestSchema(BaseModel):
    email: str = Field(..., min_length=3, max_length=256)
    otp: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")
    name: Optional[str] = Field(None, max_length=256)

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, v: str) -> str:
        clean = v.strip().lower()
        if "@" not in clean or "." not in clean.split("@")[-1]:
            raise ValueError("Invalid email format.")
        return clean


class UserResponseSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_id: str
    email: str
    name: str
    email_verified: bool
    encryption_public_key: Optional[str] = None
    encryption_key_fingerprint: Optional[str] = None
    created_at: str


class AuthResponseSchema(BaseModel):
    user: UserResponseSchema
    access_token: str
    token_type: str = "Bearer"


class RegisterEncryptionKeySchema(BaseModel):
    public_key_pem: str = Field(..., min_length=1)
    fingerprint: Optional[str] = None


class UserSearchItemSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_id: str
    name: str
    email: str
    encryption_public_key: Optional[str] = None
    encryption_key_fingerprint: Optional[str] = None


# ----------------- Transfer Schemas -----------------

class CreateTransferRequestSchema(BaseModel):
    id: str = Field(..., description="Unique transfer UUID")
    recipient_id: str = Field(..., min_length=1, max_length=256)
    ciphertext: str = Field(..., min_length=1, max_length=2097152)
    iv: str = Field(..., min_length=1, max_length=64)
    auth_tag: str = Field(..., min_length=1, max_length=64)
    salt: str = Field(..., min_length=1, max_length=64)
    ephemeral_public_key: Optional[str] = Field(default=None, max_length=4096)
    key_derivation_mode: str = Field(default="ecdh-hkdf-p256", pattern=r"^(ecdh-hkdf-p256|pbkdf2-passphrase|scrypt-passphrase)$")
    transfer_type: str = Field(default="variables", max_length=32)
    variable_count: int = Field(default=0, ge=0, le=100)
    variable_names: List[str] = Field(default_factory=list, max_length=100)
    file_count: int = Field(default=0, ge=0, le=100)
    file_names: List[str] = Field(default_factory=list, max_length=100)
    project_name: Optional[str] = Field(default=None, max_length=256)
    is_one_time: bool = Field(default=True)
    expires_at: datetime = Field(..., description="ISO 8601 expiration timestamp")

    # Optional sender_id parameter (if provided, validated against authenticated user or fallback)
    sender_id: Optional[str] = None

    @field_validator("ciphertext", "iv", "auth_tag", "salt")
    @classmethod
    def validate_hex_fields(cls, v: str) -> str:
        if len(v) % 2 != 0:
            raise ValueError("Cryptographic fields must be hex-encoded")
        if any(ch not in "0123456789abcdefABCDEF" for ch in v):
            raise ValueError("Cryptographic fields must be hex-encoded")
        return v

    @field_validator("variable_names", "file_names")
    @classmethod
    def validate_name_lists(cls, values: List[str]) -> List[str]:
        for value in values:
            if len(value) > 128:
                raise ValueError("Transfer names must not exceed 128 characters")
        return values

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, v: datetime) -> datetime:
        now = datetime.now(timezone.utc)
        exp = v if v.tzinfo else v.replace(tzinfo=timezone.utc)
        if exp <= now:
            raise ValueError("expires_at must be in the future")
        if exp > now + timedelta(seconds=settings.MAX_EXPIRY_SECONDS):
            raise ValueError("expires_at exceeds the maximum allowed transfer duration")
        return exp


class TransferResponseSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    sender_id: str
    recipient_id: str
    status: str
    ciphertext: str
    iv: str
    auth_tag: str
    salt: str
    ephemeral_public_key: Optional[str] = None
    key_derivation_mode: str
    transfer_type: str = "variables"
    variable_count: int = 0
    variable_names: List[str] = Field(default_factory=list)
    file_count: int = 0
    file_names: List[str] = Field(default_factory=list)
    project_name: Optional[str] = None
    is_one_time: bool
    created_at: str
    expires_at: str
    resolved_at: Optional[str] = None


class AcceptTransferRequestSchema(BaseModel):
    recipient_id: Optional[str] = None


class RejectTransferRequestSchema(BaseModel):
    recipient_id: Optional[str] = None
    reason: Optional[str] = None


class RevokeTransferRequestSchema(BaseModel):
    sender_id: Optional[str] = None


# Legacy public key schemas (preserved for backward compatibility)
class RegisterKeyRequestSchema(BaseModel):
    user_id: str = Field(..., min_length=1, max_length=256)
    public_key_pem: str = Field(..., min_length=1)
    fingerprint: Optional[str] = None


class PublicKeyResponseSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_id: str
    public_key_pem: str
    fingerprint: str
    created_at: str
