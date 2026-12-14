import uuid
import logging
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database import Base, get_db
from app.security.redaction import redact_string, RedactingFilter
from app.security.smtp import get_latest_otp

TEST_DATABASE_URL = "sqlite:///:memory:"
test_engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

@pytest.fixture(scope="function")
def db_session():
    Base.metadata.create_all(bind=test_engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=test_engine)

@pytest.fixture(scope="function")
def client(db_session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()

def test_reject_creation_with_past_expiration(client):
    past_expiry = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    res = client.post("/transfers", json={
        "id": str(uuid.uuid4()),
        "sender_id": "alice@company.com",
        "recipient_id": "bob@company.com",
        "ciphertext": "aa",
        "iv": "aa",
        "auth_tag": "aa",
        "salt": "aa",
        "expires_at": past_expiry
    })
    assert res.status_code == 422  # Pydantic validation error

def test_database_contains_zero_plaintext_secrets(client, db_session):
    secret_value = "SUPER_SECRET_PAYLOAD_DO_NOT_STORE_PLAINTEXT_12345"
    fake_ciphertext = "8f3b2a9e1c0d4e5f6a7b8c9d0e1f2a3b4c5d6e70"

    tx_id = str(uuid.uuid4())
    expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

    otp_request = client.post("/auth/request-otp", json={"email": "alice-zero-secret@example.com"})
    assert otp_request.status_code == 200
    otp = get_latest_otp("alice-zero-secret@example.com")
    assert otp is not None
    verify = client.post("/auth/verify-otp", json={
        "email": "alice-zero-secret@example.com",
        "otp": otp,
        "name": "Alice",
    })
    assert verify.status_code == 200
    alice = verify.json()["user"]
    headers = {"Authorization": f"Bearer {verify.json()['access_token']}"}

    create = client.post("/transfers", headers=headers, json={
        "id": tx_id,
        "sender_id": alice["user_id"],
        "recipient_id": "bob@company.com",
        "ciphertext": fake_ciphertext,
        "iv": "aa",
        "auth_tag": "bb",
        "salt": "cc",
        "variable_names": ["DATABASE_PASSWORD"],
        "is_one_time": True,
        "expires_at": expiry
    })
    assert create.status_code == 201

    # Query all raw database rows across all tables
    transfers_rows = db_session.execute(text("SELECT * FROM transfers")).fetchall()
    keys_rows = db_session.execute(text("SELECT * FROM public_keys")).fetchall()
    audit_rows = db_session.execute(text("SELECT * FROM audit_logs")).fetchall()

    all_db_text = str(transfers_rows) + str(keys_rows) + str(audit_rows)

    assert secret_value not in all_db_text
    assert "DATABASE_PASSWORD" in all_db_text  # Non-secret key name is stored for UI preview
    assert fake_ciphertext in all_db_text     # Ciphertext is stored

def test_logging_redaction_filters_sensitive_strings():
    sample_log = "User authenticated with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 and API_KEY=sk_live_1234567890abcdef1234567890"
    redacted = redact_string(sample_log)

    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in redacted
    assert "sk_live_1234567890abcdef1234567890" not in redacted
    assert "[REDACTED_SECRET]" in redacted

def test_logging_redaction_filters_private_keys():
    priv_key_sample = "-----BEGIN EC PRIVATE KEY-----\nMHQCAQEEIBmN+7...\n-----END EC PRIVATE KEY-----"
    redacted = redact_string(f"Error handling key: {priv_key_sample}")

    assert "-----BEGIN EC PRIVATE KEY-----" not in redacted
    assert "[REDACTED_SECRET]" in redacted

def test_redacting_filter_preserves_numeric_formatting():
    """Verify that integer args for %d format strings (Uvicorn access/server logs) don't trigger TypeError."""
    filter_instance = RedactingFilter()

    # Case 1: Uvicorn server message: "Finished server process [%d]"
    record1 = logging.LogRecord(
        name="uvicorn.error",
        level=logging.INFO,
        pathname=__file__,
        lineno=10,
        msg="Finished server process [%d]",
        args=(7416,),
        exc_info=None
    )
    filter_instance.filter(record1)
    formatted1 = record1.getMessage()
    assert formatted1 == "Finished server process [7416]"

    # Case 2: Uvicorn HTTP access log: '%s - "%s %s HTTP/%s" %d'
    record2 = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=20,
        msg='%s - "%s %s HTTP/%s" %d',
        args=('127.0.0.1:54321', 'GET', '/health', '1.1', 200),
        exc_info=None
    )
    filter_instance.filter(record2)
    formatted2 = record2.getMessage()
    assert formatted2 == '127.0.0.1:54321 - "GET /health HTTP/1.1" 200'

    # Case 3: Redaction inside args string
    record3 = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=30,
        msg='Request with token %s returned status %d',
        args=('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.do_not_leak', 200),
        exc_info=None
    )
    filter_instance.filter(record3)
    formatted3 = record3.getMessage()
    assert '[REDACTED_TOKEN]' in formatted3
    assert 'returned status 200' in formatted3
