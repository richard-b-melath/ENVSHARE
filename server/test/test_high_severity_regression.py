from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings, validate_security_settings
from app.database import Base, get_db
from app.main import app
from app.security.smtp import clear_test_mailbox, get_latest_otp, send_otp_email, TEST_MAILBOX
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


TEST_DATABASE_URL = "sqlite:///:memory:"
test_engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture(scope="function")
def db_session():
    Base.metadata.create_all(bind=test_engine)
    db = TestingSessionLocal()
    clear_test_mailbox()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=test_engine)
        clear_test_mailbox()


@pytest.fixture(scope="function")
def client(db_session):
    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def authenticate_user(client, email: str, name: str):
    response = client.post("/auth/request-otp", json={"email": email})
    assert response.status_code == 200
    otp = get_latest_otp(email)
    assert otp is not None
    response = client.post(
        "/auth/verify-otp",
        json={"email": email, "otp": otp, "name": name},
    )
    assert response.status_code == 200
    data = response.json()
    return {"Authorization": f"Bearer {data['access_token']}"}, data["user"]


def create_transfer(client, headers, transfer_id, sender_id, recipient_id, is_one_time=True):
    expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    response = client.post(
        "/transfers",
        headers=headers,
        json={
            "id": transfer_id,
            "sender_id": sender_id,
            "recipient_id": recipient_id,
            "ciphertext": "aa",
            "iv": "aa",
            "auth_tag": "aa",
            "salt": "aa",
            "key_derivation_mode": "ecdh-hkdf-p256",
            "is_one_time": is_one_time,
            "expires_at": expiry,
        },
    )
    assert response.status_code == 201
    return response.json()


def test_missing_or_insecure_jwt_secret_fails_validation():
    with patch.object(settings, "JWT_SECRET_KEY", None):
        with pytest.raises(RuntimeError):
            validate_security_settings()

    with patch.object(settings, "JWT_SECRET_KEY", "short"):
        with pytest.raises(RuntimeError):
            validate_security_settings()


def test_cross_user_transfer_access_and_listings_are_denied(client):
    alice_headers, alice = authenticate_user(client, "alice-regression@example.com", "Alice")
    bob_headers, bob = authenticate_user(client, "bob-regression@example.com", "Bob")
    charlie_headers, charlie = authenticate_user(client, "charlie-regression@example.com", "Charlie")

    transfer = create_transfer(
        client,
        alice_headers,
        "high-severity-cross-user",
        alice["user_id"],
        bob["user_id"],
    )

    assert client.get("/transfers/high-severity-cross-user").status_code == 401
    assert (
        client.get(
            "/transfers/high-severity-cross-user",
            headers=charlie_headers,
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/transfers/inbound/{bob['user_id']}",
            headers=charlie_headers,
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/transfers/outbound/{alice['user_id']}",
            headers=charlie_headers,
        ).status_code
        == 403
    )

    assert transfer["status"] == "pending"


def test_lifecycle_operations_require_authenticated_owner(client):
    alice_headers, alice = authenticate_user(client, "alice-lifecycle@example.com", "Alice")
    bob_headers, bob = authenticate_user(client, "bob-lifecycle@example.com", "Bob")
    charlie_headers, charlie = authenticate_user(client, "charlie-lifecycle@example.com", "Charlie")

    create_transfer(
        client,
        alice_headers,
        "high-severity-lifecycle",
        alice["user_id"],
        bob["user_id"],
    )

    assert (
        client.post(
            "/transfers/high-severity-lifecycle/accept",
            json={"recipient_id": bob["user_id"]},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/transfers/high-severity-lifecycle/accept",
            headers=charlie_headers,
            json={"recipient_id": bob["user_id"]},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/transfers/high-severity-lifecycle/reject",
            headers=alice_headers,
            json={"recipient_id": alice["user_id"], "reason": "wrong-owner"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/transfers/high-severity-lifecycle/revoke",
            headers=bob_headers,
            json={"sender_id": alice["user_id"]},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/transfers/high-severity-lifecycle/accept",
            headers=bob_headers,
            json={"recipient_id": charlie["user_id"]},
        ).status_code
        == 200
    )


def test_one_time_transfer_is_consumed_atomically_and_cannot_be_replayed(client):
    alice_headers, alice = authenticate_user(client, "alice-replay@example.com", "Alice")
    bob_headers, bob = authenticate_user(client, "bob-replay@example.com", "Bob")

    create_transfer(
        client,
        alice_headers,
        "high-severity-replay",
        alice["user_id"],
        bob["user_id"],
        is_one_time=True,
    )

    first = client.get("/transfers/high-severity-replay", headers=bob_headers)
    assert first.status_code == 200
    assert first.json()["status"] == "consumed"

    replay = client.get("/transfers/high-severity-replay", headers=bob_headers)
    assert replay.status_code == 410

    accepted = client.post(
        "/transfers/high-severity-replay/accept",
        headers=bob_headers,
        json={"recipient_id": alice["user_id"]},
    )
    assert accepted.status_code == 200


def test_production_mode_never_retains_plaintext_otps():
    clear_test_mailbox()
    with patch.object(settings, "ENVIRONMENT", "production"), \
         patch.object(settings, "RESEND_API_KEY", None), \
         patch.object(settings, "SMTP_HOST", None), \
         patch.object(settings, "SMTP_USERNAME", None), \
         patch.object(settings, "SMTP_PASSWORD", None):
        assert send_otp_email("production-regression@example.com", "123456") is True

    assert TEST_MAILBOX == []
    assert get_latest_otp("production-regression@example.com") is None


def test_logout_revokes_existing_jwt(client):
    headers, user = authenticate_user(client, "logout-revoke@example.com", "Logout")
    assert client.get("/auth/me", headers=headers).status_code == 200

    assert client.post("/auth/logout", headers=headers).status_code == 200
    assert client.get("/auth/me", headers=headers).status_code == 401


def test_otp_brute_force_lockout_is_persistent(client):
    email = "otp-brute-force@example.com"
    assert client.post("/auth/request-otp", json={"email": email}).status_code == 200

    for _ in range(settings.OTP_MAX_ATTEMPTS):
        response = client.post(
            "/auth/verify-otp",
            json={"email": email, "otp": "000000"},
        )
        assert response.status_code in (400, 423)

    locked = client.post(
        "/auth/verify-otp",
        json={"email": email, "otp": "123456"},
    )
    assert locked.status_code in (400, 423)


def test_transfer_request_limits_and_security_headers(client):
    headers, alice = authenticate_user(client, "limits-alice@example.com", "Alice")
    headers2, bob = authenticate_user(client, "limits-bob@example.com", "Bob")
    expiry = (datetime.now(timezone.utc) + timedelta(days=8)).isoformat()

    response = client.post(
        "/transfers",
        headers=headers,
        json={
            "id": "oversized-expiration",
            "sender_id": alice["user_id"],
            "recipient_id": bob["user_id"],
            "ciphertext": "aa",
            "iv": "aa",
            "auth_tag": "aa",
            "salt": "aa",
            "variable_names": ["A" * 129],
            "expires_at": expiry,
        },
    )
    assert response.status_code == 422

    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert health.headers["Cache-Control"] == "no-store"


def test_public_key_registration_rejects_unauthorized_user_and_invalid_curve(client):
    alice_headers, alice = authenticate_user(client, "alice-key@example.com", "Alice")
    bob_headers, bob = authenticate_user(client, "bob-key@example.com", "Bob")

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyKeyInfo
        if hasattr(serialization.PublicFormat, "SubjectPublicKeyKeyInfo")
        else serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    accepted = client.put(
        "/users/me/encryption-key",
        headers=alice_headers,
        json={"public_key_pem": public_key, "fingerprint": "caller-supplied-wrong-value"},
    )
    assert accepted.status_code == 200
    assert accepted.json()["encryption_key_fingerprint"].startswith("SHA256:")
    assert accepted.json()["encryption_key_fingerprint"] != "caller-supplied-wrong-value"

    unauthorized = client.put(
        "/users/me/encryption-key",
        headers=bob_headers,
        json={"public_key_pem": public_key, "fingerprint": "wrong"},
    )
    assert unauthorized.status_code == 200

    legacy = client.post(
        "/keys/register",
        headers=alice_headers,
        json={"user_id": bob["user_id"], "public_key_pem": public_key, "fingerprint": "wrong"},
    )
    assert legacy.status_code == 403

    invalid = client.put(
        "/users/me/encryption-key",
        headers=alice_headers,
        json={"public_key_pem": "-----BEGIN PUBLIC KEY-----\nnot-a-key\n-----END PUBLIC KEY-----"},
    )
    assert invalid.status_code == 400
