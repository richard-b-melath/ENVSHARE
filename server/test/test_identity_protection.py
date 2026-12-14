from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database import Base, get_db
from app.models import EmailOtpRecord
from app.security.smtp import get_latest_otp, clear_test_mailbox
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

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
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()

def authenticate_user(client, email: str, name: str):
    req_res = client.post("/auth/request-otp", json={"email": email})
    assert req_res.status_code == 200
    otp = get_latest_otp(email)
    assert otp is not None
    res = client.post("/auth/verify-otp", json={"email": email, "otp": otp, "name": name})
    assert res.status_code == 200
    data = res.json()
    return data["access_token"], data["user"]

def generate_public_key():
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

def test_encryption_key_requires_auth(client):
    # Attempting to register key without JWT
    res = client.put("/users/me/encryption-key", json={
        "public_key_pem": "-----BEGIN PUBLIC KEY-----\nABCDEF\n-----END PUBLIC KEY-----",
        "fingerprint": "SHA256:abcd"
    })
    assert res.status_code == 401

def test_user_can_only_register_own_encryption_key(client):
    alice_token, alice_user = authenticate_user(client, "alice@company.com", "Alice")
    bob_token, bob_user = authenticate_user(client, "bob@company.com", "Bob")

    # Alice registers her public key
    alice_key = generate_public_key()
    res = client.put(
        "/users/me/encryption-key",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={"public_key_pem": alice_key, "fingerprint": "SHA256:alice123"}
    )
    assert res.status_code == 200
    assert res.json()["encryption_public_key"] == alice_key
    assert res.json()["user_id"] == alice_user["user_id"]

    # Bob registers his own public key
    bob_key = generate_public_key()
    res_bob = client.put(
        "/users/me/encryption-key",
        headers={"Authorization": f"Bearer {bob_token}"},
        json={"public_key_pem": bob_key, "fingerprint": "SHA256:bob123"}
    )
    assert res_bob.status_code == 200
    assert res_bob.json()["encryption_public_key"] == bob_key
    assert res_bob.json()["user_id"] == bob_user["user_id"]

    # Verify Alice's key was unaffected
    alice_check = client.get("/auth/me", headers={"Authorization": f"Bearer {alice_token}"})
    assert alice_check.json()["encryption_public_key"] == alice_key

def test_public_key_lookup_by_user_id_and_email(client):
    alice_token, alice_user = authenticate_user(client, "alice@company.com", "Alice")
    alice_key = generate_public_key()

    # Register key for Alice
    reg_res = client.put(
        "/users/me/encryption-key",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={"public_key_pem": alice_key, "fingerprint": "SHA256:alicefp"}
    )
    assert reg_res.status_code == 200

    # 1. Lookup by User ID via /keys/{user_id}
    res_by_id = client.get(f"/keys/{alice_user['user_id']}")
    assert res_by_id.status_code == 200
    assert res_by_id.json()["public_key_pem"] == alice_key
    assert res_by_id.json()["fingerprint"].startswith("SHA256:")

    # 2. Lookup by Email via /keys/{email}
    res_by_email = client.get("/keys/alice@company.com")
    assert res_by_email.status_code == 200
    assert res_by_email.json()["public_key_pem"] == alice_key

    # 3. Lookup by Case-insensitive Email
    res_by_upper_email = client.get("/keys/ALICE@company.com")
    assert res_by_upper_email.status_code == 200
    assert res_by_upper_email.json()["public_key_pem"] == alice_key

    # 4. Lookup non-existent user returns 404
    res_404 = client.get("/keys/nobody@company.com")
    assert res_404.status_code == 404

def test_relogin_preserves_registered_encryption_identity(client, db_session):
    # Initial login & registration
    tok1, user1 = authenticate_user(client, "dev@company.com", "Developer")
    dev_key = generate_public_key()
    client.put(
        "/users/me/encryption-key",
        headers={"Authorization": f"Bearer {tok1}"},
        json={"public_key_pem": dev_key, "fingerprint": "SHA256:devfp"}
    )

    # Fast-forward timestamp of previous OTP to bypass 60s cooldown in test
    for o in db_session.query(EmailOtpRecord).all():
        o.created_at = datetime.now(timezone.utc) - timedelta(seconds=65)
    db_session.commit()

    # Re-login with new OTP
    tok2, user2 = authenticate_user(client, "dev@company.com", "Developer")
    assert user2["user_id"] == user1["user_id"]

    # Check /auth/me returns existing registered key
    me_res = client.get("/auth/me", headers={"Authorization": f"Bearer {tok2}"})
    assert me_res.status_code == 200
    assert me_res.json()["encryption_public_key"] == dev_key

def test_user_search_requires_auth_and_returns_verified_users(client):
    # Unauthenticated search fails
    unauth_search = client.get("/users/search?q=Alice")
    assert unauth_search.status_code == 401

    alice_token, alice_user = authenticate_user(client, "alice@company.com", "Alice Smith")
    bob_token, bob_user = authenticate_user(client, "bob@company.com", "Bob Jones")

    # Alice searches for Bob
    search_res = client.get("/users/search?q=Bob", headers={"Authorization": f"Bearer {alice_token}"})
    assert search_res.status_code == 200
    results = search_res.json()
    assert len(results) >= 1
    assert any(u["user_id"] == bob_user["user_id"] for u in results)

    # Search by email
    email_search = client.get("/users/search?q=bob@company.com", headers={"Authorization": f"Bearer {alice_token}"})
    assert email_search.status_code == 200
    assert len(email_search.json()) == 1
    assert email_search.json()[0]["user_id"] == bob_user["user_id"]

def test_sender_impersonation_prevented(client):
    alice_token, alice_user = authenticate_user(client, "alice@company.com", "Alice")
    bob_token, bob_user = authenticate_user(client, "bob@company.com", "Bob")

    # Alice tries to create transfer claiming sender_id is Bob
    res = client.post(
        "/transfers",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={
            "id": "impersonation-tx-1",
            "sender_id": bob_user["user_id"],
            "recipient_id": "charlie@company.com",
            "ciphertext": "aa",
            "iv": "aa",
            "auth_tag": "aa",
            "salt": "aa",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        }
    )
    assert res.status_code == 403
    assert "Forbidden" in res.json()["detail"]

def test_recipient_authorization_enforced_on_accept_and_reject(client):
    alice_token, alice_user = authenticate_user(client, "alice@company.com", "Alice")
    bob_token, bob_user = authenticate_user(client, "bob@company.com", "Bob")
    charlie_token, charlie_user = authenticate_user(client, "charlie@company.com", "Charlie")

    # Alice sends transfer to Bob
    create_res = client.post(
        "/transfers",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={
            "id": "protected-tx-1",
            "recipient_id": bob_user["user_id"],
            "ciphertext": "aa",
            "iv": "aa",
            "auth_tag": "aa",
            "salt": "aa",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        }
    )
    assert create_res.status_code == 201

    # Charlie attempts to accept Bob's transfer
    charlie_accept = client.post(
        "/transfers/protected-tx-1/accept",
        headers={"Authorization": f"Bearer {charlie_token}"},
        json={}
    )
    assert charlie_accept.status_code == 403

    # Charlie attempts to reject Bob's transfer
    charlie_reject = client.post(
        "/transfers/protected-tx-1/reject",
        headers={"Authorization": f"Bearer {charlie_token}"},
        json={"reason": "Attacker trying to reject"}
    )
    assert charlie_reject.status_code == 403

    # Bob accepts successfully
    bob_accept = client.post(
        "/transfers/protected-tx-1/accept",
        headers={"Authorization": f"Bearer {bob_token}"},
        json={}
    )
    assert bob_accept.status_code == 200
    assert bob_accept.json()["status"] == "accepted"
