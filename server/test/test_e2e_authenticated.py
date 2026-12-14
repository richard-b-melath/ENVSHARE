import uuid
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database import Base, get_db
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

def signup_and_login(client, email: str, name: str, public_key_pem: str, fingerprint: str):
    # 1. Request OTP
    req_res = client.post("/auth/request-otp", json={"email": email})
    assert req_res.status_code == 200
    otp = get_latest_otp(email)
    assert otp is not None

    # 2. Verify OTP & set Name
    ver_res = client.post("/auth/verify-otp", json={"email": email, "otp": otp, "name": name})
    assert ver_res.status_code == 200
    token = ver_res.json()["access_token"]
    user = ver_res.json()["user"]

    # 3. Register Public Encryption Key
    key_res = client.put(
        "/users/me/encryption-key",
        headers={"Authorization": f"Bearer {token}"},
        json={"public_key_pem": public_key_pem, "fingerprint": fingerprint}
    )
    assert key_res.status_code == 200

    return token, user

def generate_public_key():
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

def test_full_authenticated_e2e_transfer_flow(client):
    alice_pub = generate_public_key()
    bob_pub = generate_public_key()

    # Step 1: Alice signs up / logs in and registers ECDH public key
    alice_token, alice_user = signup_and_login(
        client,
        email="alice@company.com",
        name="Alice Developer",
        public_key_pem=alice_pub,
        fingerprint="SHA256:alicefingerprint123"
    )

    # Step 2: Bob signs up / logs in and registers ECDH public key
    bob_token, bob_user = signup_and_login(
        client,
        email="bob@company.com",
        name="Bob Engineer",
        public_key_pem=bob_pub,
        fingerprint="SHA256:bobfingerprint456"
    )

    # Step 3: Alice searches for Bob to get Bob's public key for encryption
    search_res = client.get(
        "/users/search?q=bob@company.com",
        headers={"Authorization": f"Bearer {alice_token}"}
    )
    assert search_res.status_code == 200
    results = search_res.json()
    assert len(results) == 1
    found_bob = results[0]
    assert found_bob["encryption_public_key"] == bob_pub

    # Step 4: Alice creates an encrypted transfer targeted to Bob
    transfer_id = str(uuid.uuid4())
    expiry = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()

    create_res = client.post(
        "/transfers",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={
            "id": transfer_id,
            "recipient_id": found_bob["user_id"],
            "ciphertext": "0123456789abcdef",
            "iv": "fedcba9876543210",
            "auth_tag": "aabbccddeeff0011",
            "salt": "1122334455667788",
            "ephemeral_public_key": alice_pub,
            "key_derivation_mode": "ecdh-hkdf-p256",
            "variable_count": 3,
            "variable_names": ["DATABASE_URL", "STRIPE_SECRET_KEY", "JWT_SECRET"],
            "project_name": "payments-api",
            "is_one_time": True,
            "expires_at": expiry
        }
    )
    assert create_res.status_code == 201
    created_tx = create_res.json()
    assert created_tx["id"] == transfer_id
    assert created_tx["sender_id"] == alice_user["user_id"]
    assert created_tx["recipient_id"] == bob_user["user_id"]
    assert created_tx["status"] == "pending"

    # Step 5: Bob lists inbound transfers and finds the new transfer from Alice
    inbound_res = client.get(
        f"/transfers/inbound/{bob_user['user_id']}",
        headers={"Authorization": f"Bearer {bob_token}"}
    )
    assert inbound_res.status_code == 200
    inbound_list = inbound_res.json()
    assert len(inbound_list) == 1
    assert inbound_list[0]["id"] == transfer_id
    assert inbound_list[0]["sender_id"] == alice_user["user_id"]
    assert inbound_list[0]["variable_names"] == ["DATABASE_URL", "STRIPE_SECRET_KEY", "JWT_SECRET"]

    # Step 6: Bob accepts the transfer
    accept_res = client.post(
        f"/transfers/{transfer_id}/accept",
        headers={"Authorization": f"Bearer {bob_token}"},
        json={}
    )
    assert accept_res.status_code == 200
    assert accept_res.json()["status"] == "accepted"
    assert accept_res.json()["resolved_at"] is not None

    # Step 7: Alice checks outbound transfers and sees it accepted
    outbound_res = client.get(
        f"/transfers/outbound/{alice_user['user_id']}",
        headers={"Authorization": f"Bearer {alice_token}"}
    )
    assert outbound_res.status_code == 200
    outbound_list = outbound_res.json()
    assert len(outbound_list) == 1
    assert outbound_list[0]["id"] == transfer_id
    assert outbound_list[0]["status"] == "accepted"
