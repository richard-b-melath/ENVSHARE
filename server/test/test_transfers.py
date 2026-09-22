import uuid
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database import Base, get_db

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

def test_health_check(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["zero_knowledge"] is True

def test_public_key_registration_and_lookup(client):
    pub_key_pem = "-----BEGIN PUBLIC KEY-----\nTESTKEYPEM12345\n-----END PUBLIC KEY-----"
    reg_res = client.post("/keys/register", json={
        "user_id": "alice@company.com",
        "public_key_pem": pub_key_pem,
        "fingerprint": "SHA256:11223344"
    })
    assert reg_res.status_code == 200
    assert reg_res.json()["user_id"] == "alice@company.com"

    get_res = client.get("/keys/alice@company.com")
    assert get_res.status_code == 200
    assert get_res.json()["fingerprint"] == "SHA256:11223344"

    not_found = client.get("/keys/nonexistent@company.com")
    assert not_found.status_code == 404

def test_create_and_get_transfer(client):
    tx_id = str(uuid.uuid4())
    expiry = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()

    payload = {
        "id": tx_id,
        "sender_id": "alice@company.com",
        "recipient_id": "bob@company.com",
        "ciphertext": "aabbccddeeff112233",
        "iv": "112233445566",
        "auth_tag": "998877665544",
        "salt": "aabbcc112233",
        "ephemeral_public_key": "PEM-KEY",
        "key_derivation_mode": "ecdh-hkdf-p256",
        "variable_count": 2,
        "variable_names": ["DATABASE_URL", "STRIPE_KEY"],
        "project_name": "backend",
        "is_one_time": True,
        "expires_at": expiry
    }

    create_res = client.post("/transfers", json=payload)
    assert create_res.status_code == 201
    assert create_res.json()["status"] == "pending"
    assert create_res.json()["variable_names"] == ["DATABASE_URL", "STRIPE_KEY"]

    get_res = client.get(f"/transfers/{tx_id}")
    assert get_res.status_code == 200
    assert get_res.json()["id"] == tx_id
    assert get_res.json()["status"] == "pending"

def test_accept_transfer_lifecycle(client):
    tx_id = str(uuid.uuid4())
    expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

    payload = {
        "id": tx_id,
        "sender_id": "alice@company.com",
        "recipient_id": "bob@company.com",
        "ciphertext": "aabbcc1122",
        "iv": "ivhex",
        "auth_tag": "taghex",
        "salt": "salthex",
        "is_one_time": True,
        "expires_at": expiry
    }
    client.post("/transfers", json=payload)

    # Unauthorized accept by charlie
    unauth = client.post(f"/transfers/{tx_id}/accept", json={"recipient_id": "charlie@company.com"})
    assert unauth.status_code == 403

    # Authorized accept by bob
    accept_res = client.post(f"/transfers/{tx_id}/accept", json={"recipient_id": "bob@company.com"})
    assert accept_res.status_code == 200
    assert accept_res.json()["status"] == "accepted"
    assert accept_res.json()["resolved_at"] is not None

    # Duplicate accept attempt fails
    dup_res = client.post(f"/transfers/{tx_id}/accept", json={"recipient_id": "bob@company.com"})
    assert dup_res.status_code == 400

def test_reject_and_revoke_transfer(client):
    # Test reject
    tx_id_1 = str(uuid.uuid4())
    expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    client.post("/transfers", json={
        "id": tx_id_1,
        "sender_id": "alice@company.com",
        "recipient_id": "bob@company.com",
        "ciphertext": "cipher1",
        "iv": "iv1",
        "auth_tag": "tag1",
        "salt": "salt1",
        "expires_at": expiry
    })

    rej_res = client.post(f"/transfers/{tx_id_1}/reject", json={
        "recipient_id": "bob@company.com",
        "reason": "Not requested"
    })
    assert rej_res.status_code == 200
    assert rej_res.json()["status"] == "rejected"

    # Test revoke
    tx_id_2 = str(uuid.uuid4())
    client.post("/transfers", json={
        "id": tx_id_2,
        "sender_id": "alice@company.com",
        "recipient_id": "bob@company.com",
        "ciphertext": "cipher2",
        "iv": "iv2",
        "auth_tag": "tag2",
        "salt": "salt2",
        "expires_at": expiry
    })

    # Unauthorized revoke by bob
    unauth_revoke = client.post(f"/transfers/{tx_id_2}/revoke", json={"sender_id": "bob@company.com"})
    assert unauth_revoke.status_code == 403

    # Authorized revoke by alice
    auth_revoke = client.post(f"/transfers/{tx_id_2}/revoke", json={"sender_id": "alice@company.com"})
    assert auth_revoke.status_code == 200
    assert auth_revoke.json()["status"] == "revoked"

def test_inbound_and_outbound_listings(client):
    expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    client.post("/transfers", json={
        "id": "tx-listing-1",
        "sender_id": "alice@company.com",
        "recipient_id": "bob@company.com",
        "ciphertext": "c1",
        "iv": "iv1",
        "auth_tag": "t1",
        "salt": "s1",
        "expires_at": expiry
    })

    inbound = client.get("/transfers/inbound/bob@company.com")
    assert inbound.status_code == 200
    assert len(inbound.json()) >= 1
    assert inbound.json()[0]["id"] == "tx-listing-1"

    outbound = client.get("/transfers/outbound/alice@company.com")
    assert outbound.status_code == 200
    assert len(outbound.json()) >= 1
    assert outbound.json()[0]["id"] == "tx-listing-1"

def test_format_iso_serialization():
    from app.routes.transfers import format_iso
    dt = datetime(2026, 9, 23, 17, 0, 0, 0, tzinfo=timezone.utc)
    formatted = format_iso(dt)
    assert formatted == "2026-09-23T17:00:00.000000Z"

    dt_naive = datetime(2026, 9, 23, 17, 0, 0, 0)
    formatted_naive = format_iso(dt_naive)
    assert formatted_naive == "2026-09-23T17:00:00.000000Z"

    assert format_iso(None) == ""
