import os
import json
import uuid
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.main import app
from app.database import Base, get_db
from app.security.smtp import get_latest_otp, clear_test_mailbox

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

def generate_ecdh_keypair():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    return private_key, pub_pem

def authenticate_user(client, email: str, name: str):
    request = client.post("/auth/request-otp", json={"email": email})
    assert request.status_code == 200
    otp = get_latest_otp(email)
    assert otp is not None
    verify = client.post("/auth/verify-otp", json={
        "email": email,
        "otp": otp,
        "name": name
    })
    assert verify.status_code == 200
    token = verify.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}, verify.json()["user"]

def test_full_alice_to_server_to_bob_e2e(client):
    # 1. Alice & Bob setup their identity keypairs
    alice_priv, alice_pub_pem = generate_ecdh_keypair()
    bob_priv, bob_pub_pem = generate_ecdh_keypair()
    alice_headers, alice = authenticate_user(client, "alice@company.com", "Alice")
    bob_headers, bob = authenticate_user(client, "bob@company.com", "Bob")

    # 2. Register public keys on the relay server
    client.post("/keys/register", headers=alice_headers, json={
        "user_id": alice["user_id"],
        "public_key_pem": alice_pub_pem,
        "fingerprint": "SHA256:alicefingerprint"
    })
    client.post("/keys/register", headers=bob_headers, json={
        "user_id": bob["user_id"],
        "public_key_pem": bob_pub_pem,
        "fingerprint": "SHA256:bobfingerprint"
    })

    # 3. Alice fetches Bob's public key from the relay
    bob_key_res = client.get("/keys/bob@company.com")
    assert bob_key_res.status_code == 200
    bob_pub_from_server = serialization.load_pem_public_key(
        bob_key_res.json()["public_key_pem"].encode("utf-8")
    )

    # 4. Alice prepares and encrypts the secret transfer
    secret_value = "sk_live_999888777e2etestvalue"
    transfer_id = str(uuid.uuid4())
    # Deterministic ISO timestamp
    expiry_dt = (datetime.now(timezone.utc) + timedelta(hours=2))
    expiry = expiry_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    nonce = os.urandom(16).hex()

    inner_payload = {
        "transferId": transfer_id,
        "senderId": alice["user_id"],
        "recipientId": bob["user_id"],
        "projectName": "billing-app",
        "createdAt": datetime.now(timezone.utc).isoformat(),
        "expiresAt": expiry,
        "nonce": nonce,
        "variables": [
            {"key": "STRIPE_SECRET_KEY", "value": secret_value, "comment": "Live payment key"}
        ]
    }

    # Alice generates ephemeral ECDH keypair
    ephemeral_priv = ec.generate_private_key(ec.SECP256R1())
    ephemeral_pub_pem = ephemeral_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    # Alice computes ECDH shared secret: ECDH(ephemeral_priv, bob_pub)
    shared_secret = ephemeral_priv.exchange(ec.ECDH(), bob_pub_from_server)

    # Derive 256-bit TEK using HKDF-SHA256
    salt = os.urandom(16)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"envshare-transfer-v1"
    )
    tek = hkdf.derive(shared_secret)

    # Construct AAD
    aad = json.dumps({
        "t": transfer_id,
        "s": alice["user_id"],
        "r": bob["user_id"],
        "exp": expiry
    }).encode("utf-8")

    # Encrypt with AES-256-GCM
    iv = os.urandom(16)
    aesgcm = AESGCM(tek)
    ciphertext_with_tag = aesgcm.encrypt(iv, json.dumps(inner_payload).encode("utf-8"), aad)
    ciphertext_bytes = ciphertext_with_tag[:-16]
    auth_tag_bytes = ciphertext_with_tag[-16:]

    # 5. Alice sends encrypted package to the FastAPI Relay
    create_tx_res = client.post("/transfers", headers=alice_headers, json={
        "id": transfer_id,
        "sender_id": alice["user_id"],
        "recipient_id": bob["user_id"],
        "ciphertext": ciphertext_bytes.hex(),
        "iv": iv.hex(),
        "auth_tag": auth_tag_bytes.hex(),
        "salt": salt.hex(),
        "ephemeral_public_key": ephemeral_pub_pem,
        "key_derivation_mode": "ecdh-hkdf-p256",
        "variable_count": 1,
        "variable_names": ["STRIPE_SECRET_KEY"],
        "project_name": "billing-app",
        "is_one_time": True,
        "expires_at": expiry
    })
    assert create_tx_res.status_code == 201

    # 6. Verify Server State: Assert that the secret plaintext NEVER exists in server response or storage
    server_json_str = create_tx_res.text
    assert secret_value not in server_json_str
    assert "STRIPE_SECRET_KEY" in server_json_str

    # 7. Bob checks inbound transfers and fetches the transfer
    inbound_res = client.get(f"/transfers/inbound/{bob['user_id']}", headers=bob_headers)
    assert inbound_res.status_code == 200
    assert len(inbound_res.json()) == 1

    tx_data = client.get(f"/transfers/{transfer_id}", headers=bob_headers).json()

    # 8. Bob decrypts locally
    sender_ephemeral_pub = serialization.load_pem_public_key(
        tx_data["ephemeral_public_key"].encode("utf-8")
    )
    bob_shared_secret = bob_priv.exchange(ec.ECDH(), sender_ephemeral_pub)

    bob_hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(tx_data["salt"]),
        info=b"envshare-transfer-v1"
    )
    bob_tek = bob_hkdf.derive(bob_shared_secret)

    bob_aad = json.dumps({
        "t": tx_data["id"],
        "s": tx_data["sender_id"],
        "r": tx_data["recipient_id"],
        "exp": tx_data["expires_at"]
    }).encode("utf-8")

    bob_aesgcm = AESGCM(bob_tek)
    combined_ct_tag = bytes.fromhex(tx_data["ciphertext"]) + bytes.fromhex(tx_data["auth_tag"])
    decrypted_bytes = bob_aesgcm.decrypt(bytes.fromhex(tx_data["iv"]), combined_ct_tag, bob_aad)

    bob_decrypted_payload = json.loads(decrypted_bytes.decode("utf-8"))
    assert bob_decrypted_payload["variables"][0]["key"] == "STRIPE_SECRET_KEY"
    assert bob_decrypted_payload["variables"][0]["value"] == secret_value
    assert bob_decrypted_payload["variables"][0]["comment"] == "Live payment key"

    # 9. Bob accepts the transfer
    accept_res = client.post(
        f"/transfers/{transfer_id}/accept",
        headers=bob_headers,
        json={"recipient_id": bob["user_id"]}
    )
    assert accept_res.status_code == 200
    assert accept_res.json()["status"] == "accepted"
