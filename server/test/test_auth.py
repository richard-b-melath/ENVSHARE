import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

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

def test_request_otp_success(client):
    res = client.post("/auth/request-otp", json={"email": "richard@example.com"})
    assert res.status_code == 200
    data = res.json()
    assert data["email"] == "richard@example.com"
    otp = get_latest_otp("richard@example.com")
    assert otp is not None
    assert len(otp) == 6
    assert otp.isdigit()

def test_request_otp_invalid_email(client):
    res = client.post("/auth/request-otp", json={"email": "not-an-email"})
    assert res.status_code == 422

def test_request_otp_rate_limiting(client):
    # First request
    res1 = client.post("/auth/request-otp", json={"email": "speedy@example.com"})
    assert res1.status_code == 200

    # Immediate second request should be rate-limited (60s cooldown)
    res2 = client.post("/auth/request-otp", json={"email": "speedy@example.com"})
    assert res2.status_code == 429
    assert "Please wait" in res2.json()["detail"]

def test_verify_otp_flow(client):
    email = "alice@example.com"
    client.post("/auth/request-otp", json={"email": email})
    otp = get_latest_otp(email)
    assert otp is not None

    # Verify with valid OTP and name
    verify_res = client.post("/auth/verify-otp", json={
        "email": email,
        "otp": otp,
        "name": "Alice Wonderland"
    })
    assert verify_res.status_code == 200
    data = verify_res.json()
    assert "access_token" in data
    assert data["token_type"] == "Bearer"
    assert data["user"]["email"] == email
    assert data["user"]["name"] == "Alice Wonderland"
    assert data["user"]["email_verified"] is True
    assert data["user"]["user_id"].startswith("usr_")

    token = data["access_token"]

    # Test /auth/me with token
    me_res = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_res.status_code == 200
    me_data = me_res.json()
    assert me_data["user_id"] == data["user"]["user_id"]
    assert me_data["email"] == email

def test_verify_otp_invalid_and_exhaustion(client):
    email = "bob@example.com"
    client.post("/auth/request-otp", json={"email": email})

    # Wrong OTP attempts
    for _ in range(4):
        res = client.post("/auth/verify-otp", json={"email": email, "otp": "000000"})
        assert res.status_code == 400
        assert "Invalid verification code" in res.json()["detail"]

    # 5th failed attempt exhausts attempts
    res5 = client.post("/auth/verify-otp", json={"email": email, "otp": "000000"})
    assert res5.status_code == 400
    assert "Too many failed attempts" in res5.json()["detail"]

    # Now even the correct OTP should fail because record is consumed
    correct_otp = get_latest_otp(email)
    res_correct = client.post("/auth/verify-otp", json={"email": email, "otp": correct_otp})
    assert res_correct.status_code == 400

def test_unauthorized_endpoints(client):
    me_res = client.get("/auth/me")
    assert me_res.status_code == 401

    invalid_tok_res = client.get("/auth/me", headers={"Authorization": "Bearer invalid.jwt.token"})
    assert invalid_tok_res.status_code == 401

def test_logout(client):
    res = client.post("/auth/logout")
    assert res.status_code == 200
    assert res.json()["logged_out"] is True
