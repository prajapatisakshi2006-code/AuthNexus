import os
import pytest

os.environ["DATABASE_URL"] = "sqlite://"
os.environ["COOKIE_SECURE"] = "false"

from fastapi.testclient import TestClient
from app.db import Base, SessionLocal, engine
from app.main import app
from app.models import User

client = TestClient(app)
PASSWORD = "Crane!Window!92Blue"

def csrf():
    client.get("/api/csrf")
    return {"x-csrf-token": client.cookies.get("authnexus_csrf")}

def setup_function():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    client.cookies.clear()

def test_csrf_blocks_registration_without_token():
    response = client.post("/api/register", json={"email":"person@example.com", "password":PASSWORD})
    assert response.status_code == 403

def test_registration_verification_gate_and_argon2_hash():
    headers = csrf()
    response = client.post("/api/register", headers=headers, json={"email":"person@example.com", "password":PASSWORD})
    assert response.status_code == 201
    db = SessionLocal()
    user = db.query(User).filter_by(email="person@example.com").one()
    assert user.password_hash.startswith("$argon2id$")
    assert user.password_hash != PASSWORD
    db.close()
    login = client.post("/api/login", headers=headers, json={"email":"person@example.com", "password":PASSWORD})
    assert login.status_code == 403
    assert "Verify" in login.json()["detail"]

def test_authenticated_session_dashboard_and_logout():
    db = SessionLocal()
    from app.security import hash_password
    user = User(email="verified@example.com", password_hash=hash_password(PASSWORD), verified=True)
    db.add(user); db.commit(); db.close()
    headers = csrf()
    response = client.post("/api/login", headers=headers, json={"email":"verified@example.com", "password":PASSWORD})
    assert response.status_code == 200
    assert client.cookies.get("authnexus_session")
    dashboard = client.get("/api/dashboard")
    assert dashboard.status_code == 200
    assert dashboard.json()["active_sessions"] == 1
    assert dashboard.json()["score"] == 70
    logout = client.post("/api/logout", headers=csrf(), json={})
    assert logout.status_code == 200
    assert client.get("/api/me").status_code == 401

def test_rate_limit_blocks_repeated_bad_passwords():
    db = SessionLocal()
    from app.security import hash_password
    db.add(User(email="limit@example.com", password_hash=hash_password(PASSWORD), verified=True)); db.commit(); db.close()
    headers = csrf()
    for _ in range(10):
        client.post("/api/login", headers=headers, json={"email":"limit@example.com", "password":"Wrong!Password123"})
    response = client.post("/api/login", headers=headers, json={"email":"limit@example.com", "password":PASSWORD})
    assert response.status_code == 429

def test_admin_route_requires_role():
    db = SessionLocal()
    from app.security import hash_password
    db.add(User(email="regular@example.com", password_hash=hash_password(PASSWORD), verified=True)); db.commit(); db.close()
    headers = csrf()
    assert client.post("/api/login", headers=headers, json={"email":"regular@example.com", "password":PASSWORD}).status_code == 200
    assert client.get("/api/admin/overview").status_code == 403

def test_health_check_queries_database():
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

def test_totp_secret_is_encrypted_at_rest(monkeypatch):
    from cryptography.fernet import Fernet
    from app.security import decrypt_totp_secret, encrypt_totp_secret
    monkeypatch.setenv("TOTP_ENCRYPTION_KEY", Fernet.generate_key().decode())
    secret = "JBSWY3DPEHPK3PXP"
    encrypted = encrypt_totp_secret(secret)
    assert encrypted != secret
    assert decrypt_totp_secret(encrypted) == secret

def test_gmail_gateway_delivery_uses_hmac_signed_https_request(monkeypatch):
    import json
    from app import security
    captured = {}
    class OkResponse:
        status = 200
        def read(self): return b'{"ok":true}'
        def __enter__(self): return self
        def __exit__(self, *_args): return False
    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["payload"] = json.loads(request.data)
        captured["timeout"] = timeout
        return OkResponse()
    monkeypatch.setenv("GMAIL_GATEWAY_URL", "https://script.google.com/macros/s/test-deployment/exec")
    monkeypatch.setenv("GMAIL_GATEWAY_SECRET", "test-only-key")
    monkeypatch.setenv("GMAIL_SENDER_NAME", "AuthNexus Test")
    monkeypatch.setattr(security.urllib.request, "urlopen", fake_urlopen)
    security.send_email("user@example.test", "Verify", "One-time link")
    payload = captured["payload"]
    assert captured["url"] == "https://script.google.com/macros/s/test-deployment/exec"
    assert payload["to"] == "user@example.test"
    assert payload["sender_name"] == "AuthNexus Test"
    assert payload["body"] == "One-time link"
    assert payload["signature"] == security._gmail_gateway_signature(
        "test-only-key", payload["timestamp"], payload["nonce"], payload["to"],
        payload["subject"], payload["body"], payload["sender_name"])
    assert captured["timeout"] == 30

def test_gmail_gateway_delivery_requires_confirmed_gateway_response(monkeypatch):
    from app import security
    class RejectedResponse:
        status = 200
        def read(self): return b'{"ok":false,"error":"delivery_failed"}'
        def __enter__(self): return self
        def __exit__(self, *_args): return False
    monkeypatch.setenv("GMAIL_GATEWAY_URL", "https://script.google.com/macros/s/test-deployment/exec")
    monkeypatch.setenv("GMAIL_GATEWAY_SECRET", "test-only-key")
    monkeypatch.setattr(security.urllib.request, "urlopen", lambda *_args, **_kwargs: RejectedResponse())
    from app.security import EmailDeliveryError
    with pytest.raises(EmailDeliveryError):
        security.send_email("user@example.test", "Verify", "link")

def test_registration_email_link_verifies_and_token_is_single_use(monkeypatch):
    import re
    from app import main
    sent = []
    monkeypatch.setenv("APP_BASE_URL", "https://authnexus.example.test")
    monkeypatch.setattr(main, "send_email", lambda to, subject, body: sent.append((to, subject, body)))
    headers = csrf()
    response = client.post("/api/register", headers=headers, json={"email":"verify@example.com", "password":PASSWORD})
    assert response.status_code == 201
    assert response.json()["email_delivery"] is True
    assert len(sent) == 1
    assert sent[0][0] == "verify@example.com"
    assert "Verify" in sent[0][1]
    link = re.search(r"https://authnexus\.example\.test/#verify=([A-Za-z0-9_-]+)", sent[0][2])
    assert link
    raw_token = link.group(1)
    from app.models import OneTimeToken
    from app.security import digest
    db = SessionLocal()
    row = db.query(OneTimeToken).filter_by(token_hash=digest(raw_token)).one()
    assert row.purpose == "verify"
    assert row.token_hash != raw_token
    db.close()
    verified = client.post("/api/verify-email", headers=csrf(), json={"token":raw_token})
    assert verified.status_code == 200
    assert client.post("/api/verify-email", headers=csrf(), json={"token":raw_token}).status_code == 400

def test_expired_verification_link_is_rejected():
    from datetime import timedelta
    from app.models import OneTimeToken, utcnow
    from app.security import digest, new_token
    raw_token = new_token()
    db = SessionLocal()
    user = User(email="expired@example.com", password_hash="unused", verified=False)
    db.add(user); db.flush()
    db.add(OneTimeToken(user_id=user.id, token_hash=digest(raw_token), purpose="verify", expires_at=utcnow() - timedelta(seconds=1)))
    db.commit(); db.close()
    response = client.post("/api/verify-email", headers=csrf(), json={"token":raw_token})
    assert response.status_code == 400
    assert response.json()["detail"] == "Verification link is invalid or expired"

def test_registration_does_not_leave_token_when_resend_delivery_fails(monkeypatch):
    from app import main
    from app.models import OneTimeToken
    from app.security import EmailDeliveryError
    monkeypatch.setenv("APP_BASE_URL", "https://authnexus.example.test")
    def fail_delivery(*_args): raise EmailDeliveryError("provider unavailable")
    monkeypatch.setattr(main, "send_email", fail_delivery)
    response = client.post("/api/register", headers=csrf(), json={"email":"mail-failure@example.com", "password":PASSWORD})
    assert response.status_code == 201
    assert response.json()["email_delivery"] is False
    db = SessionLocal()
    assert db.query(OneTimeToken).count() == 0
    db.close()

def test_resend_rotates_verification_link(monkeypatch):
    import re
    from app import main
    from app.models import OneTimeToken
    from app.security import digest, new_token
    from app.models import utcnow
    from datetime import timedelta
    sent = []
    monkeypatch.setenv("APP_BASE_URL", "https://authnexus.example.test")
    monkeypatch.setattr(main, "send_email", lambda to, subject, body: sent.append(body))
    old_token = new_token()
    db = SessionLocal()
    user = User(email="resend@example.com", password_hash="unused", verified=False)
    db.add(user); db.flush()
    db.add(OneTimeToken(user_id=user.id, token_hash=digest(old_token), purpose="verify", expires_at=utcnow() + timedelta(minutes=30)))
    db.commit(); db.close()
    response = client.post("/api/resend-verification", headers=csrf(), json={"email":"resend@example.com"})
    assert response.status_code == 200
    assert "will be sent" in response.json()["message"]
    assert len(sent) == 1
    link = re.search(r"#verify=([A-Za-z0-9_-]+)", sent[0])
    assert link and link.group(1) != old_token
    headers = csrf()
    assert client.post("/api/verify-email", headers=headers, json={"token":old_token}).status_code == 400
    assert client.post("/api/verify-email", headers=headers, json={"token":link.group(1)}).status_code == 200

def test_verification_resend_is_rate_limited(monkeypatch):
    from app import main
    from app.security import hash_password
    sent = []
    monkeypatch.setenv("APP_BASE_URL", "https://authnexus.example.test")
    monkeypatch.setattr(main, "send_email", lambda to, subject, body: sent.append(to))
    db = SessionLocal()
    db.add(User(email="limited-resend@example.com", password_hash=hash_password(PASSWORD), verified=False))
    db.commit(); db.close()
    headers = csrf()
    for _ in range(3):
        response = client.post("/api/resend-verification", headers=headers, json={"email":"limited-resend@example.com"})
        assert response.status_code == 200
    assert len(sent) == 3
    limited = client.post("/api/resend-verification", headers=headers, json={"email":"limited-resend@example.com"})
    assert limited.status_code == 200
    assert "send limit" in limited.json()["message"]
    assert len(sent) == 3

def test_email_delivery_requires_google_gateway_configuration(monkeypatch):
    from app.security import EmailDeliveryError, send_email
    monkeypatch.delenv("GMAIL_GATEWAY_URL", raising=False)
    monkeypatch.delenv("GMAIL_GATEWAY_SECRET", raising=False)
    with pytest.raises(EmailDeliveryError):
        send_email("user@example.test", "Verify", "link")
