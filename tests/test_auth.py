import os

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
