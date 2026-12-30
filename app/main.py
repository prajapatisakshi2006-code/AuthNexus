import os, secrets
from datetime import datetime, time, timedelta, timezone
from pathlib import Path
from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parent.parent / ".env")
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session
from sqlalchemy import text
import pyotp
from .db import Base, engine, get_db, SessionLocal
from .models import AuthSession, EmailDeliveryAttempt, LoginAttempt, LoginChallenge, OneTimeToken, SecurityEvent, User, utcnow
from .security import EmailDeliveryError, EmailRateLimitError, aware, decrypt_totp_secret, digest, encrypt_totp_secret, hash_password, new_token, now, password_issues, session_seconds, verify_password, send_email

Base.metadata.create_all(bind=engine)
app = FastAPI(title="AuthNexus", version="1.0.0", docs_url="/api/docs" if os.getenv("APP_ENV") != "production" else None)
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true" if os.getenv("APP_ENV") == "production" else "false").lower() == "true"
SESSION_COOKIE = "authnexus_session"
CSRF_COOKIE = "authnexus_csrf"

class Credentials(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    remember: bool = False
class TokenBody(BaseModel): token: str = Field(min_length=20, max_length=256)
class ResetBody(TokenBody): password: str = Field(min_length=12, max_length=128)
class CodeBody(BaseModel): code: str = Field(min_length=6, max_length=8)
class LoginCodeBody(CodeBody): remember: bool = False
class EmailBody(BaseModel): email: EmailStr

def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"

def device_name(request: Request) -> str:
    ua = request.headers.get("user-agent", "")[:500].lower()
    browser = "Chrome" if "chrome" in ua and "edg" not in ua else "Firefox" if "firefox" in ua else "Safari" if "safari" in ua and "chrome" not in ua else "Edge" if "edg" in ua else "Browser"
    os_name = "Windows" if "windows" in ua else "macOS" if "mac os" in ua or "macintosh" in ua else "Linux" if "linux" in ua else "iOS" if "iphone" in ua else "Android" if "android" in ua else "Device"
    return f"{browser} on {os_name}"

def event(db, user_id, kind, title, detail="", severity="info", ip="unknown"):
    db.add(SecurityEvent(user_id=user_id, kind=kind, title=title, detail=detail[:500], severity=severity, ip_address=ip))

def csrf_check(request: Request):
    cookie, header = request.cookies.get(CSRF_COOKIE), request.headers.get("x-csrf-token")
    if not cookie or not header or not secrets.compare_digest(cookie, header):
        raise HTTPException(403, "CSRF validation failed")
    session_token = request.cookies.get(SESSION_COOKIE)
    if session_token:
        check_db = SessionLocal()
        try:
            auth = check_db.query(AuthSession).filter_by(token_hash=digest(session_token)).first()
            if auth and not secrets.compare_digest(auth.csrf_hash, digest(cookie)):
                raise HTTPException(403, "CSRF validation failed")
        finally:
            check_db.close()

def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    raw = request.cookies.get(SESSION_COOKIE)
    if not raw: raise HTTPException(401, "Sign in required")
    auth = db.query(AuthSession).filter_by(token_hash=digest(raw)).first()
    if not auth or aware(auth.expires_at) <= now():
        if auth: db.delete(auth); db.commit()
        raise HTTPException(401, "Session expired. Please sign in again.")
    auth.last_seen = utcnow(); db.commit()
    return db.get(User, auth.user_id)

def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "admin": raise HTTPException(403, "Administrator access required")
    return user

def issue_session(db: Session, user: User, request: Request, response: Response, remember: bool = False):
    raw, csrf = new_token(), new_token()
    seconds = 30 * 24 * 3600 if remember else session_seconds()
    auth = AuthSession(user_id=user.id, token_hash=digest(raw), csrf_hash=digest(csrf), device=device_name(request), ip_address=client_ip(request), expires_at=utcnow() + timedelta(seconds=seconds))
    db.add(auth); db.commit()
    response.set_cookie(SESSION_COOKIE, raw, httponly=True, secure=COOKIE_SECURE, samesite="lax", max_age=seconds, path="/")
    response.set_cookie(CSRF_COOKIE, csrf, httponly=False, secure=COOKIE_SECURE, samesite="lax", max_age=seconds, path="/")
    return auth

def store_one_time(db, user, purpose, subject, link_path, ip_address):
    cutoff = utcnow() - timedelta(hours=1)
    by_email = db.query(EmailDeliveryAttempt).filter(
        EmailDeliveryAttempt.email == user.email,
        EmailDeliveryAttempt.purpose == purpose,
        EmailDeliveryAttempt.created_at >= cutoff).count()
    by_ip = db.query(EmailDeliveryAttempt).filter(
        EmailDeliveryAttempt.ip_address == ip_address,
        EmailDeliveryAttempt.created_at >= cutoff).count()
    if by_email >= 3 or by_ip >= 10:
        raise EmailRateLimitError("Email delivery rate limit reached")
    attempt = EmailDeliveryAttempt(email=user.email, purpose=purpose, ip_address=ip_address)
    db.add(attempt); db.commit()
    raw = new_token()
    db.query(OneTimeToken).filter_by(user_id=user.id, purpose=purpose).delete()
    db.add(OneTimeToken(user_id=user.id, purpose=purpose, token_hash=digest(raw), expires_at=utcnow() + timedelta(minutes=30)))
    db.commit()
    base = (os.getenv("APP_BASE_URL") or os.getenv("RENDER_EXTERNAL_URL") or "http://localhost:8000").rstrip("/")
    if os.getenv("APP_ENV") == "production" and not base.startswith("https://"):
        db.query(OneTimeToken).filter_by(token_hash=digest(raw)).delete(); db.commit()
        raise EmailDeliveryError("APP_BASE_URL must use HTTPS in production")
    try:
        send_email(user.email, subject, f"Use this secure link within 30 minutes:\n\n{base}/#{link_path}={raw}\n\nIf you did not request this, you can ignore this message.")
    except EmailDeliveryError:
        db.query(OneTimeToken).filter_by(token_hash=digest(raw)).delete(); attempt.delivered = False; db.commit()
        raise
    attempt.delivered = True; db.commit()

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    if request.url.scheme == "https" or os.getenv("APP_ENV") == "production": response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

@app.get("/")
def home(): return FileResponse(STATIC_DIR / "index.html")

@app.get("/healthz")
def healthz(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        return {"status": "ok"}
    except Exception:
        raise HTTPException(503, "Service not ready")

@app.get("/api/csrf")
def get_csrf(request: Request, response: Response):
    value = request.cookies.get(CSRF_COOKIE) or new_token()
    response.set_cookie(CSRF_COOKIE, value, httponly=False, secure=COOKIE_SECURE, samesite="lax", max_age=session_seconds(), path="/")
    return {"ok": True}

@app.post("/api/register", status_code=201)
def register(body: Credentials, request: Request, db: Session = Depends(get_db)):
    csrf_check(request)
    email = str(body.email).lower()
    if password_issues(body.password): raise HTTPException(422, {"message": "Password does not meet the strength requirements", "issues": password_issues(body.password)})
    if db.query(User).filter_by(email=email).first(): raise HTTPException(409, "An account with this email already exists")
    user = User(email=email, password_hash=hash_password(body.password), role="admin" if email == os.getenv("ADMIN_EMAIL", "").lower() and os.getenv("ADMIN_EMAIL") else "user")
    db.add(user); db.flush(); event(db, user.id, "account", "Account created", "Complete email verification to activate sign-in", "info", client_ip(request)); db.commit()
    delivered = True
    try: store_one_time(db, user, "verify", "Verify your AuthNexus email", "verify", client_ip(request))
    except EmailDeliveryError: delivered = False
    message = "Account created. Check your email for a verification link." if delivered else "Account created, but verification email delivery failed. Check the email service settings, then resend the verification email."
    return {"message": message, "email_delivery": delivered}

@app.post("/api/resend-verification")
def resend(body: EmailBody, request: Request, db: Session = Depends(get_db)):
    csrf_check(request)
    email = str(body.email).lower()
    user = db.query(User).filter_by(email=email, verified=False).first()
    if user:
        try: store_one_time(db, user, "verify", "Verify your AuthNexus email", "verify", client_ip(request))
        except EmailDeliveryError: pass
    return {"message": "If the account exists, needs verification, and is within the send limit, a verification email will be sent."}

@app.post("/api/verify-email")
def verify_email(body: TokenBody, request: Request, db: Session = Depends(get_db)):
    csrf_check(request)
    row = db.query(OneTimeToken).filter_by(token_hash=digest(body.token), purpose="verify").first()
    if not row or aware(row.expires_at) <= now(): raise HTTPException(400, "Verification link is invalid or expired")
    user = db.get(User, row.user_id); user.verified = True; db.delete(row); event(db, user.id, "verification", "Email verified", "Your email address is verified", "success", client_ip(request)); db.commit()
    return {"message": "Email verified. You can sign in now."}

@app.post("/api/login")
def login(body: Credentials, request: Request, response: Response, db: Session = Depends(get_db)):
    csrf_check(request)
    email, ip, cutoff = str(body.email).lower(), client_ip(request), utcnow() - timedelta(minutes=15)
    recent = db.query(LoginAttempt).filter(LoginAttempt.created_at >= cutoff, (LoginAttempt.email == email) | (LoginAttempt.ip_address == ip)).count()
    if recent >= 10: raise HTTPException(429, "Too many attempts. Wait 15 minutes and try again.")
    user = db.query(User).filter_by(email=email).first()
    ok = bool(verify_password(user.password_hash if user else DUMMY_PASSWORD_HASH, body.password) and user)
    if not ok:
        db.add(LoginAttempt(email=email, ip_address=ip, succeeded=False))
        event(db, user.id if user else None, "login_failed", "Failed sign-in attempt", f"Attempt from {device_name(request)}", "warning", ip)
        db.commit(); raise HTTPException(401, "Email or password is incorrect")
    if not user.verified:
        db.add(LoginAttempt(email=email, ip_address=ip, succeeded=False)); db.commit()
        raise HTTPException(403, "Verify your email before signing in")
    if user.totp_enabled:
        challenges = db.query(LoginChallenge).filter(LoginChallenge.user_id == user.id, LoginChallenge.expires_at > utcnow()).count()
        if challenges >= 10: raise HTTPException(429, "Too many pending checks. Wait five minutes and try again.")
        challenge = new_token(); db.add(LoginChallenge(user_id=user.id, token_hash=digest(challenge), expires_at=utcnow() + timedelta(minutes=5), remember=body.remember)); db.commit()
        response.set_cookie("authnexus_challenge", challenge, httponly=True, secure=COOKIE_SECURE, samesite="strict", max_age=300, path="/")
        return {"requires_2fa": True, "message": "Enter your authenticator code"}
    db.add(LoginAttempt(email=email, ip_address=ip, succeeded=True))
    previous_ip = db.query(LoginAttempt).filter_by(email=email, succeeded=True).filter(LoginAttempt.ip_address != ip).order_by(LoginAttempt.created_at.desc()).first()
    auth = issue_session(db, user, request, response, body.remember)
    event(db, user.id, "login", "Successful sign-in", f"New session from {auth.device}", "success", ip)
    if previous_ip:
        event(db, user.id, "suspicious_login", "Sign-in from a new network", f"This account previously signed in from a different network. Current device: {auth.device}.", "warning", ip)
    db.commit()
    return {"user": {"email": user.email, "role": user.role}, "message": "Signed in"}

@app.post("/api/login/2fa")
def login_2fa(body: LoginCodeBody, request: Request, response: Response, db: Session = Depends(get_db)):
    csrf_check(request); raw = request.cookies.get("authnexus_challenge")
    row = db.query(LoginChallenge).filter_by(token_hash=digest(raw or "")).first()
    if not row or aware(row.expires_at) <= now(): raise HTTPException(401, "Challenge expired. Sign in again.")
    user = db.get(User, row.user_id)
    ip, cutoff = client_ip(request), utcnow() - timedelta(minutes=15)
    recent = db.query(LoginAttempt).filter(LoginAttempt.created_at >= cutoff, (LoginAttempt.email == user.email) | (LoginAttempt.ip_address == ip)).count()
    if recent >= 10: raise HTTPException(429, "Too many attempts. Wait 15 minutes and try again.")
    if not pyotp.TOTP(decrypt_totp_secret(user.totp_secret)).verify(body.code, valid_window=1):
        db.add(LoginAttempt(email=user.email, ip_address=ip, succeeded=False)); event(db, user.id, "login_failed", "Failed two factor check", "Authenticator code was not accepted", "warning", ip); db.commit()
        raise HTTPException(401, "Invalid authenticator code")
    remember = row.remember or body.remember
    previous_ip = db.query(LoginAttempt).filter_by(email=user.email, succeeded=True).filter(LoginAttempt.ip_address != ip).order_by(LoginAttempt.created_at.desc()).first()
    db.add(LoginAttempt(email=user.email, ip_address=ip, succeeded=True))
    db.delete(row); response.delete_cookie("authnexus_challenge", path="/"); auth = issue_session(db, user, request, response, remember)
    event(db, user.id, "login", "Two factor sign-in successful", f"New session from {auth.device}", "success", client_ip(request)); db.commit()
    if previous_ip:
        event(db, user.id, "suspicious_login", "Sign-in from a new network", f"This account previously signed in from a different network. Current device: {auth.device}.", "warning", ip); db.commit()
    return {"user": {"email": user.email, "role": user.role}, "message": "Signed in"}

@app.post("/api/forgot-password")
def forgot(body: EmailBody, request: Request, db: Session = Depends(get_db)):
    csrf_check(request); user = db.query(User).filter_by(email=str(body.email).lower()).first()
    if user:
        try: store_one_time(db, user, "reset", "Reset your AuthNexus password", "reset", client_ip(request))
        except EmailDeliveryError: pass
    return {"message": "If an account exists for that email, password reset instructions have been sent."}

@app.post("/api/reset-password")
def reset_password(body: ResetBody, request: Request, db: Session = Depends(get_db)):
    csrf_check(request)
    issues = password_issues(body.password)
    if issues: raise HTTPException(422, {"message": "Choose a stronger password", "issues": issues})
    row = db.query(OneTimeToken).filter_by(token_hash=digest(body.token), purpose="reset").first()
    if not row or aware(row.expires_at) <= now(): raise HTTPException(400, "Reset link is invalid or expired")
    user = db.get(User, row.user_id); user.password_hash = hash_password(body.password)
    db.delete(row); db.query(AuthSession).filter_by(user_id=user.id).delete(); event(db, user.id, "password_reset", "Password updated", "All previous sessions were revoked", "warning", client_ip(request)); db.commit()
    return {"message": "Password updated. Sign in with your new password."}

@app.get("/api/me")
def me(user: User = Depends(current_user)):
    return {"email": user.email, "role": user.role, "verified": user.verified, "totp_enabled": user.totp_enabled}

@app.post("/api/logout")
def logout(request: Request, response: Response, user: User = Depends(current_user), db: Session = Depends(get_db)):
    csrf_check(request); raw = request.cookies.get(SESSION_COOKIE)
    auth = db.query(AuthSession).filter_by(token_hash=digest(raw)).first()
    if auth: db.delete(auth)
    event(db, user.id, "logout", "Signed out", "Current session ended", "info", client_ip(request)); db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/"); response.delete_cookie(CSRF_COOKIE, path="/")
    return {"message": "Signed out"}

@app.get("/api/dashboard")
def dashboard(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    db.query(AuthSession).filter(AuthSession.user_id == user.id, AuthSession.expires_at <= utcnow()).delete(synchronize_session=False)
    db.commit()
    sessions = db.query(AuthSession).filter(AuthSession.user_id == user.id, AuthSession.expires_at > utcnow()).order_by(AuthSession.last_seen.desc()).all()
    events = db.query(SecurityEvent).filter_by(user_id=user.id).order_by(SecurityEvent.created_at.desc()).limit(12).all()
    failed = db.query(LoginAttempt).filter_by(email=user.email, succeeded=False).filter(LoginAttempt.created_at >= utcnow() - timedelta(days=7)).count()
    score = 25 + (25 if user.verified else 0) + (30 if user.totp_enabled else 0) + (20 if len(sessions) <= 3 else 10)
    chart = []
    for n in range(6, -1, -1):
        day = (utcnow() - timedelta(days=n)).date()
        start = datetime.combine(day, time.min, tzinfo=timezone.utc); end = start + timedelta(days=1)
        count = db.query(LoginAttempt).filter_by(email=user.email, succeeded=True).filter(LoginAttempt.created_at >= start, LoginAttempt.created_at < end).count()
        chart.append({"day": day.strftime("%a"), "count": count})
    failed_chart = []
    for n in range(6, -1, -1):
        day = (utcnow() - timedelta(days=n)).date()
        start = datetime.combine(day, time.min, tzinfo=timezone.utc); end = start + timedelta(days=1)
        count = db.query(LoginAttempt).filter_by(email=user.email, succeeded=False).filter(LoginAttempt.created_at >= start, LoginAttempt.created_at < end).count()
        failed_chart.append({"day": day.strftime("%a"), "count": count})
    recommendations = []
    if not user.totp_enabled: recommendations.append({"title": "Turn on two factor authentication", "text": "Add a second check to protect your account.", "action": "Enable 2FA", "kind": "totp"})
    if not user.verified: recommendations.append({"title": "Verify your email address", "text": "Verified email helps secure account recovery.", "action": "Resend email", "kind": "verify"})
    if len(sessions) > 3: recommendations.append({"title": "Review active sessions", "text": "Revoke devices you no longer use.", "action": "Review sessions", "kind": "sessions"})
    return {"score": score, "failed_signins_7d": failed, "active_sessions": len(sessions), "totp_enabled": user.totp_enabled, "verified": user.verified,
      "sessions": [{"id": s.id, "device": s.device, "ip": s.ip_address, "created_at": aware(s.created_at).isoformat(), "last_seen": aware(s.last_seen).isoformat(), "current": digest(request.cookies.get(SESSION_COOKIE, "")) == s.token_hash} for s in sessions],
      "events": [{"kind": e.kind, "title": e.title, "detail": e.detail, "severity": e.severity, "created_at": aware(e.created_at).isoformat()} for e in events], "chart": chart, "failed_chart": failed_chart, "recommendations": recommendations}

@app.post("/api/sessions/{session_id}/revoke")
def revoke(session_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    csrf_check(request); row = db.query(AuthSession).filter_by(id=session_id, user_id=user.id).first()
    if not row: raise HTTPException(404, "Session not found")
    current = digest(request.cookies.get(SESSION_COOKIE, "")) == row.token_hash
    db.delete(row); event(db, user.id, "session_revoked", "Session revoked", "A device session was ended", "warning", client_ip(request)); db.commit()
    response = Response(status_code=204)
    if current: response.delete_cookie(SESSION_COOKIE, path="/")
    return response

@app.post("/api/2fa/setup")
def setup_2fa(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    csrf_check(request)
    if user.totp_enabled: raise HTTPException(409, "Two factor authentication is already enabled")
    secret = pyotp.random_base32()
    try: user.totp_secret = encrypt_totp_secret(secret)
    except RuntimeError as exc: raise HTTPException(503, str(exc))
    db.commit()
    return {"secret": secret, "otpauth_url": pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="AuthNexus")}

@app.post("/api/2fa/enable")
def enable_2fa(body: CodeBody, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    csrf_check(request)
    if not user.totp_secret: raise HTTPException(400, "Start two factor setup before confirming a code")
    if not pyotp.TOTP(decrypt_totp_secret(user.totp_secret)).verify(body.code, valid_window=1):
        db.add(LoginAttempt(email=user.email, ip_address=client_ip(request), succeeded=False)); db.commit()
        raise HTTPException(400, "Code did not match. Try the current code from your authenticator.")
    user.totp_enabled = True; event(db, user.id, "2fa_enabled", "Two factor authentication enabled", "Authenticator app protection is active", "success", client_ip(request)); db.commit()
    return {"message": "Two factor authentication enabled"}

@app.post("/api/2fa/disable")
def disable_2fa(body: CodeBody, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    csrf_check(request)
    if not user.totp_enabled or not pyotp.TOTP(decrypt_totp_secret(user.totp_secret)).verify(body.code, valid_window=1):
        db.add(LoginAttempt(email=user.email, ip_address=client_ip(request), succeeded=False)); db.commit()
        raise HTTPException(400, "Invalid authenticator code")
    user.totp_enabled = False; user.totp_secret = None; event(db, user.id, "2fa_disabled", "Two factor authentication disabled", "Authenticator protection was removed", "warning", client_ip(request)); db.commit()
    return {"message": "Two factor authentication disabled"}

@app.get("/api/admin/overview")
def admin_overview(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    since = utcnow() - timedelta(hours=24)
    return {"users": db.query(User).count(), "verified_users": db.query(User).filter_by(verified=True).count(), "sessions": db.query(AuthSession).filter(AuthSession.expires_at > utcnow()).count(),
      "failed_signins_24h": db.query(LoginAttempt).filter_by(succeeded=False).filter(LoginAttempt.created_at >= since).count(),
      "events": [{"title": e.title, "severity": e.severity, "kind": e.kind, "created_at": aware(e.created_at).isoformat(), "email": db.get(User, e.user_id).email if e.user_id and db.get(User, e.user_id) else "Unknown account"} for e in db.query(SecurityEvent).order_by(SecurityEvent.created_at.desc()).limit(20).all()]}

