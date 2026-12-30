import hashlib, os, re, secrets, smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from cryptography.fernet import Fernet, InvalidToken

hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

def hash_password(password: str) -> str:
    return hasher.hash(password)

def verify_password(encoded: str, password: str) -> bool:
    try:
        return hasher.verify(encoded, password)
    except (VerifyMismatchError, VerificationError, ValueError):
        return False

def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()

def _totp_fernet():
    key = os.getenv("TOTP_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("TOTP_ENCRYPTION_KEY is not configured")
    try:
        return Fernet(key.encode())
    except (ValueError, TypeError):
        raise RuntimeError("TOTP_ENCRYPTION_KEY must be a valid Fernet key")

def encrypt_totp_secret(secret: str) -> str:
    return _totp_fernet().encrypt(secret.encode()).decode()

def decrypt_totp_secret(encrypted: str) -> str:
    try:
        return _totp_fernet().decrypt(encrypted.encode()).decode()
    except InvalidToken:
        raise RuntimeError("Stored TOTP secret could not be decrypted")

def new_token() -> str:
    return secrets.token_urlsafe(32)

def password_issues(password: str) -> list[str]:
    issues = []
    if len(password) < 12: issues.append("Use at least 12 characters")
    if len(password) > 128: issues.append("Use no more than 128 characters")
    if not re.search(r"[a-z]", password): issues.append("Add a lowercase letter")
    if not re.search(r"[A-Z]", password): issues.append("Add an uppercase letter")
    if not re.search(r"\d", password): issues.append("Add a number")
    if not re.search(r"[^A-Za-z0-9]", password): issues.append("Add a symbol")
    return issues

def send_email(to: str, subject: str, body: str):
    host = os.getenv("SMTP_HOST")
    if not host:
        raise RuntimeError("Email delivery is not configured. Set SMTP_HOST and SMTP_FROM.")
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, os.getenv("SMTP_FROM", "AuthNexus <no-reply@localhost>"), to
    msg.set_content(body)
    with smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=10) as smtp:
        if os.getenv("SMTP_STARTTLS", "true").lower() == "true": smtp.starttls()
        if os.getenv("SMTP_USER"): smtp.login(os.environ["SMTP_USER"], os.getenv("SMTP_PASSWORD", ""))
        smtp.send_message(msg)

def now(): return datetime.now(timezone.utc)
def aware(dt): return dt.replace(tzinfo=timezone.utc) if dt and dt.tzinfo is None else dt
def session_seconds(): return int(os.getenv("SESSION_HOURS", "12")) * 3600
