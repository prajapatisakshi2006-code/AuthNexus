import base64, hashlib, hmac, json, os, re, secrets, time, urllib.error, urllib.request
from datetime import datetime, timedelta, timezone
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
    key_material = os.getenv("TOTP_ENCRYPTION_KEY")
    if not key_material:
        raise RuntimeError("TOTP_ENCRYPTION_KEY is not configured")
    # Derive a Fernet key from a high-entropy deployment secret so Render can
    # generate it without requiring a particular encoded key format.
    key = hashlib.sha256(key_material.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))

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

class EmailDeliveryError(RuntimeError):
    pass

class EmailRateLimitError(EmailDeliveryError):
    pass

def _gmail_gateway_signature(secret: str, timestamp: str, nonce: str, to: str, subject: str, body: str, sender_name: str) -> str:
    content = "\0".join((to, subject, body, sender_name)).encode("utf-8")
    content_hash = hashlib.sha256(content).hexdigest()
    signed = f"{timestamp}\n{nonce}\n{content_hash}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()

def send_email(to: str, subject: str, body: str):
    gateway_url = os.getenv("GMAIL_GATEWAY_URL", "").strip()
    secret = os.getenv("GMAIL_GATEWAY_SECRET", "")
    sender_name = os.getenv("GMAIL_SENDER_NAME", "AuthNexus")
    if not gateway_url or not secret:
        raise EmailDeliveryError("Gmail email delivery is not configured")
    if not gateway_url.startswith("https://script.google.com/") or not gateway_url.endswith("/exec"):
        raise EmailDeliveryError("GMAIL_GATEWAY_URL must be the HTTPS Apps Script /exec URL")
    timestamp = str(int(time.time()))
    nonce = secrets.token_urlsafe(18)
    payload = json.dumps({
        "to": to, "subject": subject, "body": body, "sender_name": sender_name,
        "timestamp": timestamp, "nonce": nonce,
        "signature": _gmail_gateway_signature(secret, timestamp, nonce, to, subject, body, sender_name),
    }).encode("utf-8")
    request = urllib.request.Request(gateway_url, data=payload,
            headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            if response.status < 200 or response.status >= 300:
                raise EmailDeliveryError("Google email gateway rejected the request")
            result = json.loads(response.read().decode("utf-8"))
            if result.get("ok") is not True:
                raise EmailDeliveryError("Google email gateway did not confirm delivery")
    except EmailDeliveryError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise EmailDeliveryError("Google email gateway request failed") from exc
    except (UnicodeDecodeError, json.JSONDecodeError, AttributeError) as exc:
        raise EmailDeliveryError("Google email gateway returned an invalid response") from exc

def now(): return datetime.now(timezone.utc)
def aware(dt): return dt.replace(tzinfo=timezone.utc) if dt and dt.tzinfo is None else dt
def session_seconds(): return int(os.getenv("SESSION_HOURS", "12")) * 3600
