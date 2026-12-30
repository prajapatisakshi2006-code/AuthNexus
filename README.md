# AuthNexus — Intelligent Secure Login System

AuthNexus is a portfolio-ready authentication security platform built with FastAPI, SQLAlchemy, SQLite/PostgreSQL, Argon2id, and a responsive HTML/CSS/JavaScript client. It uses opaque server-side sessions; it does not issue JWTs for browser login because the browser session is revocable and stored server-side.

## Features

- Registration with Argon2id password hashing and strength checks
- Email verification and single-use password reset links (SHA-256 digests stored in the database)
- TOTP authenticator setup, confirmation, login challenge, and disable flow
- Persistent login throttling, failed-attempt telemetry, and new-network sign-in alerts
- HttpOnly, SameSite session cookies with expiry, CSRF double-submit checks, and session revocation
- Per-account session inventory, login history, actual seven-day activity charts, security score, and recommendations
- Role-gated admin telemetry for user counts, sessions, and security events
- Security headers and CSP; parameterized SQLAlchemy queries and HTML-safe client rendering
- SQLite by default; PostgreSQL through `DATABASE_URL`

## Run locally

Use Python 3.11 or newer.

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload
```

The app is at `http://localhost:8000`; the non-production API reference is at `/api/docs`. Configure a real SMTP service in the process environment before testing email verification or password recovery. `APP_BASE_URL` must match the externally reachable app URL. AuthNexus intentionally does not print verification or reset tokens to logs and responds generically to recovery requests.

Before enabling 2FA locally, replace the `TOTP_ENCRYPTION_KEY` placeholder in `.env` with a generated Fernet key. The example leaves SMTP unset so registration stays fast; verification and reset delivery remain unavailable until SMTP is configured.

For local email delivery, use a development SMTP capture service and point `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, and `SMTP_FROM` at it. The email content contains the one-time link; only a digest is stored in the database.

## Admin bootstrap

Set `ADMIN_EMAIL` before registering the matching address. That account is assigned the `admin` role at creation; all other new accounts receive `user`. In production, restrict registration and provision the initial admin through a controlled deployment workflow. There is no client-controlled role assignment endpoint.

## Production settings

- Set `APP_ENV=production`, `COOKIE_SECURE=true`, a strong SMTP configuration, and an HTTPS `APP_BASE_URL`.
- Set `DATABASE_URL` to a managed PostgreSQL URL for multi-worker deployments. SQLite is suitable for local development and single-process demonstrations.
- Generate a Fernet key for `TOTP_ENCRYPTION_KEY` with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. Authenticator secrets are encrypted before database storage; keep this key in a secret manager and back it up separately from the database.
- Use TLS at the edge, secret-manager backed SMTP credentials, database backups, and restrictive network access.
- The current IP-based signal uses the direct ASGI client address; configure trusted proxy handling at the deployment boundary before placing the app behind a proxy. Do not trust arbitrary `X-Forwarded-For` values.
- The initial schema is created automatically for a clean portfolio demo. Add Alembic migrations before evolving a production database.

## Security notes and scope

The application avoids local storage for credentials and tokens. The browser receives an opaque session cookie marked HttpOnly and SameSite Lax, and state-changing requests use a session-bound CSRF token sent in a custom header. Password reset invalidates existing sessions. Login throttling is database-backed and keyed to account and source address. TOTP secrets are Fernet-encrypted before storage. Encrypt the database and backups at rest as well. Email transport should use TLS.

This is an educational portfolio application, not a substitute for a security review, operational monitoring, managed secrets, database migrations, or a production email delivery pipeline.

## Tests

```powershell
pytest -q
```

The tests cover CSRF rejection, Argon2id storage, email-verification gating, session lifecycle, rate limiting, and role checks.
