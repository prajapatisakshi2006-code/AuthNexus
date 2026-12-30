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

The app is at `http://localhost:8000`; the non-production API reference is at `/api/docs`. Configure `GMAIL_GATEWAY_URL`, `GMAIL_GATEWAY_SECRET`, and `APP_BASE_URL` before testing email verification or password recovery. AuthNexus intentionally does not print verification or reset tokens to logs and responds generically to recovery requests.

Before enabling 2FA locally, replace the `TOTP_ENCRYPTION_KEY` placeholder in `.env` with a random high-entropy secret. The example leaves mail providers unset so registration stays fast; verification and reset delivery remain unavailable until email delivery is configured.

The one-time email link is placed in the URL fragment so web access logs never receive its token; only a digest is stored in the database. Links expire after 30 minutes and are consumed when used.

## Admin bootstrap

Set `ADMIN_EMAIL` before registering the matching address. That account is assigned the `admin` role at creation; all other new accounts receive `user`. In production, restrict registration and provision the initial admin through a controlled deployment workflow. There is no client-controlled role assignment endpoint.

## Production settings

- Set `APP_ENV=production`, `COOKIE_SECURE=true`, the Apps Script gateway URL and shared key, and an HTTPS `APP_BASE_URL`.
- Set `DATABASE_URL` to a managed PostgreSQL URL for multi-worker deployments. SQLite is suitable for local development and single-process demonstrations.
- Set a high-entropy `TOTP_ENCRYPTION_KEY`; Render generates one for the Blueprint. Authenticator secrets are encrypted before database storage; keep this key in a secret manager and back it up separately from the database.
- Use TLS at the edge, secret-manager backed Google Apps Script gateway credentials, database backups, and restrictive network access.
- The current IP-based signal uses the direct ASGI client address; configure trusted proxy handling at the deployment boundary before placing the app behind a proxy. Do not trust arbitrary `X-Forwarded-For` values.
- The initial schema is created automatically for a clean portfolio demo. Add Alembic migrations before evolving a production database.

## Render Free + Neon Free deployment

The root `render.yaml` defines a free Python web service, health check, secure cookies, and generated TOTP encryption key. It deliberately leaves account credentials out of Git. To deploy:

1. Create a free Neon project and copy its **pooled** connection string from the Connect dialog. Use the endpoint with `-pooler` and keep Neon's `sslmode=require` and `channel_binding=require` query parameters. The connection string is a secret.
2. In a personal Google account, create an Apps Script project and replace `Code.gs` with `gmail_gateway/Code.gs`. In Project Settings, enable the `appsscript.json` manifest and use the checked-in manifest. Generate a secret locally with `python -c "import secrets; print(secrets.token_urlsafe(32))"`, then add it as a Script Property named `GMAIL_GATEWAY_SECRET`.
3. Deploy the script as a Web app, choose **Execute as me** and **Who has access: Anyone**, then approve the requested send-mail permission. Copy the deployed `/exec` URL. The gateway checks an HMAC signature, a five-minute timestamp, and replayed nonces before calling `MailApp`; it never logs message contents. Personal Gmail currently has a 100-recipient/day Apps Script limit, subject to change.
4. In Render's Environment settings, set `GMAIL_GATEWAY_URL` to the `/exec` URL and set `GMAIL_GATEWAY_SECRET` to the exact same random value in Render and Apps Script. Set `APP_BASE_URL` to the Render HTTPS URL. Do not paste the secret into Git or chat. Render generates `TOTP_ENCRYPTION_KEY`; keep it stable across deploys and back it up securely because changing it makes stored TOTP secrets unreadable.
5. Deploy and check `/healthz`. Register the `ADMIN_EMAIL` address and verify that the message arrives. Test resend while it is still unverified, then open the newest link. Also test password recovery, TOTP setup, and session revocation. Until this real send is tested, email delivery is not confirmed.

Direct Gmail API OAuth is not used: its `gmail.send` scope is sensitive, and an external OAuth app left in Testing issues refresh tokens that expire after seven days. Apps Script keeps the Gmail authorization with your own Google account, so no OAuth client secret or refresh token goes into Render. Render Free sleeps after 15 minutes without inbound traffic, so its first request after idle can take about a minute. Render Free also has ephemeral filesystem storage; AuthNexus uses Neon for production state and never relies on SQLite there. Google Apps Script quotas can change; this is intended for low-volume portfolio use, not bulk or production marketing email.

## Security notes and scope

The application avoids local storage for credentials and tokens. The browser receives an opaque session cookie marked HttpOnly and SameSite Lax, and state-changing requests use a session-bound CSRF token sent in a custom header. Password reset invalidates existing sessions. Login throttling is database-backed and keyed to account and source address. TOTP secrets are Fernet-encrypted before storage. Encrypt the database and backups at rest as well. Email transport should use TLS.

This is an educational portfolio application, not a substitute for a security review, operational monitoring, managed secrets, database migrations, or a production email delivery pipeline.

## Tests

```powershell
pytest -q
```

The tests cover CSRF rejection, Argon2id storage, email-verification gating, session lifecycle, rate limiting, and role checks.
