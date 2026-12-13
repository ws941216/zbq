# ZBQ Authentication Starter

A small, runnable authentication API built with **FastAPI + SQLite**. It is intended as a learning/demo project, not a production-ready identity platform.

## Features

- Register and log in with email and password
- Password hashing with Argon2 (never store plaintext passwords)
- Short-lived JWT access tokens
- Opaque refresh tokens stored only as SHA-256 hashes
- Refresh-token rotation (the previous token is revoked on refresh)
- Logout revokes the presented refresh token
- `GET /auth/me` protected by Bearer access token

## Requirements

- Python 3.10+
- pip

## Run locally

```bash
python -m venv .venv
# Windows PowerShell:
.venv\\Scripts\\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

Copy `.env.example` to `.env` and set a random secret of at least 32 characters:

```bash
# Generate a secret with Python:
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Put the generated value in `JWT_SECRET_KEY`. Then start the API:

```bash
uvicorn app.main:app --reload
```

Open the interactive API docs at http://127.0.0.1:8000/docs.

## API overview

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/auth/register` | Create an account |
| POST | `/auth/login` | Verify credentials and issue tokens |
| POST | `/auth/refresh` | Rotate refresh token and issue a new pair |
| POST | `/auth/logout` | Revoke the supplied refresh token |
| GET | `/auth/me` | Return the authenticated user |

### Example

Register:

```bash
curl -X POST http://127.0.0.1:8000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"alice@example.com","password":"correct-horse-battery"}'
```

Login and copy the returned `access_token` and `refresh_token`. Use the access token:

```bash
curl http://127.0.0.1:8000/auth/me \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

Refresh:

```bash
curl -X POST http://127.0.0.1:8000/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token":"YOUR_REFRESH_TOKEN"}'
```

Logout:

```bash
curl -X POST http://127.0.0.1:8000/auth/logout \
  -H "Content-Type: application/json" \
  -d '{"refresh_token":"YOUR_CURRENT_REFRESH_TOKEN"}'
```

## Authentication flow

1. Registration validates the email/password and stores an Argon2 password hash.
2. Login looks up the normalized email and verifies the submitted password against the hash.
3. On success, the API returns a signed JWT access token and a random refresh token. The JWT contains the user ID (`sub`), token ID (`jti`), issue time, and expiry.
4. The refresh token is random opaque data. Only its SHA-256 hash is stored in SQLite.
5. Refresh checks that hash, revokes the old token, and stores a hash of a newly generated token.
6. Logout revokes the presented refresh token. Access JWTs remain valid until their short expiry; use a short access-token lifetime accordingly.

## Security notes

- Never commit `.env`, real secrets, database files, or production credentials.
- Use HTTPS in deployment.
- Set `JWT_SECRET_KEY` to a cryptographically random secret and keep it private.
- Configure rate limiting, email verification, password reset, audit logging, backups, and monitoring before production use.
- For browser apps, consider putting refresh tokens in Secure, HttpOnly, SameSite cookies and add CSRF protections as appropriate.
- This demo does not implement account lockout, email verification, password reset, or access-token revocation.

## Project structure

```
.
├── app/
│   ├── __init__.py
│   └── main.py
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```
