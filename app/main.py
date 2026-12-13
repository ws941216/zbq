from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import time
from pathlib import Path

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from pwdlib import PasswordHash

load_dotenv()

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "")
if len(JWT_SECRET_KEY) < 32:
    raise RuntimeError(
        "JWT_SECRET_KEY must be set to a private random value of at least 32 characters. "
        "Copy .env.example to .env and generate a secret."
    )

ACCESS_TOKEN_MINUTES = int(os.getenv("ACCESS_TOKEN_MINUTES", "15"))
REFRESH_TOKEN_DAYS = int(os.getenv("REFRESH_TOKEN_DAYS", "7"))
DATABASE_PATH = os.getenv("DATABASE_PATH", "auth.db")
ALGORITHM = "HS256"

password_hash = PasswordHash.recommended()
bearer_scheme = HTTPBearer(auto_error=False)
app = FastAPI(title="ZBQ Auth API", version="1.0.0")


def connect_db() -> sqlite3.Connection:
    db = sqlite3.connect(DATABASE_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    return db


def initialize_db() -> None:
    Path(DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    with connect_db() as db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS refresh_tokens (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )
            """
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_refresh_user ON refresh_tokens(user_id)"
        )


initialize_db()


class CredentialsIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=128)


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=32, max_length=512)


def normalize_email(email: str) -> str:
    normalized = email.strip().lower()
    if "@" not in normalized or normalized.startswith("@") or normalized.endswith("@"):
        raise HTTPException(status_code=422, detail="A valid email address is required")
    return normalized


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_access_token(user_id: int) -> str:
    now = int(time.time())
    payload = {
        "sub": str(user_id),
        "jti": secrets.token_urlsafe(16),
        "iat": now,
        "exp": now + ACCESS_TOKEN_MINUTES * 60,
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=ALGORITHM)


def issue_refresh_token(db: sqlite3.Connection, user_id: int) -> str:
    token = secrets.token_urlsafe(48)
    now = int(time.time())
    db.execute(
        """
        INSERT INTO refresh_tokens (token_hash, user_id, expires_at, revoked, created_at)
        VALUES (?, ?, ?, 0, ?)
        """,
        (hash_refresh_token(token), user_id, now + REFRESH_TOKEN_DAYS * 86400, now),
    )
    return token


def token_pair(db: sqlite3.Connection, user_id: int) -> dict[str, str | int]:
    return {
        "token_type": "bearer",
        "access_token": issue_access_token(user_id),
        "expires_in": ACCESS_TOKEN_MINUTES * 60,
        "refresh_token": issue_refresh_token(db, user_id),
    }


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, int | str]:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer access token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = jwt.decode(
            credentials.credentials,
            JWT_SECRET_KEY,
            algorithms=[ALGORITHM],
            options={"require": ["sub", "exp", "iat", "jti"]},
        )
        user_id = int(payload["sub"])
    except (jwt.InvalidTokenError, KeyError, TypeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    with connect_db() as db:
        user = db.execute(
            "SELECT id, email, created_at FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    if user is None:
        raise HTTPException(status_code=401, detail="User no longer exists")
    return dict(user)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(data: CredentialsIn) -> dict[str, int | str]:
    email = normalize_email(data.email)
    hashed_password = password_hash.hash(data.password)
    now = int(time.time())
    try:
        with connect_db() as db:
            cursor = db.execute(
                "INSERT INTO users (email, password_hash, created_at) VALUES (?, ?, ?)",
                (email, hashed_password, now),
            )
            user_id = int(cursor.lastrowid)
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    return {"id": user_id, "email": email, "created_at": now}


@app.post("/auth/login")
def login(data: CredentialsIn) -> dict[str, str | int]:
    email = normalize_email(data.email)
    with connect_db() as db:
        user = db.execute(
            "SELECT id, password_hash FROM users WHERE email = ?", (email,)
        ).fetchone()
        if user is None or not password_hash.verify(data.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid email or password")
        return token_pair(db, int(user["id"]))


@app.post("/auth/refresh")
def refresh(data: RefreshIn) -> dict[str, str | int]:
    now = int(time.time())
    old_hash = hash_refresh_token(data.refresh_token)
    with connect_db() as db:
        old = db.execute(
            """
            SELECT user_id, expires_at, revoked
            FROM refresh_tokens WHERE token_hash = ?
            """,
            (old_hash,),
        ).fetchone()
        if old is None or old["revoked"] or old["expires_at"] <= now:
            raise HTTPException(status_code=401, detail="Invalid, expired, or revoked refresh token")

        # Rotate: invalidate the presented token and issue a new one in this transaction.
        db.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?",
            (old_hash,),
        )
        return token_pair(db, int(old["user_id"]))


@app.post("/auth/logout")
def logout(data: RefreshIn) -> dict[str, str]:
    with connect_db() as db:
        db.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?",
            (hash_refresh_token(data.refresh_token),),
        )
    return {"message": "Logged out. Refresh token revoked."}


@app.get("/auth/me")
def me(user: dict[str, int | str] = Depends(get_current_user)) -> dict[str, int | str]:
    return user
