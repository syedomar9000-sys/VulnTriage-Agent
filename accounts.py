"""Local accounts and revocable browser sessions."""

from collections import deque
from contextlib import closing, contextmanager
from dataclasses import dataclass
from hashlib import scrypt, sha256
from hmac import compare_digest
import json
from pathlib import Path
from secrets import token_bytes, token_urlsafe
import os
import sqlite3
from threading import BoundedSemaphore, Lock
from time import time, monotonic

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator


SESSION_COOKIE = "vulntriage_session"
SESSION_SECONDS = 7 * 24 * 60 * 60
_HASH_WORKERS = BoundedSemaphore(2)


class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=254, repr=False)
    password: str = Field(min_length=1, max_length=128, repr=False)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        email = value.strip().lower()
        name, separator, domain = email.rpartition("@")
        if not name or not separator or "@" in name or "." not in domain.strip(".") or any(char.isspace() for char in email):
            raise ValueError("Enter a valid email address.")
        return email


class Registration(Credentials):
    name: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=15, max_length=128, repr=False)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        name = value.strip()
        if not name or any(not char.isprintable() for char in name):
            raise ValueError("Enter a display name.")
        return name


@dataclass(frozen=True)
class User:
    id: int
    name: str
    email: str


def password_hash(password: str, salt: bytes) -> bytes:
    with _HASH_WORKERS:
        return scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3, maxmem=64 * 1024 * 1024)


def session_hash(token: str) -> bytes:
    return sha256(token.encode()).digest()


class AccountStore:
    def __init__(self, database: Path):
        self.database = database
        self._initialized = False
        self._init_lock = Lock()
        self._dummy_salt = token_bytes(16)

    def _initialize(self) -> None:
        with self._init_lock:
            if self._initialized:
                return
            self.database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.close(os.open(self.database, os.O_CREAT | os.O_WRONLY, 0o600))
            os.chmod(self.database, 0o600)
            with closing(sqlite3.connect(self.database, timeout=5)) as database:
                database.executescript("""
                    CREATE TABLE IF NOT EXISTS accounts (
                        id INTEGER PRIMARY KEY,
                        name TEXT NOT NULL,
                        email TEXT NOT NULL UNIQUE,
                        salt BLOB NOT NULL,
                        password_hash BLOB NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS sessions (
                        token_hash BLOB PRIMARY KEY,
                        account_id INTEGER NOT NULL REFERENCES accounts(id),
                        expires_at INTEGER NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS scan_records (
                        id TEXT PRIMARY KEY,
                        account_id INTEGER NOT NULL REFERENCES accounts(id),
                        title TEXT NOT NULL,
                        generated_at TEXT NOT NULL,
                        payload TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS scan_records_account_date ON scan_records (account_id, generated_at DESC);
                """)
            self._initialized = True

    @contextmanager
    def _connection(self):
        self._initialize()
        with closing(sqlite3.connect(self.database, timeout=5)) as database:
            database.row_factory = sqlite3.Row
            database.execute("PRAGMA foreign_keys = ON")
            with database:
                yield database

    def register(self, registration: Registration) -> User:
        salt = token_bytes(16)
        hashed = password_hash(registration.password, salt)
        with self._connection() as database:
            cursor = database.execute(
                "INSERT INTO accounts (name, email, salt, password_hash) VALUES (?, ?, ?, ?)",
                (registration.name, registration.email, salt, hashed),
            )
        return User(cursor.lastrowid, registration.name, registration.email)

    def authenticate(self, credentials: Credentials) -> User | None:
        with self._connection() as database:
            account = database.execute("SELECT * FROM accounts WHERE email = ?", (credentials.email,)).fetchone()
        hashed = password_hash(credentials.password, account["salt"] if account else self._dummy_salt)
        if account is not None and compare_digest(hashed, account["password_hash"]):
            return User(account["id"], account["name"], account["email"])
        return None

    def start_session(self, user: User, previous: str | None) -> str:
        token = token_urlsafe(32)
        now = int(time())
        with self._connection() as database:
            database.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            if previous:
                database.execute("DELETE FROM sessions WHERE token_hash = ?", (session_hash(previous),))
            database.execute("INSERT INTO sessions VALUES (?, ?, ?)", (session_hash(token), user.id, now + SESSION_SECONDS))
        return token

    def current_user(self, token: str | None) -> User | None:
        if not token:
            return None
        with self._connection() as database:
            row = database.execute(
                """SELECT accounts.id, accounts.name, accounts.email
                   FROM sessions JOIN accounts ON accounts.id = sessions.account_id
                   WHERE sessions.token_hash = ? AND sessions.expires_at > ?""",
                (session_hash(token), int(time())),
            ).fetchone()
        return User(**dict(row)) if row else None

    def end_session(self, token: str | None) -> None:
        if token:
            with self._connection() as database:
                database.execute("DELETE FROM sessions WHERE token_hash = ?", (session_hash(token),))

    def save_scan(self, scan_id: str, account_id: int, title: str, generated_at: str, payload: dict) -> None:
        with self._connection() as database:
            database.execute(
                """INSERT INTO scan_records VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET payload = excluded.payload
                   WHERE scan_records.account_id = excluded.account_id""",
                (scan_id, account_id, title, generated_at, json.dumps(payload)),
            )
            database.execute(
                """DELETE FROM scan_records WHERE id IN (
                       SELECT id FROM scan_records WHERE account_id = ?
                       ORDER BY generated_at DESC, id DESC LIMIT -1 OFFSET 20
                   )""",
                (account_id,),
            )

    def saved_scan(self, scan_id: str, account_id: int) -> dict | None:
        with self._connection() as database:
            row = database.execute(
                "SELECT payload FROM scan_records WHERE id = ? AND account_id = ?", (scan_id, account_id),
            ).fetchone()
        return json.loads(row["payload"]) if row else None

    def scan_history(self, account_id: int) -> list[dict]:
        with self._connection() as database:
            return [dict(row) for row in database.execute(
                "SELECT id, title, generated_at FROM scan_records WHERE account_id = ? ORDER BY generated_at DESC, id DESC",
                (account_id,),
            )]


def register_auth(app: FastAPI, accounts: AccountStore, *, secure_cookie: bool = False) -> None:
    attempts: dict[tuple[str, str], deque[float]] = {}
    lock = Lock()

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, error: RequestValidationError):
        if request.url.path.startswith("/api/auth/"):
            detail = "Enter a valid email and password."
            if request.url.path.endswith("/signup"):
                detail = "Enter a display name, valid email, and a password between 15 and 128 characters."
            return JSONResponse({"detail": detail}, status_code=422)
        return await request_validation_exception_handler(request, error)

    def limit(request: Request, action: str) -> None:
        now = monotonic()
        peer = request.client.host if request.client else ""
        with lock:
            for key, entries in list(attempts.items()):
                if now - entries[-1] > 60:
                    del attempts[key]
            entries = attempts.setdefault((peer, action), deque())
            while entries and now - entries[0] > 60:
                entries.popleft()
            if len(entries) >= (6 if action == "register" else 12):
                raise HTTPException(429, "Too many attempts. Try again in a minute.")
            entries.append(now)

    @app.middleware("http")
    async def protect_browser_requests(request: Request, call_next):
        if request.url.path.startswith("/api/") and request.method not in {"GET", "HEAD", "OPTIONS"}:
            origin = request.headers.get("origin")
            expected = f"{request.url.scheme}://{request.url.netloc}"
            if origin and origin != expected:
                return JSONResponse({"detail": "Use the dashboard from the same site as the API."}, status_code=403)
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def sign_in(user: User, request: Request, response: Response) -> dict:
        token = accounts.start_session(user, request.cookies.get(SESSION_COOKIE))
        response.set_cookie(
            SESSION_COOKIE, token, max_age=SESSION_SECONDS, httponly=True,
            secure=secure_cookie or request.url.scheme == "https", samesite="strict",
        )
        return {"user": user}

    @app.post("/api/auth/signup", status_code=201)
    def signup(registration: Registration, request: Request, response: Response):
        limit(request, "register")
        try:
            user = accounts.register(registration)
        except sqlite3.IntegrityError as error:
            raise HTTPException(409, "An account already uses that email. Sign in instead.") from error
        return sign_in(user, request, response)

    @app.post("/api/auth/login")
    def login(credentials: Credentials, request: Request, response: Response):
        limit(request, "login")
        user = accounts.authenticate(credentials)
        if user is None:
            raise HTTPException(401, "Email or password is incorrect.")
        return sign_in(user, request, response)

    @app.get("/api/auth/me")
    def me(request: Request):
        return {"user": accounts.current_user(request.cookies.get(SESSION_COOKIE))}

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response):
        accounts.end_session(request.cookies.get(SESSION_COOKIE))
        response.delete_cookie(
            SESSION_COOKIE, httponly=True, secure=secure_cookie or request.url.scheme == "https", samesite="strict",
        )
        return {"user": None}
