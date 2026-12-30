import io
import os
import secrets
from contextlib import asynccontextmanager
from urllib.parse import urlencode

import httpx
import psycopg
import pyotp
import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Cookie, FastAPI, HTTPException, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
GITHUB_CLIENT_ID = os.environ.get("GITHUB_CLIENT_ID", "")
GITHUB_CLIENT_SECRET = os.environ.get("GITHUB_CLIENT_SECRET", "")
PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://localhost:8000")
hasher = PasswordHasher()


def db():
    return psycopg.connect(DATABASE_URL)


@asynccontextmanager
async def lifespan(app):
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)
        conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT")
        conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN NOT NULL DEFAULT false")
        conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS github_id BIGINT UNIQUE")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TIMESTAMPTZ NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS failed_logins (
                username TEXT NOT NULL,
                at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """)
    yield


app = FastAPI(lifespan=lifespan)


class Credentials(BaseModel):
    username: str
    password: str


class Login(Credentials):
    code: str | None = None


class Code(BaseModel):
    code: str


def current_user(session):
    if session is None:
        raise HTTPException(401, "Not logged in")
    with db() as conn:
        row = conn.execute(
            """
            SELECT users.id, users.username, users.totp_enabled
            FROM sessions JOIN users ON users.id = sessions.user_id
            WHERE sessions.token = %s AND sessions.expires_at > now()
            """,
            (session,),
        ).fetchone()
    if row is None:
        raise HTTPException(401, "Not logged in")
    return row


def start_session(response, user_id):
    token = secrets.token_urlsafe(32)
    with db() as conn:
        conn.execute(
            "INSERT INTO sessions (token, user_id, expires_at) VALUES (%s, %s, now() + interval '8 hours')",
            (token, user_id),
        )
    response.set_cookie("session", token, max_age=8 * 3600, httponly=True, secure=True, samesite="lax")


@app.get("/health")
def health():
    with db() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok", "database": "ok"}


@app.post("/signup", status_code=201)
def signup(creds: Credentials):
    if len(creds.password) < 12:
        raise HTTPException(400, "Password must be at least 12 characters")
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (%s, %s)",
                (creds.username, hasher.hash(creds.password)),
            )
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "Username already taken")
    return {"message": "Account created"}


def failed_login(username, message):
    with db() as conn:
        conn.execute("DELETE FROM failed_logins WHERE at < now() - interval '1 day'")
        conn.execute("INSERT INTO failed_logins (username) VALUES (%s)", (username,))
    raise HTTPException(401, message)


@app.post("/login")
def login(creds: Login, response: Response):
    with db() as conn:
        tries = conn.execute(
            "SELECT count(*) FROM failed_logins WHERE username = %s AND at > now() - interval '15 minutes'",
            (creds.username,),
        ).fetchone()[0]
        row = conn.execute(
            "SELECT id, password_hash, totp_secret, totp_enabled FROM users WHERE username = %s",
            (creds.username,),
        ).fetchone()
    if tries >= 5:
        raise HTTPException(429, "Too many failed logins. Try again in 15 minutes")
    if row is None:
        failed_login(creds.username, "Wrong username or password")
    user_id, password_hash, totp_secret, totp_enabled = row
    try:
        hasher.verify(password_hash, creds.password)
    except VerifyMismatchError:
        failed_login(creds.username, "Wrong username or password")
    if totp_enabled and not (creds.code and pyotp.TOTP(totp_secret).verify(creds.code, valid_window=1)):
        failed_login(creds.username, "Wrong or missing 2FA code")
    with db() as conn:
        conn.execute("DELETE FROM failed_logins WHERE username = %s", (creds.username,))
    start_session(response, user_id)
    return {"message": f"Welcome {creds.username}"}


@app.get("/auth/github")
def github_login():
    if not GITHUB_CLIENT_ID:
        raise HTTPException(503, "GitHub login is not set up")
    state = secrets.token_urlsafe(16)
    response = RedirectResponse(
        "https://github.com/login/oauth/authorize?"
        + urlencode({"client_id": GITHUB_CLIENT_ID, "redirect_uri": f"{PUBLIC_URL}/auth/github/callback", "state": state})
    )
    response.set_cookie("oauth_state", state, max_age=600, httponly=True, secure=True, samesite="lax")
    return response


@app.get("/auth/github/callback")
def github_callback(code: str = "", state: str = "", oauth_state: str | None = Cookie(default=None)):
    if not oauth_state or not secrets.compare_digest(state, oauth_state):
        raise HTTPException(400, "Login link expired or not from this site. Try again")
    token = httpx.post(
        "https://github.com/login/oauth/access_token",
        data={"client_id": GITHUB_CLIENT_ID, "client_secret": GITHUB_CLIENT_SECRET, "code": code},
        headers={"Accept": "application/json"},
    ).json().get("access_token")
    if not token:
        raise HTTPException(400, "GitHub did not accept the login")
    github_user = httpx.get("https://api.github.com/user", headers={"Authorization": f"Bearer {token}"}).json()

    with db() as conn:
        row = conn.execute("SELECT id FROM users WHERE github_id = %s", (github_user["id"],)).fetchone()
        if row is None:
            try:
                row = conn.execute(
                    "INSERT INTO users (username, password_hash, github_id) VALUES (%s, %s, %s) RETURNING id",
                    (f"github-{github_user['login']}", hasher.hash(secrets.token_urlsafe(32)), github_user["id"]),
                ).fetchone()
            except psycopg.errors.UniqueViolation:
                raise HTTPException(409, "Username already taken")

    response = RedirectResponse("/me")
    response.delete_cookie("oauth_state")
    start_session(response, row[0])
    return response


@app.get("/me")
def me(session: str | None = Cookie(default=None)):
    user_id, username, totp_enabled = current_user(session)
    return {"username": username, "2fa": totp_enabled}


@app.post("/logout")
def logout(response: Response, session: str | None = Cookie(default=None)):
    if session:
        with db() as conn:
            conn.execute("DELETE FROM sessions WHERE token = %s", (session,))
    response.delete_cookie("session")
    return {"message": "Logged out"}


@app.post("/2fa/setup")
def setup_2fa(session: str | None = Cookie(default=None)):
    user_id, username, totp_enabled = current_user(session)
    if totp_enabled:
        raise HTTPException(400, "2FA is already on")
    secret = pyotp.random_base32()
    with db() as conn:
        conn.execute("UPDATE users SET totp_secret = %s WHERE id = %s", (secret, user_id))
    link = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="NetWatch")
    image = io.BytesIO()
    qrcode.make(link).save(image)
    return Response(image.getvalue(), media_type="image/png")


@app.post("/2fa/enable")
def enable_2fa(body: Code, session: str | None = Cookie(default=None)):
    user_id, username, totp_enabled = current_user(session)
    with db() as conn:
        secret = conn.execute("SELECT totp_secret FROM users WHERE id = %s", (user_id,)).fetchone()[0]
        if secret is None or not pyotp.TOTP(secret).verify(body.code, valid_window=1):
            raise HTTPException(400, "Wrong code")
        conn.execute("UPDATE users SET totp_enabled = true WHERE id = %s", (user_id,))
    return {"message": "2FA is on"}
