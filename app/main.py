import os
from contextlib import asynccontextmanager

import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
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
    yield


app = FastAPI(lifespan=lifespan)


class Credentials(BaseModel):
    username: str
    password: str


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


@app.post("/login")
def login(creds: Credentials):
    with db() as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = %s",
            (creds.username,),
        ).fetchone()
    if row is None:
        raise HTTPException(401, "Wrong username or password")
    try:
        hasher.verify(row[0], creds.password)
    except VerifyMismatchError:
        raise HTTPException(401, "Wrong username or password")
    return {"message": f"Welcome {creds.username}"}
