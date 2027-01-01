import subprocess
import uuid

import httpx
import pyotp

BASE = "http://localhost:8000"
PASSWORD = "correct-horse-battery"


def new_user():
    name = f"test-{uuid.uuid4().hex[:8]}"
    r = httpx.post(f"{BASE}/signup", json={"username": name, "password": PASSWORD})
    assert r.status_code == 201
    return name


def login(name, password=PASSWORD, code=None):
    return httpx.post(f"{BASE}/login", json={"username": name, "password": password, "code": code})


def session(response):
    return {"Cookie": f"session={response.cookies['session']}"}


def totp_secret(name):
    out = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "netwatch", "-tA", "-v", f"name={name}"],
        input="SELECT totp_secret FROM users WHERE username = :'name';",
        capture_output=True, text=True, check=True,
    )
    return out.stdout.strip()


def test_health():
    assert httpx.get(f"{BASE}/health").json() == {"status": "ok", "database": "ok"}


def test_short_password_is_rejected():
    r = httpx.post(f"{BASE}/signup", json={"username": "shorty", "password": "short"})
    assert r.status_code == 400


def test_same_username_twice_is_rejected():
    name = new_user()
    r = httpx.post(f"{BASE}/signup", json={"username": name, "password": PASSWORD})
    assert r.status_code == 409


def test_password_is_not_stored():
    name = new_user()
    out = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "netwatch", "-tA", "-v", f"name={name}"],
        input="SELECT password_hash FROM users WHERE username = :'name';",
        capture_output=True, text=True, check=True,
    )
    assert out.stdout.startswith("$argon2id$")
    assert PASSWORD not in out.stdout


def test_wrong_password_is_rejected():
    assert login(new_user(), password="not-the-password").status_code == 401


def test_me_needs_a_session():
    assert httpx.get(f"{BASE}/me").status_code == 401


def test_login_gives_a_working_session():
    name = new_user()
    r = login(name)
    assert r.status_code == 200
    assert httpx.get(f"{BASE}/me", headers=session(r)).json()["username"] == name


def test_cookie_is_httponly_and_secure():
    cookie = login(new_user()).headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=lax" in cookie


def test_logout_ends_the_session():
    headers = session(login(new_user()))
    httpx.post(f"{BASE}/logout", headers=headers)
    assert httpx.get(f"{BASE}/me", headers=headers).status_code == 401


def test_too_many_wrong_passwords_locks_the_account():
    name = new_user()
    for _ in range(5):
        assert login(name, password="not-the-password").status_code == 401
    assert login(name).status_code == 429


def test_2fa():
    name = new_user()
    headers = session(login(name))
    r = httpx.post(f"{BASE}/2fa/setup", headers=headers)
    assert r.headers["content-type"] == "image/png"

    code = pyotp.TOTP(totp_secret(name))
    assert httpx.post(f"{BASE}/2fa/enable", headers=headers, json={"code": "000000"}).status_code == 400
    assert httpx.post(f"{BASE}/2fa/enable", headers=headers, json={"code": code.now()}).status_code == 200

    assert login(name).status_code == 401
    assert login(name, code=code.now()).status_code == 200


def test_github_callback_needs_matching_state():
    r = httpx.get(f"{BASE}/auth/github/callback", params={"code": "x", "state": "made-up"})
    assert r.status_code == 400


def test_verify_sends_strangers_to_the_login_page():
    r = httpx.get(f"{BASE}/verify")
    assert r.status_code == 302
    assert r.headers["location"].endswith("/login")


def test_verify_lets_logged_in_users_through():
    name = new_user()
    r = httpx.get(f"{BASE}/verify", headers=session(login(name)))
    assert r.status_code == 200
    assert r.headers["x-user"] == name


def test_login_page_loads():
    r = httpx.get(f"{BASE}/login")
    assert r.status_code == 200
    assert "<form" in r.text
