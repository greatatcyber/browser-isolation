"""
Authentication
--------------
Simple token-based auth for the PoC.

- Credentials are stored in users.json as bcrypt-hashed passwords.
- On successful login, a signed session cookie is issued by Flask (via
  itsdangerous).  The cookie contains the username and an expiry time.
- Every HTTP route and the Socket.IO connect handler verify the cookie
  before proceeding.
- Passwords are hashed with bcrypt (cost factor 12).

users.json format:
{
    "alice": {
        "password_hash": "$2b$12$...",
        "created_at": "2026-01-01T00:00:00"
    }
}

Run `python auth.py` directly to manage users (add / delete / list).
"""

import json
import logging
import os
import secrets
import sys
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

import bcrypt
from flask import redirect, request, url_for
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

logger = logging.getLogger(__name__)

USERS_FILE = Path(__file__).parent / "users.json"
SESSION_COOKIE = "iso_session"
SESSION_MAX_AGE = 8 * 3600      # 8 hours
BCRYPT_COST     = 12


# ---------------------------------------------------------------------------
# User store
# ---------------------------------------------------------------------------

def _load_users() -> dict:
    if not USERS_FILE.exists():
        return {}
    with USERS_FILE.open() as f:
        return json.load(f)


def _save_users(users: dict):
    with USERS_FILE.open("w") as f:
        json.dump(users, f, indent=2)
    os.chmod(USERS_FILE, 0o600)


def add_user(username: str, password: str):
    users = _load_users()
    if username in users:
        raise ValueError(f"User '{username}' already exists")
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(BCRYPT_COST)).decode()
    users[username] = {
        "password_hash": hashed,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _save_users(users)
    logger.info(f"User '{username}' created")


def delete_user(username: str):
    users = _load_users()
    if username not in users:
        raise ValueError(f"User '{username}' not found")
    del users[username]
    _save_users(users)
    logger.info(f"User '{username}' deleted")


def list_users() -> list[str]:
    return list(_load_users().keys())


def verify_password(username: str, password: str) -> bool:
    users = _load_users()
    user = users.get(username)
    if not user:
        # Run bcrypt anyway to prevent timing attacks
        bcrypt.checkpw(b"dummy", bcrypt.hashpw(b"dummy", bcrypt.gensalt(4)))
        return False
    return bcrypt.checkpw(password.encode(), user["password_hash"].encode())


# ---------------------------------------------------------------------------
# Token / cookie management
# ---------------------------------------------------------------------------

_serializer: URLSafeTimedSerializer | None = None


def init_auth(app):
    """Call once after Flask app is configured with a SECRET_KEY."""
    global _serializer
    _serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"])


def _make_token(username: str) -> str:
    return _serializer.dumps({"u": username})


def _verify_token(token: str) -> str | None:
    """Return username if token is valid and unexpired, else None."""
    try:
        data = _serializer.loads(token, max_age=SESSION_MAX_AGE)
        return data.get("u")
    except (SignatureExpired, BadSignature, Exception):
        return None


def get_current_user() -> str | None:
    """Read and validate the session cookie from the current request."""
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    return _verify_token(token)


def make_session_cookie(username: str) -> str:
    return _make_token(username)


# ---------------------------------------------------------------------------
# Decorators
# ---------------------------------------------------------------------------

def login_required(f):
    """Redirect unauthenticated HTTP requests to /login."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not get_current_user():
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated


def socketio_login_required(f):
    """Disconnect unauthenticated Socket.IO connections."""
    @wraps(f)
    def decorated(*args, **kwargs):
        # Socket.IO passes HTTP headers in request.environ during handshake
        token = request.cookies.get(SESSION_COOKIE)
        if not token or not _verify_token(token):
            logger.warning(f"Unauthenticated Socket.IO connect from {request.remote_addr} — rejected")
            from flask_socketio import disconnect
            disconnect()
            return
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# CLI user management
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import getpass

    def _usage():
        print("Usage:")
        print("  python auth.py add <username>")
        print("  python auth.py delete <username>")
        print("  python auth.py list")
        sys.exit(1)

    if len(sys.argv) < 2:
        _usage()

    cmd = sys.argv[1]

    if cmd == "add":
        if len(sys.argv) != 3:
            _usage()
        uname = sys.argv[2]
        pw = getpass.getpass(f"Password for '{uname}': ")
        pw2 = getpass.getpass("Confirm password: ")
        if pw != pw2:
            print("Passwords do not match.")
            sys.exit(1)
        if len(pw) < 8:
            print("Password must be at least 8 characters.")
            sys.exit(1)
        try:
            add_user(uname, pw)
            print(f"User '{uname}' added.")
        except ValueError as e:
            print(f"Error: {e}")
            sys.exit(1)

    elif cmd == "delete":
        if len(sys.argv) != 3:
            _usage()
        uname = sys.argv[2]
        try:
            delete_user(uname)
            print(f"User '{uname}' deleted.")
        except ValueError as e:
            print(f"Error: {e}")
            sys.exit(1)

    elif cmd == "list":
        users = list_users()
        if users:
            print("Users:")
            for u in users:
                print(f"  {u}")
        else:
            print("No users configured.")

    else:
        _usage()
