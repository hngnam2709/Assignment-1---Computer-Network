"""Authentication, sessions, cookies and Basic Auth helpers."""

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import threading
import time
from http.cookies import CookieError, SimpleCookie

SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024


def hash_password(password, salt=None):
    """Hash a password with scrypt and a random salt."""
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
        maxmem=SCRYPT_MAXMEM,
    )
    return "scrypt${}${}${}${}${}".format(
        SCRYPT_N, SCRYPT_R, SCRYPT_P, salt.hex(), digest.hex()
    )


def verify_password(password, stored):
    """Return True when ``password`` matches the stored scrypt hash."""
    try:
        algo, n, r, p, salt_hex, digest_hex = stored.split("$")
        if algo != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(bytes.fromhex(digest_hex)),
            maxmem=SCRYPT_MAXMEM,
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def load_users(path):
    """Load a JSON user store, returning an empty dict if unreadable."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_users(path, users):
    """Write the user store as indented JSON."""
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(users, handle, indent=2)


class UserStore:
    """Thread-safe password checker backed by a JSON file."""

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._users = {}
        self.reload()

    def reload(self):
        """Reload users from disk."""
        users = load_users(self.path)
        with self._lock:
            self._users = users

    def authenticate(self, username, password):
        """Return the username when credentials match, else None."""
        with self._lock:
            stored = self._users.get(username)
        if isinstance(stored, dict):
            stored = stored.get("password", "")
        if not stored:
            return None
        return username if verify_password(password, stored) else None


class SessionStore:
    """In-memory sessions with TTL renewal."""

    def __init__(self, ttl=1800, cookie_name="tracker_session"):
        self.ttl = ttl
        self.cookie_name = cookie_name
        self._lock = threading.Lock()
        self._sessions = {}

    def create(self, username, now=None):
        """Create a session token and return it."""
        now = time.time() if now is None else now
        token = secrets.token_urlsafe(16)
        with self._lock:
            self._sessions[token] = {
                "username": username,
                "expires": now + self.ttl,
            }
        return token

    def get(self, token, now=None):
        """Return the username for a live token and renew its TTL."""
        now = time.time() if now is None else now
        with self._lock:
            item = self._sessions.get(token)
            if item is None or item["expires"] < now:
                self._sessions.pop(token, None)
                return None
            item["expires"] = now + self.ttl
            return item["username"]

    def destroy(self, token):
        """Delete a session token."""
        with self._lock:
            self._sessions.pop(token, None)


def parse_cookies(header):
    """Parse a Cookie header into a dict; unknown cookies are kept."""
    if not header:
        return {}
    jar = SimpleCookie()
    try:
        jar.load(header)
    except (CookieError, ValueError):
        return {}
    return {name: morsel.value for name, morsel in jar.items()}


def format_cookie(name, value, max_age, path="/"):
    """Format a Set-Cookie value with the required attributes."""
    return "{}={}; HttpOnly; Path={}; SameSite=Lax; Max-Age={}".format(
        name, value, path, int(max_age)
    )


def parse_basic(header):
    """Parse ``Authorization: Basic`` into (username, password)."""
    if not header or not header.startswith("Basic "):
        return None
    try:
        raw = base64.b64decode(header[6:], validate=True)
        text = raw.decode("utf-8")
        username, password = text.split(":", 1)
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return username, password
