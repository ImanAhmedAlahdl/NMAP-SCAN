import re
import sqlite3
import os
import secrets
import threading
import time
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from pipeline import get_db

MAX_ATTEMPTS = 5       # failed logins before the lock
LOCK_SECONDS = 300     # lock time (5 minutes)
USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")

_fails = {}
_lock = threading.Lock()


def load_secret_key():
    """SECRET_KEY from the environment, otherwise a random key saved in secret.key."""
    key = os.getenv("SECRET_KEY")
    if key:
        return key
    if os.path.exists("secret.key"):
        with open("secret.key") as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open("secret.key", "w") as f:
        f.write(key)
    return key


def init_users():
    with get_db() as conn:
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)")]
        if cols and "is_admin" not in cols:
            conn.execute("DROP TABLE users")   # old test version that had a default admin
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL)""")
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)")]
        if "blocked" not in cols:      # older databases: add the column, nobody is blocked
            conn.execute("ALTER TABLE users ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0")
        conn.commit()


def user_count():
    with get_db() as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def create_user(username, password, is_admin=False):
    if not USERNAME_RE.fullmatch(username or ""):
        raise ValueError("Username must be 3-32 characters: letters, numbers, dot, dash or underscore.")
    if len(password or "") < 8:
        raise ValueError("Password must be at least 8 characters.")
    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?)",
                (username, generate_password_hash(password), 1 if is_admin else 0,
                 datetime.now().isoformat()))
            conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError("This username already exists.")


def delete_user(user_id):
    with get_db() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()


def set_blocked(user_id, blocked):
    """Blocks or unblocks an account. The user and all their scans stay in the database."""
    with get_db() as conn:
        conn.execute("UPDATE users SET blocked = ? WHERE id = ?", (1 if blocked else 0, user_id))
        conn.commit()


def active_admin_count(excluding_id=None):
    with get_db() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM users WHERE is_admin = 1 AND blocked = 0 AND id != ?",
            (excluding_id if excluding_id is not None else -1,)).fetchone()[0]


def list_users():
    with get_db() as conn:
        return conn.execute(
            "SELECT id, username, is_admin, blocked, created_at FROM users ORDER BY id").fetchall()


def get_user(username):
    if not username:
        return None
    with get_db() as conn:
        return conn.execute(
            "SELECT id, username, is_admin, blocked, created_at FROM users WHERE username = ?",
            (username,)).fetchone()


def check_login(username, password):
    """Returns the real username when the login is correct, otherwise None."""
    with get_db() as conn:
        row = conn.execute("SELECT username, password_hash FROM users WHERE username = ?",
                           (username,)).fetchone()
    if row and check_password_hash(row["password_hash"], password):
        return row["username"]
    return None


# ---------- Brute-force protection (in memory) ----------
def _recent(key):
    now = time.time()
    lst = [t for t in _fails.get(key, []) if now - t < LOCK_SECONDS]
    _fails[key] = lst
    return lst


def seconds_locked(key):
    with _lock:
        lst = _recent(key)
        if len(lst) >= MAX_ATTEMPTS:
            return max(1, int(LOCK_SECONDS - (time.time() - lst[-1])))
    return 0


def record_failure(key):
    with _lock:
        _recent(key).append(time.time())


def clear_failures(key):
    with _lock:
        _fails.pop(key, None)