"""Audit log: who did what, when and from where. Stored in the database and in audit.log."""
import logging
from datetime import datetime
from logging.handlers import RotatingFileHandler

from pipeline import get_db

_logger = logging.getLogger("audit")
_logger.setLevel(logging.INFO)
if not _logger.handlers:
    _handler = RotatingFileHandler("audit.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    _handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    _logger.addHandler(_handler)
    _logger.propagate = False


def init_audit():
    with get_db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            username TEXT,
            ip TEXT,
            action TEXT NOT NULL,
            target TEXT,
            details TEXT)""")
        conn.commit()


def log(action, target=None, details=None, username=None, ip=None):
    """Writes one audit record. Never raises: a logging problem must not stop the app."""
    try:
        from flask import g, has_request_context, request
        if has_request_context():
            user = g.get("user")
            if username is None and user is not None:
                username = user["username"]
            ip = ip or request.remote_addr
        with get_db() as conn:
            conn.execute(
                "INSERT INTO audit_log (ts, username, ip, action, target, details) VALUES (?, ?, ?, ?, ?, ?)",
                (datetime.now().isoformat(timespec="seconds"), username, ip, action, target, details))
            conn.commit()
        _logger.info("user=%s ip=%s action=%s target=%s details=%s", username, ip, action, target, details)
    except Exception:
        _logger.exception("could not write the audit record")


def recent(limit=300):
    with get_db() as conn:
        return conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
