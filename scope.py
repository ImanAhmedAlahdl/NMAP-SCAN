"""Scan scope: private/lab addresses are always allowed, everything else must be allow-listed by an admin."""
import ipaddress
import re
import socket
from datetime import datetime

from pipeline import get_db

DOMAIN_RE = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")


def init_scope():
    with get_db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS allowed_targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entry TEXT NOT NULL,
            note TEXT,
            created_by TEXT,
            created_at TEXT NOT NULL,
            username TEXT)""")
        cols = [r[1] for r in conn.execute("PRAGMA table_info(allowed_targets)")]
        if "username" not in cols:
            # old table had UNIQUE(entry): rebuild it so one target can be allowed for several users
            conn.execute("ALTER TABLE allowed_targets RENAME TO allowed_targets_old")
            conn.execute("""CREATE TABLE allowed_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT, entry TEXT NOT NULL, note TEXT,
                created_by TEXT, created_at TEXT NOT NULL, username TEXT)""")
            conn.execute("""INSERT INTO allowed_targets (id, entry, note, created_by, created_at)
                            SELECT id, entry, note, created_by, created_at FROM allowed_targets_old""")
            conn.execute("DROP TABLE allowed_targets_old")
        conn.commit()


def normalize_entry(entry):
    """Accepts an IP address, a network (CIDR) or a domain. Rejects networks that are too large."""
    e = (entry or "").strip().lower()
    if e.startswith("*."):
        e = e[2:]
    if not e or len(e) > 253:
        raise ValueError("Enter an IP address, a network (CIDR) or a domain name.")
    if "/" in e:
        try:
            net = ipaddress.ip_network(e, strict=False)
        except ValueError:
            raise ValueError("Invalid network. Example: 192.168.1.0/24")
        smallest = 16 if net.version == 4 else 48
        if net.prefixlen < smallest:
            raise ValueError(f"This network is too large. The smallest prefix allowed is /{smallest}.")
        return str(net)
    try:
        return str(ipaddress.ip_address(e))
    except ValueError:
        pass
    if "." in e and DOMAIN_RE.fullmatch(e):
        return e
    raise ValueError("Enter an IP address, a network (CIDR) or a domain name.")


def list_allowed():
    with get_db() as conn:
        return conn.execute("SELECT * FROM allowed_targets ORDER BY id").fetchall()


def add_allowed(entry, note, created_by, for_user=None):
    """for_user=None allows the target for every user; otherwise only for that username."""
    value = normalize_entry(entry)
    for_user = (for_user or "").strip() or None
    with get_db() as conn:
        dup = conn.execute("SELECT 1 FROM allowed_targets WHERE entry = ? AND username IS ?",
                           (value, for_user)).fetchone()
        if dup:
            raise ValueError("This entry is already in the list for the same user.")
        conn.execute("""INSERT INTO allowed_targets (entry, note, created_by, created_at, username)
                        VALUES (?, ?, ?, ?, ?)""",
                     (value, (note or "").strip()[:200], created_by,
                      datetime.now().isoformat(timespec="seconds"), for_user))
        conn.commit()
    return value


def delete_allowed(entry_id):
    with get_db() as conn:
        conn.execute("DELETE FROM allowed_targets WHERE id = ?", (entry_id,))
        conn.commit()


def _resolve(target):
    try:
        return [ipaddress.ip_address(target)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(target, None)
    except socket.gaierror:
        raise ValueError(f"Could not resolve '{target}'. Check the name and your connection.")
    return sorted({ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}, key=str)


def _matches(entry, target, ips):
    try:
        net = ipaddress.ip_network(entry, strict=False)      # a single IP is a /32
    except ValueError:
        return target == entry or target.endswith("." + entry)   # domain and its subdomains
    return all(ip in net for ip in ips)


def check_scope(target, username=None):
    """Returns (allowed, reason). Entries made for one user only count for that user."""
    t = target.strip().lower()
    try:
        ips = _resolve(t)
    except ValueError as e:
        return False, str(e)
    for row in list_allowed():
        if row["username"] and row["username"] != username:
            continue
        if _matches(row["entry"], t, ips):
            return True, "allow-listed"
    if all(ip.is_private or ip.is_loopback for ip in ips):
        return True, "private network"
    return False, (f"'{target}' is outside the allowed scope. Private and lab addresses are allowed; "
                   "any other target must be added by an admin on the Scope page.")