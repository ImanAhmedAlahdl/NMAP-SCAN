import json
import sqlite3
import sys
import time
from datetime import datetime, timedelta

import control
from scanner import run_nmap, parse_nmap_xml
from nvd import nmap_cpe_to_nvd, search_cves, alternative_cpes
from nuclei_check import is_web_service, base_url, run_nuclei
from nuclei_tags import tags_for, GENERIC_WEB_TAGS
from vendor import detect_distro

DB_PATH = "vuln.db"
CACHE_DAYS = 7
CACHE_VERSION = 3     # entries saved by older versions are refreshed (v3: CPE correction)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _add_columns(conn, table, columns):
    have = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
    for name, ddl in columns:
        if name not in have:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")


def init_db():
    with get_db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS services (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            host TEXT, port INTEGER, protocol TEXT,
            service TEXT, product TEXT, version TEXT,
            cpe TEXT,
            status TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service_id INTEGER NOT NULL,
            cve_id TEXT, score REAL, severity TEXT, description TEXT
        );
        CREATE TABLE IF NOT EXISTS nuclei_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service_id INTEGER NOT NULL,
            template_id TEXT, name TEXT, severity TEXT,
            matched_at TEXT, cves TEXT
        );
        CREATE TABLE IF NOT EXISTS cve_cache (
            cpe_name TEXT PRIMARY KEY,
            data TEXT NOT NULL,
            fetched_at TEXT NOT NULL
        );
        """)
        _add_columns(conn, "scans", [
            ("status", "TEXT NOT NULL DEFAULT 'done'"), ("error", "TEXT"),
            ("profile", "TEXT"), ("options", "TEXT"), ("stage", "TEXT"),
            ("stage_base", "REAL"), ("stage_span", "REAL"), ("stage_est", "REAL"),
            ("stage_start", "REAL"), ("stage_pct", "REAL"),
            ("started_ts", "REAL"), ("estimate", "INTEGER"),
            ("owner", "TEXT"), ("finished_ts", "REAL")])                       # username of the person who started the scan
        _add_columns(conn, "findings", [
            ("confirmed", "INTEGER NOT NULL DEFAULT 0"), ("refs", "TEXT"),
            ("kev", "INTEGER NOT NULL DEFAULT 0"), ("cvss_version", "TEXT"), ("vector", "TEXT")])
        _add_columns(conn, "services", [
            ("verification", "TEXT"),
            ("nmap_conf", "INTEGER"), ("method", "TEXT"), ("extrainfo", "TEXT"),
            ("distro", "TEXT"), ("cpe_raw", "TEXT"),
            ("nvd_source", "TEXT"), ("nvd_checked_at", "TEXT")])
        conn.commit()


def create_scan(target, profile="quick", options=None, estimate=None, owner=None):
    with get_db() as conn:
        cur = conn.execute(
            """INSERT INTO scans (target, created_at, status, profile, options,
                                  started_ts, estimate, owner)
               VALUES (?, ?, 'running', ?, ?, ?, ?, ?)""",
            (target, datetime.now().isoformat(), profile,
             json.dumps(options or {}), time.time(), estimate, owner))
        conn.commit()
        return cur.lastrowid


def finish_scan(scan_id, error=None):
    with get_db() as conn:
        conn.execute("UPDATE scans SET status = ?, error = ?, stage = 'done', finished_ts = ? WHERE id = ?",
                     ("failed" if error else "done", error, time.time(), scan_id))
        conn.commit()


def stage_plan(use_nuclei):
    """(start percent, length in percent) of every stage on the progress bar."""
    if use_nuclei:
        return {"nmap": (0, 40), "nvd": (40, 15), "nuclei": (55, 42)}
    return {"nmap": (0, 70), "nvd": (70, 28)}


def set_stage(scan_id, stage, base, span, est=None, conn=None):
    own = conn is None
    if own:
        conn = get_db()
    conn.execute(
        """UPDATE scans SET stage = ?, stage_base = ?, stage_span = ?,
                            stage_est = ?, stage_start = ?, stage_pct = NULL
           WHERE id = ?""",
        (stage, base, span, est, time.time(), scan_id))
    conn.commit()
    if own:
        conn.close()


def set_stage_pct(scan_id, pct):
    conn = get_db()
    conn.execute("UPDATE scans SET stage_pct = ? WHERE id = ?", (pct, scan_id))
    conn.commit()
    conn.close()


def _read_cache(row):
    """(cves, cpe_used) saved in a cache row, or None when it is missing or in an old format."""
    if not row:
        return None
    try:
        data = json.loads(row["data"])
    except ValueError:
        return None
    if isinstance(data, dict) and data.get("v") == CACHE_VERSION:
        return data.get("cves", []), data.get("cpe_used")
    return None


def _search_with_fallback(cpe_name):
    """Asks the NVD for the CPE. When nothing is found, tries the other names the NVD dictionary
    uses for the same product. Returns (cves or None, cpe_used)."""
    cves = search_cves(cpe_name)
    if cves is None or cves:
        return cves, cpe_name
    for alt in alternative_cpes(cpe_name):
        found = search_cves(alt)
        if found:
            return found, alt
    return cves, cpe_name


def get_cves_cached(conn, cpe_name):
    """Returns (cves, source, fetched_at, cpe_used).

    source is 'cache' (fresh copy), 'live' (just asked the NVD), 'stale' (the NVD is down, an
    old saved copy is used) or 'failed'. cves is None only when the NVD could not be reached
    and nothing was saved: the caller must NOT treat that as "no CVEs".
    cpe_used is the CPE the NVD answered for (it differs from cpe_name when it was corrected)."""
    row = conn.execute("SELECT data, fetched_at FROM cve_cache WHERE cpe_name = ?",
                       (cpe_name,)).fetchone()
    cached = _read_cache(row)
    if cached is not None:
        age = datetime.now() - datetime.fromisoformat(row["fetched_at"])
        if age < timedelta(days=CACHE_DAYS):
            return cached[0], "cache", row["fetched_at"], cached[1] or cpe_name
    cves, used = _search_with_fallback(cpe_name)
    if cves is not None:
        now = datetime.now().isoformat()
        conn.execute("INSERT OR REPLACE INTO cve_cache VALUES (?, ?, ?)",
                     (cpe_name, json.dumps({"v": CACHE_VERSION, "cves": cves, "cpe_used": used}), now))
        return cves, "live", now, used
    if cached is not None:
        return cached[0], "stale", row["fetched_at"], cached[1] or cpe_name
    return None, "failed", None, cpe_name


def _application_cpes(cpes):
    """Only application CPEs (cpe:/a:) describe the service; OS and hardware CPEs would match wrong CVEs."""
    return [c for c in cpes if c.startswith("cpe:/a:")]


def analyze_services(target, services, scan_id=None, use_nuclei=True):
    """Matches services with the NVD, runs Nuclei once, and saves everything."""
    init_db()
    plan = stage_plan(use_nuclei)
    with get_db() as conn:
        if scan_id is None:
            cur = conn.execute(
                "INSERT INTO scans (target, created_at, status, started_ts) VALUES (?, ?, 'done', ?)",
                (target, datetime.now().isoformat(), time.time()))
            scan_id = cur.lastrowid

        set_stage(scan_id, "nvd", *plan["nvd"], conn=conn)
        by_port = {}      # port -> service row id
        web_urls = []
        web_tags, net_targets, net_tags = set(), [], set()
        total = len(services) or 1

        for i, s in enumerate(services):
            if control.is_cancelled(scan_id):
                raise control.ScanCancelled()
            app_cpes = _application_cpes(s["cpe"])
            cpe_name = None
            for c in app_cpes:
                cpe_name = nmap_cpe_to_nvd(c, s["version"])
                if cpe_name:
                    break

            cves, source, fetched_at = (None, None, None)
            if cpe_name:
                cves, source, fetched_at, cpe_name = get_cves_cached(conn, cpe_name)

            if not app_cpes:
                status = "unknown_no_cpe"
            elif not cpe_name:
                status = "unknown_no_version"
            elif cves is None:
                status = "nvd_unavailable"       # the NVD could not be asked: NOT "no CVEs"
            elif cves:
                status = "potential"
            else:
                status = "no_known_cves"

            distro = detect_distro(s.get("version"), s.get("extrainfo"), s.get("product"))
            cur = conn.execute(
                """INSERT INTO services
                   (scan_id, host, port, protocol, service, product,
                    version, cpe, status, nmap_conf, method, extrainfo, distro,
                    cpe_raw, nvd_source, nvd_checked_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (scan_id, s["host"], s["port"], s["protocol"], s["service"],
                 s["product"], s["version"], cpe_name, status,
                 s.get("conf"), s.get("method"), s.get("extrainfo"), distro,
                 ",".join(s["cpe"]), source, fetched_at))
            service_id = cur.lastrowid
            by_port[s["port"]] = service_id

            for v in cves or []:
                conn.execute(
                    """INSERT INTO findings
                       (service_id, cve_id, score, severity, description, refs,
                        kev, cvss_version, vector)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (service_id, v["id"], v["score"], v["severity"],
                     v["description"], json.dumps(v.get("refs", [])),
                     1 if v.get("kev") else 0, v.get("cvss_version"), v.get("vector")))

            tags = tags_for(s["service"], s["product"])
            if is_web_service(s["service"], s["port"]):
                web_urls.append(base_url(s["host"], s["port"], s["service"]))
                web_tags.update(tags or GENERIC_WEB_TAGS)
            elif tags:
                net_targets.append(f"{s['host']}:{s['port']}")
                net_tags.update(tags)

            conn.execute("UPDATE scans SET stage_pct = ? WHERE id = ?",
                         ((i + 1) / total * 100, scan_id))
            conn.commit()

        # Verification state of every service:
        # verified | not_detected | inconclusive | not_tested
        verification = {}

        if use_nuclei and services:
            # Only relevant templates: web services by product tag, other TCP services by
            # their own protocol tag. A service with no known tag is left "Not Tested".
            groups = []
            if web_urls:
                groups.append((web_urls, sorted(web_tags), False))
            if net_targets:
                groups.append((net_targets, sorted(net_tags), True))
            set_stage(scan_id, "nuclei", *plan["nuclei"],
                      est=300 + 150 * len(web_urls) + 100 * len(net_targets), conn=conn)
            nuclei_failed = False
            nf = []
            for targets, tags, net_only in groups:
                try:
                    nf += run_nuclei(targets, scan_id=scan_id, tags=tags, network_only=net_only)
                except control.ScanCancelled:
                    raise
                except Exception as e:
                    print(f"Nuclei skipped: {e}")
                    nuclei_failed = True

            verified_ports, seen_ports = set(), set()
            for n in nf:
                text = f"{n['template_id']} {n['name']}".lower()
                if "udp" in text:
                    continue                      # project scope: TCP only
                service_id = by_port.get(n["port"])
                if service_id is None:
                    continue                      # not an open TCP port found by nmap
                seen_ports.add(n["port"])
                conn.execute(
                    """INSERT INTO nuclei_findings
                       (service_id, template_id, name, severity, matched_at, cves)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (service_id, n["template_id"], n["name"], n["severity"],
                     n["matched_at"], ",".join(n["cves"])))
                if n["severity"] in ("medium", "high", "critical") or n["cves"]:
                    verified_ports.add(n["port"])
                    conn.execute(
                        "UPDATE services SET status = 'confirmed' WHERE id = ?",
                        (service_id,))
                for cid in n["cves"]:
                    conn.execute(
                        "UPDATE findings SET confirmed = 1 WHERE service_id = ? AND cve_id = ?",
                        (service_id, cid))

            web_ports = {s["port"] for s in services
                         if is_web_service(s["service"], s["port"])}
            net_ports = {s["port"] for s in services
                         if not is_web_service(s["service"], s["port"])
                         and tags_for(s["service"], s["product"])}
            for p in by_port:
                if p in verified_ports:
                    verification[p] = "verified"
                elif nuclei_failed:
                    verification[p] = "inconclusive" if (p in web_ports or p in net_ports) else "not_tested"
                elif p in seen_ports:
                    verification[p] = "not_detected"
                elif p in net_ports:
                    verification[p] = "not_detected"   # the protocol templates ran, no match
                elif p in web_ports:
                    verification[p] = "inconclusive"   # a web service gave Nuclei nothing at all
                else:
                    verification[p] = "not_tested"
        else:
            for p in by_port:
                verification[p] = "not_tested"

        for p, state in verification.items():
            conn.execute("UPDATE services SET verification = ? WHERE id = ?",
                         (state, by_port[p]))
        conn.commit()
    return scan_id


def print_report(scan_id):
    with get_db() as conn:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?",
                            (scan_id,)).fetchone()
        print(f"\nScan {scan_id} for target {scan['target']}")
        print("-" * 78)
        rows = conn.execute(
            "SELECT * FROM services WHERE scan_id = ? ORDER BY port",
            (scan_id,)).fetchall()
        for s in rows:
            n = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE service_id = ?",
                (s["id"],)).fetchone()[0]
            nn = conn.execute(
                "SELECT COUNT(*) FROM nuclei_findings WHERE service_id = ?",
                (s["id"],)).fetchone()[0]
            print(f"{s['port']:>6}  {(s['service'] or '-'):<14} "
                  f"{(s['version'] or '-'):<10} {s['status']:<20} "
                  f"{(s['verification'] or '-'):<13} CVEs={n} Nuclei={nn}")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "demo":
        fake = [{"host": "demo", "port": 5432, "protocol": "tcp",
                 "service": "postgresql", "product": "PostgreSQL DB",
                 "version": "13.0",
                 "cpe": ["cpe:/a:postgresql:postgresql"]}]
        scan_id = analyze_services("demo", fake, use_nuclei=False)
    else:
        target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
        xml_path = run_nmap(target)
        scan_id = analyze_services(target, parse_nmap_xml(xml_path))
    print_report(scan_id)
