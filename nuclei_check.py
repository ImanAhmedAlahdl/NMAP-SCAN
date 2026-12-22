import json
import re
import shutil
import subprocess

import control

NUCLEI_PATH = shutil.which("nuclei") or r"C:\Tools\nuclei\nuclei.exe"

# Common web ports, checked even when nmap could not name the service
WEB_PORTS = {80, 443, 5000, 8000, 8008, 8080, 8081, 8180, 8443, 8888}


def is_web_service(service_name, port=None):
    name = (service_name or "").lower()
    if "http" in name:
        return True
    return port in WEB_PORTS and name in ("", "tcpwrapped", "unknown")


def base_url(host, port, service_name):
    name = (service_name or "").lower()
    https = "ssl" in name or name == "https" or port in (443, 8443)
    return f"{'https' if https else 'http'}://{host}:{port}"


def _port_of(matched_at):
    """Extracts the port from 'http://host:80/path' or 'host:5432'."""
    m = re.match(r"^(?:\w+://)?[^/:]+:(\d+)", matched_at or "")
    return int(m.group(1)) if m else None


def run_nuclei(targets, timeout=1800, scan_id=None, tags=None, network_only=False):
    """Runs Nuclei on the targets and returns de-duplicated findings.

    tags: only templates with one of these tags are run (None = all templates).
    network_only: for non-web TCP services (targets look like host:port)."""
    cmd = [NUCLEI_PATH, "-jsonl", "-silent", "-ni",
           "-severity", "info,low,medium,high,critical",
           "-rl", "150", "-c", "25", "-timeout", "5", "-retries", "1"]
    if tags:
        cmd += ["-tags", ",".join(tags)]
    if network_only:
        cmd += ["-pt", "network"]
    for t in targets:
        cmd += ["-u", t]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise RuntimeError("Nuclei not found. Check NUCLEI_PATH in nuclei_check.py")

    control.register(scan_id, proc)
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise RuntimeError("Nuclei timed out")
    finally:
        control.unregister(scan_id, proc)

    results, seen = [], set()
    for line in (out or "").splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        key = (d.get("template-id"), d.get("matched-at"), d.get("matcher-name"))
        if key in seen:
            continue
        seen.add(key)
        info = d.get("info") or {}
        cves = (info.get("classification") or {}).get("cve-id") or []
        name = info.get("name") or d.get("template-id")
        if d.get("matcher-name"):
            name = f"{name} ({d['matcher-name']})"
        results.append({
            "template_id": d.get("template-id"),
            "name": name,
            "severity": (info.get("severity") or "info").lower(),
            "matched_at": d.get("matched-at"),
            "port": _port_of(d.get("matched-at")),
            "cves": [c.upper() for c in cves],
        })
    return results