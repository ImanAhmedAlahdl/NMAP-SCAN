import ipaddress
from collections import deque
import re
import control
import shutil
import subprocess
import threading
import xml.etree.ElementTree as ET

# nmap path: taken from PATH, otherwise the default Windows location
NMAP_PATH = shutil.which("nmap") or r"C:\Program Files (x86)\Nmap\nmap.exe"

SCAN_TYPES = {"quick": "Quick", "full": "Comprehensive", "custom": "Custom"}
PCT_RE = re.compile(r"About\s+([\d.]+)% done")


def validate_target(target: str) -> str:
    """Makes sure the target is a valid IP address or domain name."""
    target = target.strip()
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass
    if re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", target):
        return target
    raise ValueError("Invalid target")


def validate_ports(ports: str) -> str:
    """Accepts values like 445, 1-99 or 22,80,443,8000-8100."""
    ports = (ports or "").replace(" ", "")
    if not ports or len(ports) > 200:
        raise ValueError("Enter the ports to scan, for example 445 or 1-99 or 22,80,443.")
    if not re.fullmatch(r"\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*", ports):
        raise ValueError("Invalid ports. Example: 445 or 1-99 or 22,80,443")
    for part in ports.split(","):
        nums = [int(n) for n in part.split("-")]
        if any(n < 1 or n > 65535 for n in nums) or (len(nums) == 2 and nums[0] > nums[1]):
            raise ValueError("Ports must be between 1 and 65535, and ranges must go upward.")
    return ports


def count_ports(ports: str) -> int:
    total = 0
    for part in ports.split(","):
        nums = [int(n) for n in part.split("-")]
        total += 1 if len(nums) == 1 else nums[1] - nums[0] + 1
    return total


def build_scan_args(profile, ports=None, timing=None):
    """Returns the nmap arguments for the chosen scan type."""
    if profile == "quick":
        return ["-F", "-T4"]
    if profile == "full":
        return ["-p-", "-T4"]
    if profile == "custom":
        value = validate_ports(ports)
        try:
            t = int(timing)
        except (TypeError, ValueError):
            raise ValueError("Choose a speed between T0 and T5.")
        if t < 0 or t > 5:
            raise ValueError("Choose a speed between T0 and T5.")
        return ["-p", value, f"-T{t}"]
    raise ValueError("Unknown scan type.")


def estimate_nmap_seconds(profile, ports=None, timing=None) -> int:
    """Rough estimate of the port-scan time in seconds."""
    if profile == "quick":
        return 45
    if profile == "full":
        return 900
    try:
        t = int(timing)
        n = count_ports(validate_ports(ports))
    except (TypeError, ValueError):
        return 60
    per_port = {0: 300.0, 1: 15.0, 2: 0.4, 3: 0.05, 4: 0.03, 5: 0.02}.get(t, 0.05)
    return int(20 + n * per_port)

def run_nmap(target: str, out_file: str = "scan.xml", scan_args=None,
             timeout: int = 7200, on_progress=None, scan_id=None) -> str:
    target = validate_target(target)
    args = scan_args if scan_args is not None else ["-F", "-T4"]
    # TCP connect scan (-sT), no ping (-Pn), version detection (-sV) for the NVD
    cmd = [NMAP_PATH, "-sT", "-Pn", "-sV", "--stats-every", "5s",
           *args, "-oX", out_file, target]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding="utf-8", errors="replace")
    control.register(scan_id, proc)
    timed_out = []
    tail = deque(maxlen=15)   # last lines of nmap output, shown if it fails

    def kill():
        timed_out.append(True)
        proc.kill()

    timer = threading.Timer(timeout, kill)
    timer.start()
    try:
        for line in proc.stdout:
            line = line.strip()
            if line:
                tail.append(line)
            m = PCT_RE.search(line)
            if m and on_progress:
                pct = float(m.group(1))
                combined = 90 + 0.1 * pct if "Service scan" in line else 0.9 * pct
                try:
                    on_progress(min(combined, 99.0))
                except Exception:
                    pass
        proc.wait()
    finally:
        timer.cancel()
        control.unregister(scan_id, proc)
    if control.is_cancelled(scan_id):
        raise control.ScanCancelled()
    if timed_out:
        raise RuntimeError("The scan took too long and was stopped. "
                           "Use a faster speed or fewer ports.")
    if proc.returncode != 0:
        skip = ("Stats:", "Connect Scan Timing", "Service scan Timing", "About")
        useful = [l for l in tail if not l.startswith(skip)]
        raise RuntimeError(f"nmap failed (exit code {proc.returncode}): "
                           + " | ".join(useful)[-400:])
    return out_file


def parse_nmap_xml(xml_file: str) -> list[dict]:
    """Extracts open TCP ports with service, version and CPE."""
    root = ET.parse(xml_file).getroot()
    results = []
    for host in root.findall("host"):
        addr = host.find("address").get("addr")
        for port in host.findall("./ports/port"):
            state = port.find("state").get("state")
            if state != "open":
                continue
            if port.get("protocol") != "tcp":   # project scope: TCP only
                continue
            svc = port.find("service")
            results.append({
                "host": addr,
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                "conf": int(svc.get("conf")) if (svc is not None and (svc.get("conf") or "").isdigit()) else None,
                "method": svc.get("method") if svc is not None else None,
                "cpe": [c.text for c in svc.findall("cpe")] if svc is not None else [],
            })
    return results