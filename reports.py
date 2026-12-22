import json
import os
import re
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from pipeline import get_db
from vendor import advisory_url

# ---------- Report header and signatures: EDIT THESE ----------
# Text printed at the top-left of the report banner (the logo static/logo.png goes on the right,
# the seal static/seal.png goes at the end next to the signatures).
# The first line is bold. Add or remove lines as you like.
ORG_LINES = [
    "NMAP-SCAN",
    "Automated Web Platform for Port Scanning",
    "and Vulnerability Analysis Using CVE Identifiers",
]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PROFILE_LABELS = {"quick": "Quick", "full": "Comprehensive", "custom": "Custom"}
STATUS_LABELS = {
    "confirmed": "Verified",
    "potential": "Potential",
    "unknown_no_cpe": "Unconfirmed (no CPE)",
    "unknown_no_version": "Unconfirmed (no version)",
    "no_known_cves": "No CVEs matched",
    "nvd_unavailable": "Not checked (NVD unavailable)",
}
VERIFICATION_LABELS = {
    "verified": "Verified",
    "not_detected": "Not Detected",
    "inconclusive": "Inconclusive",
    "not_tested": "Not Tested",
}
LEGEND = [
    ("Verified", "Nuclei produced specific technical evidence for an issue (medium or higher) or a CVE."),
    ("Potential", "The NVD lists CVEs for the detected version, but no technical verification confirmed them."),
    ("Not Detected", "Nuclei tested the service and found no indicator. This is not proof that the service is free of the vulnerability."),
    ("Inconclusive", "Nuclei could not give a clear answer (no response or timeout), so the evidence is not enough."),
    ("Not Tested", "No Nuclei test ran for this service: it is not a web service, no suitable template matched, or Nuclei was turned off."),
    ("Unconfirmed", "nmap could not identify the product or its version, so the NVD match was skipped."),
    ("No CVEs matched", "The NVD returned nothing for this product. This does not mean the service is safe."),
    ("Not checked", "The NVD could not be reached (outage, rate limit or network error), so no CVE lookup was made for this service. It does not mean the service is safe: scan again later."),
    ("Confidence", "High: confirmed by technical evidence. Medium: nmap detected the product and version directly, but the CVE match is still unverified. Low: the version is incomplete or guessed, or the service is a Linux distribution package."),
    ("Backport risk", "Linux distributions often fix a vulnerability without changing the main version number, so a CVE matched by version can be a false alarm. Use the vendor advisory link of each CVE as the source of truth."),
    ("KEV", "The CVE is listed in CISA's Known Exploited Vulnerabilities catalogue, which means exploitation in the wild has been reported."),
    ("Priority", "P1 (urgent) to P4 (low) combine technical evidence, KEV status and the CVSS score, then the asset importance chosen for the scan raises or lowers the level. CVSS alone does not decide the priority."),
]
FIX_RE = re.compile(r"\bbefore\s+v?(\d+(?:\.\d+)+[0-9a-z\-]*)", re.I)

# Advice for Nuclei findings: the first rule whose keyword appears in the name wins
NUCLEI_RULES = [
    (("tomcat",), "Restrict /manager and /host-manager to trusted addresses and change the default Tomcat credentials."),
    (("default login", "default password", "empty password", "default credentials"),
     "Change the default or empty credentials immediately and limit access to trusted hosts."),
    (("samba",), "Update Samba to a patched release and restrict SMB access to trusted hosts."),
    (("smb v1", "smbv1"), "Disable SMBv1 and allow only SMBv2 or later."),
    (("php cgi", "php2shell"), "Upgrade PHP to a supported release and do not run it in CGI mode."),
    (("phpinfo",), "Remove phpinfo pages from servers that other people can reach."),
    (("phpmyadmin",), "Restrict phpMyAdmin to trusted IP addresses or remove it."),
    (("postgres",), "Restrict PostgreSQL to trusted hosts and protect every database account with a strong password."),
    (("werkzeug",), "Turn off the Werkzeug debugger (debug=False) on anything other people can reach."),
    (("trace",), "Disable the HTTP TRACE method."),
    (("directory listing",), "Disable directory listing and content negotiation hints (Options -Indexes -MultiViews)."),
    (("security headers",), "Add the missing HTTP security headers: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and HSTS on HTTPS."),
    (("end-of-life",), "Upgrade to a supported version. End-of-life software no longer receives security fixes."),
    (("weak algorithms", "cbc mode", "weak mac", "weak key exchange", "diffie-hellman", "sha-1 hmac"),
     "Disable weak SSH ciphers, MACs and key exchange algorithms in sshd_config."),
    (("remote code execution",), "Apply the vendor patch or upgrade immediately. Nuclei verified this issue."),
]

# Advice by service name (prefix match)
SERVICE_RULES = [
    ("bindshell", "Close this port now. It gives direct shell access to the machine."),
    ("telnet", "Replace Telnet with SSH and close port {port}. Telnet sends passwords in clear text."),
    ("exec", "Disable the legacy r-services (rexec, rlogin, rsh) and use SSH instead."),
    ("login", "Disable the legacy r-services (rexec, rlogin, rsh) and use SSH instead."),
    ("shell", "Disable the legacy r-services (rexec, rlogin, rsh) and use SSH instead."),
    ("ftp", "Use SFTP or FTPS instead of plain FTP and disable anonymous access if it is not needed."),
    ("mysql", "Allow database access only from trusted hosts (bind to localhost or firewall the port)."),
    ("postgresql", "Allow database access only from trusted hosts (bind to localhost or firewall the port)."),
    ("vnc", "Do not expose VNC directly. Use a strong password and tunnel it through SSH or a VPN."),
    ("x11", "Block remote X11 access and use SSH forwarding when needed."),
    ("java-rmi", "Restrict the RMI registry to trusted hosts."),
    ("rpcbind", "Close or firewall RPC services on untrusted networks."),
    ("netbios", "Restrict SMB and NetBIOS (ports 139 and 445) to trusted hosts."),
    ("microsoft-ds", "Restrict SMB and NetBIOS (ports 139 and 445) to trusted hosts."),
    ("domain", "Update the DNS server and disable zone transfers and recursion for untrusted clients."),
    ("irc", "Remove the IRC service if it is not needed and update it to a patched release."),
    ("ajp", "Disable the AJP connector or restrict it to localhost."),
    ("smtp", "Make sure the mail server is not an open relay and keep it updated."),
]


def fixed_in(description):
    m = FIX_RE.search(description or "")
    return m.group(1) if m else None


def cve_action(c):
    if c["fixed_in"]:
        return (f"Reported as affecting versions before {c['fixed_in']}. "
                "Upgrade to a newer release.")
    return "Apply the vendor patch or upgrade to a supported release."


def nuclei_rule(n):
    text = f"{n['name']} {n.get('template_id') or ''}".lower()
    for keywords, advice in NUCLEI_RULES:
        if any(k in text for k in keywords):
            return advice
    return None


PRIORITY_LABELS = {1: "P1 Urgent", 2: "P2 High", 3: "P3 Medium", 4: "P4 Low"}

def weak_version_reason(item, row):
    """Why the version cannot be trusted for an exact CVE match, or '' when it looks exact."""
    version = (item.get("version") or "").strip()
    product = (item.get("product") or "").lower()
    if re.search(r"\s-\s|\.[xX]\b|\*", version):
        return (f"nmap gave a version range ({version}), not an exact version, "
                "so the CVE list is only a rough guess.")
    if "coyote" in product:
        return (f"'{item.get('product')} {version}' is the Tomcat connector, not the Tomcat release "
                "itself, so the CVE match is unreliable. Check the real Tomcat version.")
    used = ((row["cpe"] if "cpe" in row.keys() else "") or "").split(":")
    cpe_ver = used[5] if len(used) > 5 else ""
    if not version and re.fullmatch(r"\d+(\.\d+)?", cpe_ver or ""):
        return (f"The version ({cpe_ver}) comes only from the CPE and is too general "
                "(major.minor), so it matches every release of that branch.")
    return ""


def assess_service(item, row):
    """Confidence of the identification plus the reasons why a person should review the service."""
    reasons = []
    status = item["status"]
    conf, method = row["nmap_conf"], row["method"]
    products = {tuple(c.split(":")[2:4]) for c in (row["cpe_raw"] or "").split(",")
                if c.startswith("cpe:/a:")}
    if status == "unknown_no_cpe":
        reasons.append("nmap could not identify the product (no application CPE).")
    elif status == "unknown_no_version":
        reasons.append("The product was identified but its exact version is unknown.")
    elif status == "nvd_unavailable":
        reasons.append("The NVD could not be reached, so the CVEs of this service were not checked.")

    weak = ""
    if status in ("potential", "no_known_cves"):
        weak = weak_version_reason(item, row)
        if weak:
            reasons.append(weak)
    if len(products) > 1:
        names = ", ".join(sorted(f"{v}:{p}" for v, p in products))
        reasons.append(f"nmap reported more than one candidate product ({names}); "
                       "the first one with a version was used.")
    if method == "table" or (conf is not None and conf < 8):
        reasons.append(f"Weak service detection (method: {method or 'unknown'}, confidence {conf}/10).")
    if item["backport_risk"]:
        reasons.append(f"{item['distro']} package: the vendor may have backported the fix, so the CVE match can be a false alarm.")
    if item["nvd_source"] == "stale":
        reasons.append("The CVE list comes from an old saved copy because the NVD was unreachable.")

    if status == "confirmed":
        confidence = "High"
    elif status in ("potential", "no_known_cves"):
        if conf is None:
            confidence = "Not recorded"
        else:
            strong = conf >= 8 and method == "probed" and not item["distro"] and not weak
            confidence = "Medium" if strong else "Low"
    else:
        confidence = "-"
    return confidence, reasons


def priority_level(item, criticality):
    """1 (urgent) to 4 (low); None when the service has no finding at all."""
    if not (item["cves"] or item["verified"]):
        return None, ""
    kev = [c["id"] for c in item["cves"] if c["kev"]]
    verified_sev = {n["severity"] for n in item["verified"]}
    top = max((c["score"] or 0 for c in item["cves"]), default=0)
    if kev:
        level, why = 1, f"{len(kev)} known-exploited CVE(s) (CISA KEV), for example {kev[0]}"
    elif verified_sev & {"high", "critical"}:
        level, why = 1, "high or critical issue verified by Nuclei"
    elif item["verified"]:
        level, why = 2, "issue verified by Nuclei"
    elif top >= 9:
        level, why = 2, f"critical CVE score {top} (not verified)"
    elif top >= 7:
        level, why = 3, f"high CVE score {top} (not verified)"
    else:
        level, why = 4, f"top CVE score {top} (not verified)"
    # An unverified match with low confidence is only a candidate: it must not outrank real evidence
    if not item["verified"] and item.get("confidence") == "Low":
        floor = 2 if kev else 3
        if level < floor:
            level, why = floor, why + "; limited because the match is unverified and has low confidence"
    if criticality == "high" and level > 1:
        level, why = level - 1, why + "; raised because the asset is marked important"
    elif criticality == "low" and level < 4:
        level, why = level + 1, why + "; lowered because the asset is marked low importance"
    return level, why

def service_recommendations(s):
    recs = []
    name = (s["service"] or "").lower()
    label = (" ".join(x for x in (s["product"], s["version"]) if x)
             or s["service"] or f"port {s['port']}")

    # 0. NVD problems come first: the person must know the lookup did not happen
    if s["status"] == "nvd_unavailable":
        recs.append("The NVD could not be reached, so this service was NOT checked for CVEs. "
                    "Scan again later (an NVD API key raises the request limit).")
    elif s.get("nvd_source") == "stale":
        recs.append(f"The NVD was unreachable, so the CVE list comes from a saved copy dated "
                    f"{(s.get('nvd_checked_at') or '')[:10]}. Scan again later to refresh it.")

    # 1. Findings verified by Nuclei come first, they are the most urgent
    for n in s["verified"]:
        recs.append(nuclei_rule(n) or
                    f"Review '{n['name']}' and apply the vendor's guidance. Nuclei verified it.")

    # 1b. What the Nuclei result means for the other candidates
    ver = s.get("verification")
    if ver == "not_detected" and s["cves"]:
        recs.append("Nuclei found no indicator for the candidate CVEs of this service. This does not "
                    "prove it is safe: check the exact package version and the vendor advisory.")
    elif ver == "inconclusive":
        recs.append("Nuclei could not get a clear answer from this service (no response or timeout). "
                    "Scan it again or check it manually.")

    # 1c. Exploited in the wild
    kev = [c["id"] for c in s["cves"] if c.get("kev")]
    if kev:
        more = "..." if len(kev) > 3 else ""
        recs.append(f"{len(kev)} candidate CVE(s) are in CISA's Known Exploited Vulnerabilities catalogue "
                    f"({', '.join(kev[:3])}{more}): attackers use them in the wild. Confirm the installed "
                    "package version first, then treat them as urgent.")

    # 1d. Backports
    if s.get("backport_risk"):
        recs.append(f"This looks like a {s['distro']} package. {s['distro']} often backports security fixes "
                    "without changing the version number, so the candidate CVEs may already be fixed. "
                    f"Check the {s['distro']} security tracker (link next to each CVE) and the full "
                    "installed package version.")

    # 2. CVEs that match the detected version
    if s["cves"] and s["status"] in ("potential", "confirmed"):
        top = max(s["cves"], key=lambda c: c["score"] or 0)
        msg = (f"Update {label} to the latest supported release. {len(s['cves'])} CVEs "
               f"match this version; the most severe is {top['id']} (score {top['score']}).")
        if top["fixed_in"]:
            msg += f" The NVD describes it as affecting versions before {top['fixed_in']}."
        recs.append(msg)

    # 3. Informational findings that still have a known fix
    for n in s["info"]:
        r = nuclei_rule(n)
        if r:
            recs.append(r)

    # 4. Advice for this kind of service
    for key, text in SERVICE_RULES:
        if name.startswith(key):
            recs.append(text.format(port=s["port"]))
            break

    # 5. Identification problems
    if s["status"] == "unknown_no_version":
        recs.append("nmap found the service but not its exact version. Check the version manually "
                    "(for example from the service banner) to match it against the NVD.")
    elif s["status"] == "unknown_no_cpe":
        recs.append("nmap could not identify this product, so the NVD match was skipped. "
                    "Identify the service manually and keep it patched.")

    # 6. Network exposure
    if s["cves"] or s["verified"]:
        recs.append(f"Limit access to port {s['port']} with a firewall unless it must be reachable by everyone.")

    seen, out = set(), []
    for r in recs:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


def _loads(value):
    try:
        return json.loads(value) if value else []
    except (TypeError, ValueError):
        return []


def build_report(scan_id):
    """Builds one dictionary used by the result page, the JSON export and the PDF."""
    with get_db() as conn:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if scan is None:
            return None
        try:
            opts = json.loads(scan["options"] or "{}")
        except ValueError:
            opts = {}
        criticality = opts.get("criticality", "medium")
        rows = conn.execute("SELECT * FROM services WHERE scan_id = ? ORDER BY port",
                            (scan_id,)).fetchall()
        services = []
        for s in rows:
            cves = []
            for r in conn.execute("SELECT * FROM findings WHERE service_id = ?",
                                  (s["id"],)).fetchall():
                c = {"id": r["cve_id"], "score": r["score"], "severity": r["severity"],
                     "description": r["description"], "confirmed": bool(r["confirmed"]),
                     "fixed_in": fixed_in(r["description"]),
                     "references": _loads(r["refs"]),
                     "kev": bool(r["kev"]), "cvss_version": r["cvss_version"], "vector": r["vector"],
                     "nvd_url": f"https://nvd.nist.gov/vuln/detail/{r['cve_id']}",
                     "vendor_url": advisory_url(s["distro"], r["cve_id"])}
                c["action"] = cve_action(c)
                cves.append(c)
            cves.sort(key=lambda c: (not c["confirmed"], not c["kev"], -(c["score"] or 0)))

            nuclei = []
            for r in conn.execute("SELECT * FROM nuclei_findings WHERE service_id = ?",
                                  (s["id"],)).fetchall():
                cl = [x for x in (r["cves"] or "").split(",") if x]
                sev = (r["severity"] or "info").lower()
                nuclei.append({"template_id": r["template_id"], "name": r["name"],
                               "severity": sev, "matched_at": r["matched_at"],
                               "cves": cl,
                               "verified": sev in ("medium", "high", "critical") or bool(cl)})
            nuclei.sort(key=lambda n: SEV_ORDER.get(n["severity"], 4))

            ver = s["verification"]
            item = {"port": s["port"], "protocol": s["protocol"], "service": s["service"],
                    "product": s["product"], "version": s["version"],
                    "status": s["status"],
                    "status_label": STATUS_LABELS.get(s["status"], s["status"]),
                    "verification": ver,
                    "verification_label": VERIFICATION_LABELS.get(ver, "Not recorded"),
                    "distro": s["distro"], "backport_risk": bool(s["distro"] and cves),
                    "nvd_source": s["nvd_source"], "nvd_checked_at": s["nvd_checked_at"],
                    "nmap_conf": s["nmap_conf"], "detection_method": s["method"],
                    "cves": cves,
                    "verified": [n for n in nuclei if n["verified"]],
                    "info": [n for n in nuclei if not n["verified"]]}
            item["confidence"], item["review_reasons"] = assess_service(item, s)
            item["needs_review"] = bool(item["review_reasons"])
            level, why = priority_level(item, criticality)
            item["priority"] = f"P{level}" if level else None
            item["priority_label"] = PRIORITY_LABELS.get(level, "-")
            item["priority_level"] = level
            item["priority_reason"] = why
            item["evidence"] = [{"source": "Nuclei", "template_id": n["template_id"],
                                 "name": n["name"], "severity": n["severity"],
                                 "url": n["matched_at"], "cves": n["cves"]}
                                for n in item["verified"]]
            item["recommendations"] = service_recommendations(item)
            services.append(item)

    summary = {
        "open_ports": len(services),
        "verified": sum(1 for x in services if x["status"] == "confirmed"),
        "potential": sum(1 for x in services if x["status"] == "potential"),
        "unconfirmed": sum(1 for x in services if x["status"].startswith("unknown")),
        "no_cves_matched": sum(1 for x in services if x["status"] == "no_known_cves"),
        "not_checked": sum(1 for x in services if x["status"] == "nvd_unavailable"),
        "total_candidate_cves": sum(len(x["cves"]) for x in services),
        "kev_cves": sum(1 for x in services for c in x["cves"] if c["kev"]),
        "needs_review": sum(1 for x in services if x["needs_review"]),
        "verified_findings": sum(len(x["verified"]) for x in services),
        "verification_states": {
            k: sum(1 for x in services if x["verification"] == k)
            for k in VERIFICATION_LABELS},
        "priority_counts": {f"P{n}": sum(1 for x in services if x["priority_level"] == n)
                            for n in (1, 2, 3, 4)},
    }
    urgent = sorted((x for x in services if x["priority_level"] and x["priority_level"] <= 2),
                    key=lambda x: (x["priority_level"], x["port"]))
    priority = [f"{x['priority_label']} - Port {x['port']}/{x['protocol']} "
                f"({x['service'] or 'unknown'}): {x['priority_reason']}" for x in urgent]

    return {
        "scan": {"id": scan["id"], "target": scan["target"], "owner": scan["owner"],
                 "created_at": scan["created_at"][:16].replace("T", " "),
                 "profile": PROFILE_LABELS.get(scan["profile"], "Quick"),
                 "ports": opts.get("ports"), "timing": opts.get("timing"),
                 "nuclei": opts.get("nuclei", True),
                 "criticality": criticality},
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "summary": summary,
        "priority": priority,
        "services": services,
        "legend": [{"name": n, "text": t} for n, t in LEGEND],
    }


def _find_asset(*names):
    """First existing file in the static folder (also finds seal.png.png by mistake)."""
    folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
    for n in names:
        if os.path.exists(os.path.join(folder, n)):
            return os.path.join(folder, n)
    return os.path.join(folder, names[0])


def _trimmed_png(path):
    """Returns (PNG bytes, (width, height)) of an image with its white margins cut off."""
    from PIL import Image as PILImage, ImageChops
    im = PILImage.open(path).convert("RGB")
    diff = ImageChops.difference(im, PILImage.new("RGB", im.size, (255, 255, 255)))
    box = diff.point(lambda v: 255 if v > 12 else 0).getbbox()
    if box:
        im = im.crop(box)
    im = im.point(lambda v: 255 if v > 236 else v)   # make the off-white background pure white
    buf = BytesIO()
    im.save(buf, "PNG")
    buf.seek(0)
    return buf, im.size


def make_pdf(report):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfbase.pdfmetrics import stringWidth
    from reportlab.pdfgen import canvas as rl_canvas
    from reportlab.platypus import (CondPageBreak, Flowable, Image, PageBreak, Paragraph,
                                    SimpleDocTemplate, Spacer, Table, TableStyle)

    NAVY = colors.HexColor("#0a1f44")
    NAVY_DARK = colors.HexColor("#061233")
    BLUE = colors.HexColor("#2f7bff")
    GOLD = colors.HexColor("#c9a227")
    PALE = colors.HexColor("#e9eefb")
    GRID = colors.HexColor("#cfd8e8")
    SEV_COL = {"CRITICAL": "#d6264a", "HIGH": "#e0651f", "MEDIUM": "#b97a00",
               "LOW": "#1f9d6b", "INFO": "#556080"}

    static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
    logo_path = os.path.join(static_dir, "logo.png")      # project logo (top right)
    bg_path = os.path.join(static_dir, "bg.jpg")          # world-map background of the header
    seal_path = _find_asset("seal.png", "seal.png.png", "seal.jpg", "seal.jpeg")   # "Generated by NMAP-SCAN" seal

    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9, leading=12)
    cell = ParagraphStyle("cell", parent=body, fontSize=8, leading=10)
    cellb = ParagraphStyle("cellb", parent=cell, fontName="Helvetica-Bold")
    cellc = ParagraphStyle("cellc", parent=cell, alignment=1)
    cellh = ParagraphStyle("cellh", parent=cell, fontName="Helvetica-Bold", textColor=colors.white)
    big = ParagraphStyle("big", parent=body, fontSize=16, leading=20, alignment=1)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10.5, spaceBefore=10, spaceAfter=4,
                        textColor=NAVY)
    bodyk = ParagraphStyle("bodyk", parent=body, keepWithNext=1)
    note = ParagraphStyle("note", parent=body, fontSize=8, leading=10,
                          textColor=colors.HexColor("#555555"))

    def P(text, style=cell):
        return Paragraph(escape(str(text)), style)

    def fit_image(path, max_w, max_h, trim=False):
        if trim:
            src, (iw, ih) = _trimmed_png(path)
        else:
            src, (iw, ih) = path, ImageReader(path).getSize()
        k = min(max_w / iw, max_h / ih)
        return Image(src, width=iw * k, height=ih * k)

    # ---------- Page footer: "Page X of Y" and a thin page frame ----------
    class NumberedCanvas(rl_canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_pages = []

        def showPage(self):
            self._saved_pages.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._saved_pages)
            for state in self._saved_pages:
                self.__dict__.update(state)
                self.draw_footer(total)
                super().showPage()
            super().save()

        def draw_footer(self, total):
            last = self._pageNumber == total
            self.saveState()
            self.setStrokeColor(NAVY)
            self.setLineWidth(1)
            self.rect(7 * mm, 6 * mm, 196 * mm, 285 * mm, stroke=1, fill=0)
            if last:
                # navy bar with a gold line, and a stepped corner on the right
                self.setFillColor(NAVY)
                self.rect(7 * mm, 6 * mm, 196 * mm, 8 * mm, stroke=0, fill=1)
                corner = self.beginPath()
                corner.moveTo(168 * mm, 14 * mm)
                corner.lineTo(180 * mm, 25 * mm)
                corner.lineTo(203 * mm, 40 * mm)
                corner.lineTo(203 * mm, 14 * mm)
                corner.close()
                self.drawPath(corner, stroke=0, fill=1)
                self.setStrokeColor(GOLD)
                self.setLineWidth(1.3)
                self.line(7 * mm, 15.5 * mm, 166 * mm, 15.5 * mm)
                edge = self.beginPath()
                edge.moveTo(166 * mm, 15.5 * mm)
                edge.lineTo(179 * mm, 27 * mm)
                edge.lineTo(203 * mm, 43 * mm)
                self.drawPath(edge, stroke=1, fill=0)
                self.setFillColor(colors.white)
                text_y = 8.6 * mm
            else:
                self.setStrokeColor(GRID)
                self.setLineWidth(0.5)
                self.line(15 * mm, 14 * mm, 195 * mm, 14 * mm)
                self.setFillColor(colors.HexColor("#666666"))
                text_y = 10 * mm
            self.setFont("Helvetica", 7.5)
            self.drawString(15 * mm, text_y, "Only scan systems you own or have permission to test.")
            self.drawRightString(195 * mm, text_y, f"Page {self._pageNumber} of {total}")
            self.restoreState()

    # ---------- Header banner: map background, gold swoosh, text and logo ----------
    class Banner(Flowable):
        H = 36 * mm

        def wrap(self, aw, ah):
            self.w = aw
            return aw, self.H

        def draw(self):
            c, w, h = self.canv, self.w, self.H
            c.saveState()
            clip = c.beginPath()
            clip.rect(0, 0, w, h)
            c.clipPath(clip, stroke=0, fill=0)
            c.setFillColor(NAVY_DARK)
            c.rect(0, 0, w, h, stroke=0, fill=1)
            if os.path.exists(bg_path):
                try:
                    iw, ih = ImageReader(bg_path).getSize()
                    k = max(w / iw, h / ih)
                    c.drawImage(bg_path, (w - iw * k) / 2, h - ih * k, iw * k, ih * k)
                    c.setFillColor(NAVY_DARK)
                    c.setFillAlpha(0.72)
                    c.rect(0, 0, w, h, stroke=0, fill=1)
                    c.setFillAlpha(1)
                except Exception:
                    pass
            # gold and blue swoosh
            for col, width, dx in ((BLUE, 1.2, -2 * mm), (GOLD, 2.4, 0)):
                c.setStrokeColor(col)
                c.setLineWidth(width)
                p = c.beginPath()
                p.moveTo(w * 0.50 + dx, -2 * mm)
                p.curveTo(w * 0.70 + dx, 2 * mm, w * 0.80 + dx, h * 0.45, w * 0.87 + dx, h + 2 * mm)
                c.drawPath(p, stroke=1, fill=0)
            # gold frame and gold bar
            c.setStrokeColor(GOLD)
            c.setLineWidth(1)
            c.rect(1.2 * mm, 1.2 * mm, w - 2.4 * mm, h - 2.4 * mm, stroke=1, fill=0)
            c.setFillColor(GOLD)
            c.rect(7 * mm, h * 0.22, 1.6 * mm, h * 0.56, stroke=0, fill=1)
            # text
            c.setFillColor(colors.white)
            y = h - 13 * mm
            for i, line in enumerate(ORG_LINES):
                if i == 0:
                    c.setFont("Helvetica-Bold", 22)
                    c.drawString(13 * mm, y, line)
                    y -= 7.5 * mm
                else:
                    c.setFont("Helvetica", 10.5)
                    c.drawString(13 * mm, y, line)
                    y -= 5.2 * mm
            # logo
            if os.path.exists(logo_path):
                try:
                    iw, ih = ImageReader(logo_path).getSize()
                    k = min(38 * mm / iw, (h - 8 * mm) / ih)
                    c.drawImage(logo_path, w - iw * k - 8 * mm, (h - ih * k) / 2, iw * k, ih * k,
                                mask="auto")
                except Exception:
                    pass
            c.restoreState()

    # ---------- Title panel under the banner ----------
    class TitlePanel(Flowable):
        H = 25 * mm

        def __init__(self, text, sub):
            super().__init__()
            self.text, self.sub = text, sub

        def wrap(self, aw, ah):
            self.w = aw
            return aw, self.H

        def draw(self):
            c, w, h = self.canv, self.w, self.H
            c.setFillColor(PALE)
            c.setStrokeColor(NAVY)
            c.setLineWidth(1)
            c.rect(0, 0, w, h, stroke=1, fill=1)
            c.setFillColor(NAVY)
            for x0, sign in ((0, 1), (w, -1)):
                p = c.beginPath()
                p.moveTo(x0, h)
                p.lineTo(x0 + sign * 14 * mm, h)
                p.lineTo(x0, h - 9 * mm)
                p.close()
                c.drawPath(p, stroke=0, fill=1)
            c.setFillColor(NAVY_DARK)
            c.setFont("Helvetica-Bold", 20)
            cx, ty = w / 2, h * 0.50
            c.drawCentredString(cx, ty, self.text)
            tw = stringWidth(self.text, "Helvetica-Bold", 20)
            c.setStrokeColor(GOLD)
            c.setLineWidth(1.4)
            c.line(16 * mm, ty + 2.5 * mm, cx - tw / 2 - 5 * mm, ty + 2.5 * mm)
            c.line(cx + tw / 2 + 5 * mm, ty + 2.5 * mm, w - 16 * mm, ty + 2.5 * mm)
            c.setFont("Helvetica", 10)
            c.drawCentredString(cx, h * 0.17, self.sub)

    # ---------- Section title with a gold bar ----------
    class SectionTitle(Flowable):
        def __init__(self, text, size=14):
            super().__init__()
            self.text, self.size = text, size
            self.keepWithNext = True
            self.spaceBefore = 4 * mm
            self.spaceAfter = 2 * mm

        def wrap(self, aw, ah):
            self.w = aw
            return aw, self.size * 0.65 * mm

        def draw(self):
            c, k = self.canv, self.size / 14
            c.setFillColor(GOLD)
            c.rect(0, 1 * mm, 1.8 * mm * k, 6.5 * mm * k, stroke=0, fill=1)
            c.setFillColor(NAVY_DARK)
            c.setFont("Helvetica-Bold", self.size)
            c.drawString(5 * mm * k, 2.4 * mm * k, self.text)

    class GoldDivider(Flowable):
        """Gold line, short navy bar, gold line."""
        def wrap(self, aw, ah):
            self.w = aw
            return aw, 6 * mm

        def draw(self):
            c, w, y = self.canv, self.w, 3 * mm
            c.setStrokeColor(GOLD)
            c.setLineWidth(1.2)
            c.line(0, y, w * 0.43, y)
            c.line(w * 0.57, y, w, y)
            c.setStrokeColor(NAVY)
            c.setLineWidth(2.4)
            c.line(w * 0.45, y, w * 0.55, y)

    class ShieldDivider(Flowable):
        """Navy line with a small shield and lock in the middle."""
        def wrap(self, aw, ah):
            self.w = aw
            return aw, 14 * mm

        def draw(self):
            c, w = self.canv, self.w
            cx, y = w / 2, 7 * mm
            c.setStrokeColor(NAVY)
            c.setLineWidth(0.8)
            c.line(w * 0.05, y, cx - 9 * mm, y)
            c.line(cx + 9 * mm, y, w * 0.95, y)
            c.setLineWidth(1.3)
            c.setFillColor(colors.white)
            sh = c.beginPath()
            sh.moveTo(cx - 4.5 * mm, y + 4.5 * mm)
            sh.lineTo(cx, y + 6 * mm)
            sh.lineTo(cx + 4.5 * mm, y + 4.5 * mm)
            sh.lineTo(cx + 4.5 * mm, y - 0.5 * mm)
            sh.curveTo(cx + 4.5 * mm, y - 3.5 * mm, cx + 1.5 * mm, y - 5 * mm, cx, y - 5.8 * mm)
            sh.curveTo(cx - 1.5 * mm, y - 5 * mm, cx - 4.5 * mm, y - 3.5 * mm, cx - 4.5 * mm, y - 0.5 * mm)
            sh.close()
            c.drawPath(sh, stroke=1, fill=1)
            c.setFillColor(NAVY)
            c.rect(cx - 1.8 * mm, y - 2.4 * mm, 3.6 * mm, 3 * mm, stroke=0, fill=1)
            c.setLineWidth(1)
            lock = c.beginPath()
            lock.moveTo(cx - 1.1 * mm, y + 0.6 * mm)
            lock.lineTo(cx - 1.1 * mm, y + 1.6 * mm)
            lock.curveTo(cx - 1.1 * mm, y + 3.3 * mm, cx + 1.1 * mm, y + 3.3 * mm, cx + 1.1 * mm, y + 1.6 * mm)
            lock.lineTo(cx + 1.1 * mm, y + 0.6 * mm)
            c.drawPath(lock, stroke=1, fill=0)

    scan, summ = report["scan"], report["summary"]
    story = [Banner(), Spacer(1, 2 * mm),
             TitlePanel("Vulnerability Assessment Report",
                        f"Scan #{scan['id']}   |   {scan['target']}   |   {report['generated_at']}"),
             Spacer(1, 6 * mm)]

    # Scan details
    details = [["Target", scan["target"]], ["Scan type", scan["profile"]]]
    if scan["ports"]:
        details.append(["Ports", scan["ports"]])
    if scan["timing"] not in (None, ""):
        details.append(["Speed", f"T{scan['timing']}"])
    details.append(["Nuclei verification", "Enabled" if scan["nuclei"] else "Disabled"])
    details.append(["Asset importance", str(scan.get("criticality", "medium")).capitalize()])
    details.append(["Scan date", scan["created_at"]])
    t = Table([[P(k, cellb), P(v)] for k, v in details], colWidths=[45 * mm, 135 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, GRID),
                           ("BACKGROUND", (0, 0), (0, -1), PALE),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [t, Spacer(1, 5 * mm)]

    # Summary
    labels = ["Open ports", "Verified", "Potential", "Unconfirmed", "No CVEs matched"]
    vals = [summ["open_ports"], summ["verified"], summ["potential"],
            summ["unconfirmed"], summ["no_cves_matched"]]
    st = Table([[P(l, cellc) for l in labels],
                [Paragraph(f"<b>{v}</b>", big) for v in vals]], colWidths=[36 * mm] * 5)
    st.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, GRID),
                            ("BACKGROUND", (0, 0), (-1, 0), PALE)]))
    story += [st]
    if summ["not_checked"]:
        story.append(Spacer(1, 3 * mm))
        story.append(Paragraph(
            f'<font color="#b97a00"><b>Warning:</b></font> {summ["not_checked"]} service(s) were '
            "<b>not checked</b> against the NVD because it could not be reached. Do not read them as "
            "\"no CVEs\". Scan again later.", body))
    if summ["kev_cves"]:
        story.append(Spacer(1, 2 * mm))
        story.append(Paragraph(
            f'<font color="#d6264a"><b>{summ["kev_cves"]} candidate CVE(s)</b></font> are in the CISA '
            "Known Exploited Vulnerabilities catalogue (KEV).", body))

    if report["priority"]:
        story.append(SectionTitle("Priority actions"))
        for line in report["priority"]:
            story.append(Paragraph(escape(line), body, bulletText="•"))

    # Services overview
    story.append(SectionTitle("Services"))
    if not report["services"]:
        story.append(Paragraph("No open TCP ports were found.", body))
    else:
        rows = [[P("Port", cellh), P("Service", cellh), P("Version", cellh),
                 P("Classification", cellh), P("Verification", cellh),
                 P("Confidence", cellh), P("Priority", cellh)]]
        for s in report["services"]:
            rows.append([P(f"{s['port']}/{s['protocol']}"), P(s["service"] or "-"),
                         P(s["version"] or "-"), P(s["status_label"]),
                         P(s["verification_label"]), P(s["confidence"]),
                         P(s["priority_label"] if s["priority"] else "-")])
        ov = Table(rows, colWidths=[17 * mm, 24 * mm, 38 * mm, 34 * mm, 24 * mm, 21 * mm, 22 * mm],
                   repeatRows=1)
        ov.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY),
                                ("GRID", (0, 0), (-1, -1), 0.4, GRID),
                                ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(ov)

    # Details per service
    for s in report["services"]:
        if not (s["cves"] or s["verified"] or s["info"] or s["recommendations"]):
            continue
        name = f"Port {s['port']}/{s['protocol']} - {s['service'] or 'unknown'}"
        if s["version"]:
            name += f" {s['version']}"
        story.append(Paragraph(
            escape(f"{name} [{s['status_label']} | Verification: {s['verification_label']}]"), h3))
        if s["review_reasons"]:
            story.append(Paragraph("<b>Needs review</b>", bodyk))
            for reason in s["review_reasons"]:
                story.append(Paragraph(escape(reason), cell, bulletText="\u2022"))
            story.append(Spacer(1, 1 * mm))

        if s["verified"]:
            story.append(Paragraph("<b>Verified by Nuclei (evidence)</b>",bodyk))
            for n in s["verified"]:
                col = SEV_COL.get(n["severity"].upper(), "#556080")
                extra = f" ({', '.join(n['cves'])})" if n["cves"] else ""
                where = f" - {n['matched_at']}" if n["matched_at"] else ""
                story.append(Paragraph(
                    f'<font color="{col}"><b>{escape(n["severity"].upper())}</b></font> '
                    f'{escape(n["name"])}{escape(extra)}{escape(where)}', body, bulletText="•"))

        if s["cves"]:
            top = s["cves"][:5]
            more = len(s["cves"]) - len(top)
            title_txt = f"Candidate CVEs from the version ({len(s['cves'])})"
            if more > 0:
                title_txt += f", top {len(top)} by score shown"
            story.append(Spacer(1, 2 * mm))
            story.append(Paragraph(f"<b>{escape(title_txt)}</b>",bodyk))
            rows = [[P("CVE", cellh), P("Score", cellh), P("Severity", cellh), P("Details and action", cellh)]]
            for c in top:
                col = SEV_COL.get((c["severity"] or "").upper(), "#556080")
                desc = (c["description"] or "")[:110]
                if len(c["description"] or "") > 110:
                    desc += "..."
                action = f"<b>Action:</b> {escape(c['action'])}"
                if c["references"]:
                    url = escape(c["references"][0], {'"': "&quot;"})
                    action += f' <link href="{url}" color="blue">patch / advisory</link>'
                if c["vendor_url"]:
                    vurl = escape(c["vendor_url"], {'"': "&quot;"})
                    action += f' <link href="{vurl}" color="blue">{escape(s["distro"])} advisory</link>'
                score_txt = "-" if c["score"] is None else str(c["score"])
                if c["cvss_version"]:
                    score_txt += f" (v{c['cvss_version']})"
                kev_tag = '<br/><font color="#d6264a"><b>KEV</b></font>' if c["kev"] else ""
                rows.append([P(c["id"]), P(score_txt),
                             Paragraph(f'<font color="{col}"><b>{escape(c["severity"] or "-")}</b></font>{kev_tag}', cell),
                             Paragraph(f"{escape(desc)}<br/>{action}", cell)])
            ct = Table(rows, colWidths=[32 * mm, 15 * mm, 22 * mm, 111 * mm], repeatRows=1)
            ct.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY),
                                    ("GRID", (0, 0), (-1, -1), 0.4, GRID),
                                    ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            story.append(ct)

        if s["recommendations"]:
            story.append(Spacer(1, 2 * mm))
            story.append(Paragraph("<b>Recommendations</b>",bodyk))
            for r in s["recommendations"]:
                story.append(Paragraph(escape(r), body, bulletText="•"))

    story.append(Spacer(1, 4 * mm))
    story.append(CondPageBreak(142 * mm))     # the legend and the closing block stay on one page
    story.append(SectionTitle("How to read the results"))
    for item in report["legend"]:
        story.append(Paragraph(f"<b>{escape(item['name'])}:</b> {escape(item['text'])}",
                               cell, bulletText="•"))

    # ---------- End of the report: approval block at the bottom of the LAST page ----------
    CLOSE_W = 90 * mm        # natural width of the block
    CLOSE_LIFT = 6 * mm      # space kept under the block
    CLOSE_GAP = 9 * mm       # space kept between the legend text and the block
    CLOSE_MIN, CLOSE_MAX = 0.55, 1.35   # the block shrinks or grows between these scales

    class ClosingBlock(Flowable):
        """Approval block, centered at the bottom of the last page.
        It scales itself to the free space: smaller when little room is left, larger when there is plenty."""
        def __init__(self):
            super().__init__()
            text = ("This report was generated automatically by the NMAP-SCAN platform "
                    "and carries its official seal.")
            size = 6.5
            while size > 4 and stringWidth(text, "Helvetica", size) > CLOSE_W:
                size -= 0.25
            style = ParagraphStyle("closing", fontName="Helvetica", fontSize=size,
                                   leading=size + 1.5, textColor=colors.HexColor("#222222"))
            self.items = [SectionTitle("Approval and signature", size=12),
                          Paragraph(text, style), GoldDivider()]
            if os.path.exists(seal_path):
                self.items.append(fit_image(seal_path, CLOSE_W, 28 * mm, trim=True))
            self.items.append(ShieldDivider())
            self.natural = sum(f.wrap(CLOSE_W, 300 * mm)[1] for f in self.items)
            self.scale = 1.0

        def wrap(self, aw, ah):
            self.w = aw
            room = ah - CLOSE_LIFT - CLOSE_GAP
            self.scale = max(CLOSE_MIN, min(CLOSE_MAX, room / self.natural))
            # fills the free space; asks for a new page only if even the smallest size does not fit
            self.h = max(ah, CLOSE_LIFT + CLOSE_GAP + self.natural * CLOSE_MIN)
            return aw, self.h

        def draw(self):
            c = self.canv
            c.saveState()
            drawn = self.natural * self.scale
            y0 = max(CLOSE_LIFT, (self.h - drawn) / 2)    # centered in the free space
            y0 = min(y0, self.h - CLOSE_GAP - drawn)       # never closer than the gap to the text above
            c.translate(self.w / 2, y0)                   # horizontal center of the page frame
            c.scale(self.scale, self.scale)
            y = 0
            for f in reversed(self.items):
                w, h = f.wrap(CLOSE_W, 300 * mm)
                f.drawOn(c, -CLOSE_W / 2 + (CLOSE_W - w) / 2 if isinstance(f, Image) else -CLOSE_W / 2, y)
                y += h
            c.restoreState()

    story.append(ClosingBlock())

    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=18 * mm,
                            title=f"Scan {scan['id']} report", author="NMAP SCAN")
    doc.build(story, canvasmaker=NumberedCanvas)
    return buf.getvalue()


def make_xlsx(report):
    """Builds a navy and gold Excel workbook from the report dictionary."""
    from math import ceil
    from openpyxl import Workbook
    from openpyxl.drawing.image import Image as XLImage
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.properties import PageSetupProperties

    NAVY = "0A1F44"        # header color
    NAVY_DARK = "061233"   # banner and title color
    GOLD = "C9A227"
    LIGHT = "E9EEFB"       # label cells / zebra rows
    WHITE = "FFFFFF"

    static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
    logo_path = os.path.join(static_dir, "logo.png")
    seal_path = _find_asset("seal.png", "seal.png.png", "seal.jpg", "seal.jpeg")

    head_fill = PatternFill("solid", fgColor=NAVY)
    label_fill = PatternFill("solid", fgColor=LIGHT)
    head_font = Font(bold=True, color=WHITE, name="Calibri", size=11)
    bold = Font(bold=True, name="Calibri")
    side = Side(style="thin", color="B8C4E0")
    border = Border(left=side, right=side, top=side, bottom=side)
    wrap = Alignment(wrap_text=True, vertical="top")
    center = Alignment(horizontal="center", vertical="center", wrap_text=True)
    keep = []   # images must stay alive until the workbook is saved

    STATUS_FILL = {
        "Verified": "FDE2E7", "Potential": "FFF1D6", "No CVEs matched": "DFF5E8",
        "Not Detected": "DFF5E8", "Inconclusive": "FFF1D6", "Not Tested": "ECEFF4",
        "Not checked (NVD unavailable)": "FFF1D6",
        "P1 Urgent": "F8B4C0", "P2 High": "FAD2B5", "P3 Medium": "FFE6A8", "P4 Low": "CDEFD9",
        "High": "DFF5E8", "Medium": "FFF1D6", "Low": "FDE2E7",
    }
    SEV_FILL = {"CRITICAL": "F8B4C0", "HIGH": "FAD2B5", "MEDIUM": "FFE6A8",
                "LOW": "CDEFD9", "INFO": "E3E8F2"}

    def safe(v):
        """Stops Excel from treating text as a formula."""
        if v is None:
            return "-"
        if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") and len(v) > 1:
            return "'" + v
        return v

    def fill_for(label):
        color = STATUS_FILL.get(label)
        if color is None and label and label.startswith("Unconfirmed"):
            color = "ECEFF4"
        return PatternFill("solid", fgColor=color) if color else None

    def write_table(ws, headers, rows, widths, start_row=1, status_cols=(), sev_cols=()):
        for c, h in enumerate(headers, 1):
            cell = ws.cell(row=start_row, column=c, value=h)
            cell.fill, cell.font, cell.border, cell.alignment = head_fill, head_font, border, center
        for r, row in enumerate(rows, start_row + 1):
            for c, v in enumerate(row, 1):
                cell = ws.cell(row=r, column=c, value=safe(v))
                cell.border, cell.alignment = border, wrap
                if (r - start_row) % 2 == 0:
                    cell.fill = label_fill
                if c in status_cols:
                    f = fill_for(str(v))
                    if f:
                        cell.fill = f
                    cell.alignment = center
                if c in sev_cols:
                    col = SEV_FILL.get(str(v).upper())
                    if col:
                        cell.fill = PatternFill("solid", fgColor=col)
                    cell.font = bold
                    cell.alignment = center
        for i, w in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.freeze_panes = ws.cell(row=start_row + 1, column=1)
        if rows:
            ws.auto_filter.ref = (f"A{start_row}:{get_column_letter(len(headers))}"
                                  f"{start_row + len(rows)}")
        ws.sheet_properties.tabColor = NAVY

    scan, summ = report["scan"], report["summary"]
    wb = Workbook()

    # ---------- Sheet 1: Summary (banner, title, details, seal, signatures) ----------
    ws = wb.active
    ws.title = "Summary"
    ws.sheet_properties.tabColor = NAVY
    ws.sheet_view.showGridLines = False
    for col, w in (("A", 30), ("B", 56), ("C", 26), ("D", 20)):
        ws.column_dimensions[col].width = w

    from xlsx_header import header_png, row_heights_pt
    bg_path = os.path.join(static_dir, "bg.jpg")
    col_px = sum(int(w * 7 + 5) for w in (30, 56, 26, 20))
    head_buf, head_w, head_h = header_png(
        ORG_LINES, "Vulnerability Assessment Report",
        f"Scan #{scan['id']}   |   {scan['target']}   |   {report['generated_at']}",
        logo_path, bg_path, col_px)
    head_img = XLImage(head_buf)
    head_img.width, head_img.height = head_w, head_h
    ws.add_image(head_img, "A1")
    keep += [head_img, head_buf]
    for i, ht in enumerate(row_heights_pt(head_h), start=1):
        ws.row_dimensions[i].height = ht
    ws.row_dimensions[7].height = 10

    details = [
        ("Scan ID", scan["id"]),
        ("Target", scan["target"]),
        ("Scan date", scan["created_at"]),
        ("Scan type", scan["profile"]),
        ("Ports", scan["ports"] or "-"),
        ("Speed", f"T{scan['timing']}" if scan["timing"] not in (None, "") else "-"),
        ("Nuclei verification", "Enabled" if scan["nuclei"] else "Disabled"),
        ("", ""),
        ("Open ports", summ["open_ports"]),
        ("Verified", summ["verified"]),
        ("Potential", summ["potential"]),
        ("Unconfirmed", summ["unconfirmed"]),
        ("No CVEs matched", summ["no_cves_matched"]),
        ("Total candidate CVEs", summ["total_candidate_cves"]),
        ("Verified findings (Nuclei)", summ["verified_findings"]),
        ("Known exploited CVEs (KEV)", summ["kev_cves"]),
        ("Not checked (NVD unavailable)", summ["not_checked"]),
        ("Services needing review", summ["needs_review"]),
        ("Asset importance", str(scan.get("criticality", "medium")).capitalize()),
    ]
    row = 8
    for k, v in details:
        if k:
            a = ws.cell(row=row, column=1, value=k)
            b = ws.cell(row=row, column=2, value=safe(v))
            a.fill, a.font = head_fill, head_font
            for cell in (a, b):
                cell.border = border
                cell.alignment = Alignment(vertical="center", horizontal="left")
        row += 1

    if report["priority"]:
        row += 1
        ws.cell(row=row, column=1, value="Priority actions").font = Font(bold=True, color=NAVY_DARK, size=13, name="Calibri")
        row += 1
        for line in report["priority"]:
            c = ws.cell(row=row, column=1, value=safe(line))
            ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=4)
            c.alignment = wrap
            ws.row_dimensions[row].height = 32
            row += 1

    # Approval and seal
    row += 1
    ws.cell(row=row, column=1, value="Approval and signature").font = Font(bold=True, color=NAVY_DARK, size=13, name="Calibri")
    row += 1
    ws.cell(row=row, column=1, value="This report was generated automatically by the NMAP-SCAN platform "
                                     "and carries its official seal.").font = Font(italic=True, size=9, name="Calibri")
    row += 2
    if os.path.exists(seal_path):
        buf_png, (sw, sh) = _trimmed_png(seal_path)
        seal = XLImage(buf_png)
        k = 150 / sh
        seal.width, seal.height = int(sw * k), 150
        ws.add_image(seal, f"A{row}")
        keep += [seal, buf_png]

    # ---------- Sheet 2: Services ----------
    ws = wb.create_sheet("Services")
    rows = []
    for s in report["services"]:
        rows.append([s["port"], s["protocol"], s["service"] or "-", s["product"] or "-",
                     s["version"] or "-", s["status_label"], s["verification_label"],
                     s["confidence"], s["priority_label"] if s["priority"] else "-",
                     "Yes" if s["needs_review"] else "No", s["distro"] or "-",
                     len(s["cves"]), sum(1 for c in s["cves"] if c["kev"]), len(s["verified"]),
                     "\n".join(f"- {r}" for r in s["review_reasons"]) or "-",
                     "\n".join(f"- {r}" for r in s["recommendations"]) or "-"])
    write_table(ws, ["Port", "Protocol", "Service", "Product", "Version", "Classification",
                     "Verification", "Confidence", "Priority", "Needs review", "Distribution",
                     "Candidate CVEs", "KEV CVEs", "Verified findings", "Review reasons",
                     "Recommendations"],
                rows, [9, 10, 16, 22, 16, 26, 16, 14, 14, 13, 16, 14, 10, 16, 55, 90],
                status_cols=(6, 7, 8, 9))

    # ---------- Sheet 3: CVEs ----------
    ws = wb.create_sheet("CVEs")
    rows = []
    for s in report["services"]:
        for c in s["cves"]:
            rows.append([s["port"], s["service"] or "-", c["id"],
                         c["score"] if c["score"] is not None else "-",
                         f"v{c['cvss_version']}" if c["cvss_version"] else "-",
                         (c["severity"] or "-").upper(),
                         "Yes" if c["kev"] else "No",
                         "Yes" if c["confirmed"] else "No",
                         c["fixed_in"] or "-", c["description"] or "-", c["action"],
                         c["nvd_url"], c["vendor_url"] or "-",
                         c["references"][0] if c["references"] else "-"])
    write_table(ws, ["Port", "Service", "CVE", "Score", "CVSS", "Severity", "KEV",
                     "Verified by Nuclei", "Fixed in", "Description", "Action", "NVD",
                     "Vendor advisory", "Reference"],
                rows, [9, 16, 18, 9, 9, 12, 8, 18, 12, 70, 55, 40, 40, 50], sev_cols=(6,))

    # ---------- Sheet 4: Nuclei findings ----------
    ws = wb.create_sheet("Nuclei")
    rows = []
    for s in report["services"]:
        for n in s["verified"] + s["info"]:
            rows.append([s["port"], s["service"] or "-", n["template_id"] or "-", n["name"],
                         n["severity"].upper(), "Yes" if n["verified"] else "No (info)",
                         n["matched_at"] or "-", ", ".join(n["cves"]) or "-"])
    write_table(ws, ["Port", "Service", "Template", "Name", "Severity", "Verified",
                     "Matched at", "CVEs"],
                rows, [9, 16, 30, 55, 12, 14, 45, 28], sev_cols=(5,))

    # Printing: project name in the header, "Page X of Y" in the footer, one page wide
    for sheet in wb.worksheets:
        sheet.oddHeader.center.text = ORG_LINES[0]
        sheet.oddFooter.center.text = "Page &P of &N"
        sheet.page_setup.orientation = "landscape"
        sheet.sheet_properties.pageSetUpPr = PageSetupProperties(fitToPage=True)
        sheet.page_setup.fitToWidth = 1
        sheet.page_setup.fitToHeight = 0

    buf = BytesIO()
    wb.save(buf)
    return buf.getvalue()
