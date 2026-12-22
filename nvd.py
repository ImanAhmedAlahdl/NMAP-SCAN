import os
import time
import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
API_KEY = os.getenv("NVD_API_KEY")  # read from an environment variable, never from the code
USEFUL_TAGS = {"Patch", "Mitigation", "Vendor Advisory"}

# NVD limits: about 5 requests per 30 seconds without a key and 50 with a key.
# The pauses below keep us under both limits.
PAUSE = 2.0 if API_KEY else 6.5
MAX_TRIES = 4
RETRY_CODES = (403, 429, 500, 502, 503, 504)
PAGE_SIZE = 2000


class NVDUnavailable(Exception):
    """The NVD could not be reached or gave an unusable answer."""


# nmap and the NVD sometimes use a different vendor name for the same product.
# (vendor, product) in nmap -> (vendor, product) in the NVD dictionary
VENDOR_ALIASES = {
    ("vsftpd", "vsftpd"): ("vsftpd_project", "vsftpd"),
}


def nmap_cpe_to_nvd(cpe, version):
    """Converts an nmap CPE to the full NVD 2.3 format. Returns None when no version is known."""
    parts = cpe.replace("cpe:/", "").split(":")
    if len(parts) < 3:
        return None
    part, vendor, product = parts[0], parts[1], parts[2]
    vendor, product = VENDOR_ALIASES.get((vendor, product), (vendor, product))
    # when the CPE has no version, use the first word of the service version ("6.6.1p1 Ubuntu 2" -> "6.6.1p1")
    ver = parts[3] if len(parts) > 3 and parts[3] else (version or "").split(" ")[0]
    if not ver:
        return None
    return f"cpe:2.3:{part}:{vendor}:{product}:{ver}:*:*:*:*:*:*:*"


def _get(params, headers, url=None):
    """GET with retries when the NVD asks us to slow down or fails. Raises NVDUnavailable at the end."""
    last = "no attempt was made"
    for attempt in range(1, MAX_TRIES + 1):
        try:
            r = requests.get(url or NVD_URL, params=params, headers=headers, timeout=30)
        except requests.RequestException as e:
            last = f"connection error: {e}"
            print(f"NVD {last}")
            time.sleep(5 * attempt)
            continue
        if r.status_code in RETRY_CODES:
            last = f"HTTP {r.status_code}"
            wait = 10 * attempt
            print(f"NVD asked us to slow down or failed ({last}). Waiting {wait}s...")
            time.sleep(wait)
            continue
        if r.status_code == 404:
            return r          # the CPE name is not in the NVD dictionary: a valid "nothing found"
        if r.ok:
            return r
        last = f"HTTP {r.status_code}"
        break
    raise NVDUnavailable(last)


def _parse(cve):
    score, severity, version, vector = None, None, None, None
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        metrics = cve.get("metrics", {}).get(key)
        if metrics:
            data = metrics[0]["cvssData"]
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or metrics[0].get("baseSeverity")
            version, vector = ver, data.get("vectorString")
            break
    desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
    refs = []
    for ref in cve.get("references", []):
        if USEFUL_TAGS & set(ref.get("tags") or []):
            refs.append(ref["url"])
        if len(refs) == 3:
            break
    return {"id": cve["id"], "score": score, "severity": severity, "description": desc, "refs": refs,
            "cvss_version": version, "vector": vector,
            # CISA KEV: the NVD adds this field to CVEs that are exploited in the wild
            "kev": bool(cve.get("cisaExploitAdd"))}


def search_cves(cpe_name):
    """Returns the list of CVEs (possibly empty), or None when the NVD could not be reached.

    None is different from []: [] means "the NVD was asked and found nothing"."""
    headers = {"apiKey": API_KEY} if API_KEY else {}
    results, start = [], 0
    try:
        while True:
            r = _get({"cpeName": cpe_name, "isVulnerable": "", "startIndex": start}, headers)
            if r.status_code == 404:
                return []
            try:
                data = r.json()
            except ValueError:
                raise NVDUnavailable("the answer was not valid JSON")
            vulns = data.get("vulnerabilities", [])
            results += [_parse(item["cve"]) for item in vulns]
            start += len(vulns)
            if not vulns or start >= data.get("totalResults", 0):
                break
            time.sleep(PAUSE)
    except NVDUnavailable as e:
        print(f"NVD unavailable for {cpe_name}: {e}")
        return None
    time.sleep(PAUSE)
    return results


def alternative_cpes(cpe_name, limit=3):
    """Other CPE names the NVD dictionary uses for the same product and version.

    Used when the CPE built from nmap's answer finds nothing: the NVD may list the product
    under another vendor name. Returns a list (possibly empty); [] also when the NVD is down."""
    parts = cpe_name.split(":")
    if len(parts) < 6:
        return []
    part, product, version = parts[2], parts[4], parts[5]
    headers = {"apiKey": API_KEY} if API_KEY else {}
    try:
        r = _get({"cpeMatchString": f"cpe:2.3:{part}:*:{product}:{version}:*:*:*:*:*:*:*"},
                 headers, url=CPE_URL)
        if r.status_code == 404:
            return []
        data = r.json()
    except (NVDUnavailable, ValueError):
        return []
    time.sleep(PAUSE)
    names = []
    for item in data.get("products", []):
        cpe = item.get("cpe", {})
        name = cpe.get("cpeName")
        if name and not cpe.get("deprecated") and name != cpe_name and name not in names:
            names.append(name)
    return names[:limit]