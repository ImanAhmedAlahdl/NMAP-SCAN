"""Linux distribution detection and vendor advisory links (the source of truth for backports)."""
import re

_PATTERNS = [
    ("Ubuntu", re.compile(r"ubuntu", re.I)),
    ("Debian", re.compile(r"debian|\bdeb\d+u\d+", re.I)),
    ("Red Hat / CentOS", re.compile(r"red\s?hat|centos|rhel|\.el\d", re.I)),
    ("Fedora", re.compile(r"fedora|\.fc\d+", re.I)),
    ("SUSE", re.compile(r"suse", re.I)),
]
_ADVISORY = {
    "Ubuntu": "https://ubuntu.com/security/{cve}",
    "Debian": "https://security-tracker.debian.org/tracker/{cve}",
    "Red Hat / CentOS": "https://access.redhat.com/security/cve/{cve}",
    "Fedora": "https://bodhi.fedoraproject.org/updates/?search={cve}",
    "SUSE": "https://www.suse.com/security/cve/{cve}.html",
}


def detect_distro(*texts):
    """Name of the Linux distribution found in the service banner fields, or None."""
    joined = " ".join(t for t in texts if t)
    for name, rx in _PATTERNS:
        if rx.search(joined):
            return name
    return None


def advisory_url(distro, cve_id):
    tpl = _ADVISORY.get(distro)
    return tpl.format(cve=cve_id) if tpl else None
