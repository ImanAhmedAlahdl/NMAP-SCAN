import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
from nvd import nmap_cpe_to_nvd
from vendor import detect_distro, advisory_url
from nuclei_tags import tags_for
from nuclei_check import is_web_service
from reports import priority_level, assess_service, fixed_in
from evaluate import evaluate
from scope import normalize_entry


def test_cpe_conversion_uses_version():
    assert nmap_cpe_to_nvd("cpe:/a:openbsd:openssh:8.2p1", "8.2p1") == \
        "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*"


def test_cpe_without_version_uses_first_word():
    out = nmap_cpe_to_nvd("cpe:/a:apache:http_server", "2.4.49 ((Unix))")
    assert out and ":2.4.49:" in out


def test_cpe_without_any_version_is_none():
    assert nmap_cpe_to_nvd("cpe:/a:apache:http_server", "") is None


def test_distro_detection():
    assert detect_distro("8.2p1 Ubuntu 4ubuntu0.5") == "Ubuntu"
    assert detect_distro("1:7.4p1-10+deb9u7") in ("Debian", None)
    assert detect_distro("2.4.49") is None


def test_vendor_link_is_for_the_cve():
    assert "CVE-2024-1" in advisory_url("Ubuntu", "CVE-2024-1")
    assert advisory_url(None, "CVE-2024-1") is None


def test_tags():
    assert "ssh" in tags_for("ssh", "OpenSSH")
    assert "mysql" in tags_for("mysql", "MySQL")
    assert tags_for("unknown", "") == []


def test_web_detection():
    assert is_web_service("http", 8080)
    assert not is_web_service("ssh", 22)


def _item(cves=(), verified=(), ):
    return {"cves": list(cves), "verified": list(verified)}


def test_priority_kev_is_p1():
    lvl, _ = priority_level(_item([{"id": "CVE-1", "kev": True, "score": 5}]), "medium")
    assert lvl == 1


def test_priority_asset_importance_shifts():
    it = _item([{"id": "CVE-1", "kev": False, "score": 7.5}])
    assert priority_level(it, "medium")[0] == 3
    assert priority_level(it, "high")[0] == 2
    assert priority_level(it, "low")[0] == 4


def test_priority_none_without_findings():
    assert priority_level(_item(), "medium")[0] is None


def test_assess_marks_nvd_down_for_review():
    item = {"status": "nvd_unavailable", "backport_risk": False, "distro": None, "nvd_source": "failed"}
    row = {"nmap_conf": 10, "method": "probed", "cpe_raw": "cpe:/a:x:y:1"}
    conf, reasons = assess_service(item, row)
    assert reasons and conf == "-"


def test_assess_multiple_candidates():
    item = {"status": "potential", "backport_risk": False, "distro": None, "nvd_source": "live"}
    row = {"nmap_conf": 10, "method": "probed", "cpe_raw": "cpe:/a:a:b:1,cpe:/a:c:d:2"}
    conf, reasons = assess_service(item, row)
    assert any("more than one" in r for r in reasons) and conf == "Medium"


def test_evaluate_metrics():
    truth = {"services": [{"port": 21, "vulnerable": True, "cves": ["CVE-1"]},
                          {"port": 22, "vulnerable": False, "cves": []},
                          {"port": 80, "vulnerable": True, "cves": []},
                          {"port": 25, "vulnerable": False, "cves": []}]}
    rep = {"services": [
        {"port": 21, "status": "potential", "cves": [{"id": "CVE-1"}, {"id": "CVE-9"}]},
        {"port": 22, "status": "potential", "cves": [{"id": "CVE-5"}]},
        {"port": 80, "status": "no_known_cves", "cves": []},
        {"port": 25, "status": "no_known_cves", "cves": []}]}
    m, _ = evaluate(truth, rep, 10)
    s = m["service_level"]
    assert (s["TP"], s["FP"], s["FN"], s["TN"]) == (1, 1, 1, 1)
    assert s["precision"] == 0.5 and s["recall"] == 0.5
    assert m["cve_level"]["TP"] == 1 and m["cve_level"]["FP"] == 2


def test_evaluate_excludes_not_checked():
    truth = {"services": [{"port": 21, "vulnerable": True, "cves": []}]}
    rep = {"services": [{"port": 21, "status": "nvd_unavailable", "cves": []}]}
    m, _ = evaluate(truth, rep)
    assert m["service_level"]["FN"] == 0 and m["not_checked_ports"] == [21]
