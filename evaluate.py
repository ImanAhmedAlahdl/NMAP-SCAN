"""Measures the accuracy of a finished scan against a known lab (ground truth).

Usage:
    python evaluate.py ground_truth.json            # latest finished scan of the target in the file
    python evaluate.py ground_truth.json --scan 12  # a specific scan
    python evaluate.py ground_truth.json --scan 12 --csv result.csv

ground_truth.json (you write it from the lab documentation, for example Metasploitable2):
{
  "target": "192.168.56.101",
  "services": [
    {"port": 21, "vulnerable": true,  "cves": ["CVE-2011-2523"]},
    {"port": 80, "vulnerable": false, "cves": []}
  ]
}
A service is "vulnerable" when the lab really has a known vulnerability in it.
"""
import argparse
import csv
import json
import sys

from pipeline import get_db
from reports import build_report

POSITIVE = ("confirmed", "potential")


def ratio(a, b):
    return a / b if b else None


def fmt(x):
    return "n/a" if x is None else f"{x * 100:.1f}%"


def evaluate(truth, report, duration=None):
    exp = {s["port"]: s for s in truth["services"]}
    found = {s["port"]: s for s in report["services"]}
    tp = fp = fn = tn = 0
    not_checked, missing = [], []
    cve_tp = cve_fp = cve_fn = 0
    rows = []
    for port in sorted(set(exp) | set(found)):
        e, f = exp.get(port), found.get(port)
        if f is None:
            if e and e["vulnerable"]:
                fn += 1
                missing.append(port)
                rows.append((port, "vulnerable", "port not found", "FN"))
            continue
        if f["status"] == "nvd_unavailable":
            not_checked.append(port)
            rows.append((port, "-", "not checked (NVD down)", "-"))
            continue
        pos = f["status"] in POSITIVE
        real = bool(e and e["vulnerable"])
        label = ("TP" if pos else "FN") if real else ("FP" if pos else "TN")
        tp += label == "TP"; fp += label == "FP"; fn += label == "FN"; tn += label == "TN"
        rows.append((port, "vulnerable" if real else "clean", f["status"], label))
        want = set(e["cves"]) if e else set()
        got = {c["id"] for c in f["cves"]}
        cve_tp += len(want & got); cve_fp += len(got - want); cve_fn += len(want - got)
    m = {
        "service_level": {"TP": tp, "FP": fp, "FN": fn, "TN": tn,
                          "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
                          "false_positive_rate": ratio(fp, fp + tn),
                          "false_negative_rate": ratio(fn, fn + tp)},
        "cve_level": {"TP": cve_tp, "FP": cve_fp, "FN": cve_fn,
                      "precision": ratio(cve_tp, cve_tp + cve_fp),
                      "recall": ratio(cve_tp, cve_tp + cve_fn)},
        "not_checked_ports": not_checked, "missed_ports": missing,
        "scan_seconds": duration,
    }
    return m, rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("truth")
    ap.add_argument("--scan", type=int)
    ap.add_argument("--csv")
    a = ap.parse_args()
    truth = json.load(open(a.truth, encoding="utf-8"))
    with get_db() as conn:
        if a.scan:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (a.scan,)).fetchone()
        else:
            row = conn.execute("SELECT * FROM scans WHERE target = ? AND status = 'done' "
                               "ORDER BY id DESC LIMIT 1", (truth["target"],)).fetchone()
    if row is None:
        sys.exit("No finished scan found for this target.")
    report = build_report(row["id"])
    dur = (row["finished_ts"] - row["started_ts"]) if row["finished_ts"] and row["started_ts"] else None
    m, rows = evaluate(truth, report, dur)
    s, c = m["service_level"], m["cve_level"]
    print(f"Scan #{row['id']} on {row['target']}")
    for r in rows:
        print(f"  port {r[0]:<6} truth={r[1]:<11} tool={r[2]:<24} {r[3]}")
    print(f"Service level: TP={s['TP']} FP={s['FP']} FN={s['FN']} TN={s['TN']}")
    print(f"  Precision={fmt(s['precision'])}  Recall={fmt(s['recall'])}  "
          f"FPR={fmt(s['false_positive_rate'])}  FNR={fmt(s['false_negative_rate'])}")
    print(f"CVE level:     TP={c['TP']} FP={c['FP']} FN={c['FN']}  "
          f"Precision={fmt(c['precision'])}  Recall={fmt(c['recall'])}")
    if m["not_checked_ports"]:
        print(f"Not checked (NVD down), excluded from the rates: {m['not_checked_ports']}")
    print("Scan time:", f"{dur:.0f} s" if dur else "n/a")
    if a.csv:
        with open(a.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["scan", "port", "truth", "tool", "result"])
            for r in rows:
                w.writerow([row["id"], *r])
            w.writerow([])
            for k, v in {**s, **{"cve_" + k: v for k, v in c.items()}, "seconds": dur}.items():
                w.writerow([k, v])


if __name__ == "__main__":
    main()
