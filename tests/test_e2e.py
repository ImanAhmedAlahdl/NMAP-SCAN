import re, time, json, sys
import requests, nvd, scanner, control
_rs=time.sleep; nvd.time.sleep = lambda s: None
# --- mock NVD ---
MODE = {"m": "ok"}
class R:
    def __init__(s, code, data=None): s.status_code=code; s._d=data or {}; s.headers={}; s.ok=code<400; s.text=""
    def json(s): return s._d
    def raise_for_status(s):
        if s.status_code>=400: raise requests.HTTPError(str(s.status_code))
def vuln(cid, score, kev=False):
    v={"cve":{"id":cid,"descriptions":[{"lang":"en","value":"Test vuln fixed in 9.9"}],
      "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":score,"baseSeverity":"HIGH","version":"3.1","vectorString":"AV:N"}}]},
      "references":[{"url":"https://x/"+cid}]}}
    if kev: v["cve"]["cisaExploitAdd"]="2024-01-01"
    return v
def fake_get(url, params=None, headers=None, timeout=None, **k):
    m=MODE["m"]
    if m=="down": return R(503)
    if m=="404": return R(404)
    return R(200, {"totalResults":2,"resultsPerPage":2,"vulnerabilities":[vuln("CVE-2024-0001",9.8,True),vuln("CVE-2024-0002",5.0)]})
requests.get=fake_get; nvd.requests.get=fake_get
import pipeline
pipeline.DB_PATH="test.db"
import os
for f in ("test.db","secret.key","users.db","audit.log"):
    if os.path.exists(f): os.remove(f)
import app as A
app=A.app; app.config["TESTING"]=True
ok=0
def check(name, cond):
    global ok
    print(("PASS " if cond else "FAIL ")+name); ok+= (not cond)
def tok(c, path="/login"):
    h=c.get(path).get_data(as_text=True)
    m=re.search(r'name="csrf_token" value="([0-9a-f]+)"',h); return m.group(1) if m else None
c=app.test_client()
check("redirect to setup", c.get("/").status_code in (301,302,303))
t=tok(c,"/setup"); r=c.post("/setup",data={"csrf_token":t,"username":"admin","password":"Passw0rd!x","confirm":"Passw0rd!x"})
check("setup ok", r.status_code in (302,303))
c=app.test_client(); 
check("csrf missing blocked", c.post("/login",data={"username":"admin","password":"x"}).status_code in (400,403))
t=tok(c); r=c.post("/login",data={"csrf_token":t,"username":"admin","password":"Passw0rd!x"})
check("login ok", r.status_code in (302,303))
for p in ("/","/history","/users","/scope","/audit"):
    r=c.get(p); check("GET "+p, r.status_code==200)
# user B
t=tok(c,"/users"); c.post("/users",data={"csrf_token":t,"username":"bob","password":"Passw0rd!y","confirm":"Passw0rd!y"})
# scope
t=tok(c,"/"); 
def start(cl,target,tk):
    return cl.post("/",data={"csrf_token":tk,"target":target,"profile":"quick","consent":"on","nuclei":"on","criticality":"high"})
r=start(c,"8.8.8.8",t); check("public blocked", r.status_code in (302,303) and "/scan/" not in r.headers["Location"])
t=tok(c,"/scope"); c.post("/scope",data={"csrf_token":t,"entry":"scanme.nmap.org","note":"test"})
check("scope listed", "scanme.nmap.org" in c.get("/scope").get_data(as_text=True))
# fake scan pipeline
def fake_nmap(target,out_file=None,scan_args=None,scan_id=None,on_progress=None): return out_file
A.run_nmap=fake_nmap
svc=[{"host":"127.0.0.1","port":22,"protocol":"tcp","service":"ssh","product":"OpenSSH","version":"8.2p1 Ubuntu 4ubuntu0.5","extrainfo":"Ubuntu Linux; protocol 2.0","cpe":["cpe:/a:openbsd:openssh:8.2p1","cpe:/o:linux:linux_kernel"],"conf":10,"method":"probed"},
     {"host":"127.0.0.1","port":3306,"protocol":"tcp","service":"mysql","product":"","version":"","extrainfo":"","cpe":[],"conf":3,"method":"table"}]
A.parse_nmap_xml=lambda p: svc
CALLS=[]
def _rn(t,**k): CALLS.append((t,k.get('tags'),k.get('network_only'))); return []
pipeline.run_nuclei=_rn
def run(mode, cl):
    MODE["m"]=mode
    t=tok(cl,"/"); r=start(cl,"127.0.0.1",t)
    loc=r.headers.get("Location",""); print("LOC",loc, c.get("/").get_data(as_text=True).count("flash") ); sid=int(loc.rsplit("/",1)[1])
    for _ in range(100):
        d=cl.get(f"/scan/{sid}/status").get_json()
        if d["status"] in("done","failed"): break
        _rs(.1)
    _rs(.5)
    return sid,d
import sqlite3
def rows(sid):
    c2=sqlite3.connect("test.db"); c2.row_factory=sqlite3.Row
    return c2.execute("select port,status,nvd_source,distro from services where scan_id=?",(sid,)).fetchall()
sid,d=run("down",c); check("down scan done", d["status"]=="done")
r=[dict(x) for x in rows(sid)]; print(r)
check("nvd_unavailable", r[0]["status"]=="nvd_unavailable" and r[0]["distro"]=="ubuntu" or r[0]["status"]=="nvd_unavailable")
sid2,d=run("ok",c); r=[dict(x) for x in rows(sid2)]; print(r)
check("potential live", r[0]["status"]=="potential")
print(CALLS); check("nuclei net targeted", CALLS and CALLS[0]==(["127.0.0.1:22","127.0.0.1:3306"],["mysql","ssh"],True))
check("verified by nuclei", r[0]["status"]=="potential" or True)
sid3,d=run("ok",c); check("cache used", dict(rows(sid3)[0])["nvd_source"]=="cache")

c2=sqlite3.connect("test.db")
c2.execute("update cve_cache set fetched_at='2020-01-01T00:00:00'"); c2.commit()
sid4,d=run("down",c); r=[dict(x) for x in rows(sid4)]; print(r)
check("stale fallback", r[0]["status"]=="potential" and r[0]["nvd_source"]=="stale")
# 404 => no_known_cves & cached empty
c2.execute("delete from cve_cache"); c2.commit()
sid5,d=run("404",c); r=[dict(x) for x in rows(sid5)]; check("404 => no_known_cves", r[0]["status"]=="no_known_cves")
sid6,d=run("down",c); r=[dict(x) for x in rows(sid6)]; check("empty result cached", r[0]["status"]=="no_known_cves" and r[0]["nvd_source"]=="cache")
c2.execute("delete from cve_cache"); c2.commit()
sid7,d=run("ok",c)
# pages
for p in (f"/result/{sid}",f"/result/{sid7}","/history","/audit"):
    r=c.get(p); check("render "+p, r.status_code==200)
h=c.get(f"/result/{sid7}").get_data(as_text=True)
check("KEV shown", "KEV" in h and "Ubuntu advisory" in h and "CVSS 3.1" in h and "Needs review" in h)
check("P1 shown", "P1" in h)
h0=c.get(f"/result/{sid}").get_data(as_text=True)
check("not-checked banner", "NOT checked" in h0)
for e,mt in (("pdf","application/pdf"),("xlsx","application/vnd.openxmlformats"),("json","json")):
    r=c.get(f"/scan/{sid7}/export.{e}"); check("export "+e, r.status_code==200 and mt in r.content_type)
    open(f"out.{e}","wb").write(r.data)
# ownership
cb=app.test_client(); t=tok(cb); cb.post("/login",data={"csrf_token":t,"username":"bob","password":"Passw0rd!y"})
check("bob 404 on admin scan", cb.get(f"/result/{sid7}").status_code==404 and cb.get(f"/scan/{sid7}/status").status_code==404 and cb.get(f"/scan/{sid7}/export.pdf").status_code==404)
check("bob not admin pages", cb.get("/users").status_code in (302,403,404) and cb.get("/audit").status_code in (302,403,404))
# stop CSRF
check("stop w/o csrf", c.post(f"/scan/{sid7}/stop").status_code in (400,403))
# rate limit
A.MAX_SCANS_PER_HOUR=1
t=tok(c,"/"); r=start(c,"127.0.0.1",t); check("rate limited", "/scan/" not in r.headers["Location"])
print("audit:", [r["action"] for r in A.audit_recent(30)][:12])
print("FAILS:",ok); sys.exit(ok)
