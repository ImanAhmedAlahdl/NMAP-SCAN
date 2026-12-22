import hmac
import json
import os
import secrets
import threading
import time
from datetime import timedelta
from functools import wraps
from flask import (Flask, render_template, request, redirect,
                   url_for, flash, jsonify, Response, session, g)
from markupsafe import Markup

import control
from audit import init_audit, log as audit_log, recent as audit_recent
from auth import (init_users, load_secret_key, user_count, get_user, check_login,
                  create_user, delete_user, list_users, set_blocked, active_admin_count,
                  seconds_locked, record_failure, clear_failures)
from scanner import (run_nmap, parse_nmap_xml, validate_target, build_scan_args,
                     estimate_nmap_seconds, SCAN_TYPES)
from scope import init_scope, check_scope, list_allowed, add_allowed, delete_allowed
from pipeline import (analyze_services, get_db, init_db, create_scan, finish_scan,
                      set_stage, set_stage_pct, stage_plan)
from reports import build_report, make_pdf, make_xlsx

app = Flask(__name__)
app.secret_key = load_secret_key()
app.permanent_session_lifetime = timedelta(hours=8)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
init_db()
init_users()
init_audit()
init_scope()

scan_lock = threading.Lock()  # only one scan at a time
MAX_SCANS_PER_HOUR = int(os.getenv("MAX_SCANS_PER_HOUR", "10"))   # per user, 0 = no limit
CRITICALITY = ("low", "medium", "high")

# ---------- Icons used by the templates (inline SVG, no external files) ----------
ICONS = {
    "zap": '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    "clock": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    "shield-check": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/>',
    "shield-lock": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><rect x="9" y="11" width="6" height="5" rx="1"/><path d="M10 11V9.5a2 2 0 0 1 4 0V11"/>',
    "target": '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
    "sliders": '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>',
    "play": '<polygon points="5 3 19 12 5 21 5 3"/>',
    "square": '<rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>',
    "download": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
    "eye": '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
    "file-text": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>',
    "info": '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
    "server": '<rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>',
    "hash": '<line x1="4" y1="9" x2="20" y2="9"/><line x1="4" y1="15" x2="20" y2="15"/><line x1="10" y1="3" x2="8" y2="21"/><line x1="16" y1="3" x2="14" y2="21"/>',
    "calendar": '<rect x="3" y="4" width="18" height="18" rx="2" ry="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/>',
    "alert": '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
    "help": '<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
    "check-circle": '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
    "user": '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
    "lock": '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    "log-in": '<path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><polyline points="10 17 15 12 10 7"/><line x1="15" y1="12" x2="3" y2="12"/>',
    "log-out": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>',
    "users": '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    "user-plus": '<path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="20" y1="8" x2="20" y2="14"/><line x1="23" y1="11" x2="17" y2="11"/>',
    "trash": '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>',
}


def icon(name, size=18):
    body = ICONS.get(name, "")
    return Markup(
        f'<svg class="ico" width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" '
        f'stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" '
        f'aria-hidden="true">{body}</svg>')


app.jinja_env.globals["icon"] = icon


def mark_cancelled(scan_id):
    with get_db() as conn:
        conn.execute(
            "UPDATE scans SET status = 'cancelled', error = 'Stopped by the user', "
            "stage = 'done' WHERE id = ?", (scan_id,))
        conn.commit()


def run_scan_job(scan_id, target, scan_args, use_nuclei, est_nmap, owner):
    """Runs in a background thread."""
    plan = stage_plan(use_nuclei)
    try:
        set_stage(scan_id, "nmap", *plan["nmap"], est=est_nmap)
        xml_path = run_nmap(target, out_file=f"scan_{scan_id}.xml",
                            scan_args=scan_args, scan_id=scan_id,
                            on_progress=lambda p: set_stage_pct(scan_id, p))
        analyze_services(target, parse_nmap_xml(xml_path),
                         scan_id=scan_id, use_nuclei=use_nuclei)
        if control.is_cancelled(scan_id):
            raise control.ScanCancelled()
        finish_scan(scan_id)
        audit_log("scan_finished", target, f"scan #{scan_id}", username=owner)
    except control.ScanCancelled:
        mark_cancelled(scan_id)
        audit_log("scan_cancelled", target, f"scan #{scan_id}", username=owner)
    except Exception as e:
        if control.is_cancelled(scan_id):
            mark_cancelled(scan_id)
            audit_log("scan_cancelled", target, f"scan #{scan_id}", username=owner)
        else:
            finish_scan(scan_id, error=str(e))
            audit_log("scan_failed", target, f"scan #{scan_id}: {e}", username=owner)
    finally:
        control.clear(scan_id)
        scan_lock.release()


def scans_last_hour(username):
    with get_db() as conn:
        return conn.execute("SELECT COUNT(*) FROM scans WHERE owner = ? AND started_ts > ?",
                            (username, time.time() - 3600)).fetchone()[0]


def reject_busy(target):
    """Another scan is running: refuse the request, record it in the audit log and ask the user to wait."""
    audit_log("scan_blocked", target, "scan already running")
    flash("A scan is already running. Please wait until it finishes.")
    return redirect(url_for("index"))


def is_admin():
    user = g.get("user")
    return bool(user and user["is_admin"])


def get_scan_row(scan_id):
    """The scan row when the current user may see it (its owner or an admin), otherwise None."""
    with get_db() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None or g.get("user") is None:
        return None
    if is_admin() or (row["owner"] and row["owner"] == g.user["username"]):
        return row
    return None


def compute_progress(row):
    """Progress 0-99 from the current stage; 100 when the scan is done."""
    if row["status"] == "done":
        return 100
    if not row["stage"] or row["stage_base"] is None:
        return 0
    base, span = row["stage_base"], row["stage_span"] or 0
    if row["stage_pct"] is not None:
        frac = row["stage_pct"] / 100
    else:
        est = row["stage_est"] or 0
        started = row["stage_start"] or time.time()
        t = (time.time() - started) / est if est else 0
        # up to 95% on schedule, then it creeps forward slowly while the stage runs late
        frac = t * 0.95 if t < 1 else 0.95 + 0.04 * (1 - 1 / t)
    return int(min(base + span * frac, 99))


def remaining_seconds(row, use_nuclei):
    """Estimated seconds left, based on the current stage."""
    if row["status"] == "done":
        return 0
    stage = row["stage"]
    if not stage:
        return row["estimate"]
    now = time.time()
    spent = now - (row["stage_start"] or now)
    later_nuclei = 600 if use_nuclei else 0
    if stage == "nmap":
        pct = row["stage_pct"]
        if pct is not None and pct >= 5:
            frac = pct / 100
            here = spent * (1 - frac) / frac
        else:
            here = max((row["stage_est"] or 60) - spent, 30)
        return here + 60 + later_nuclei
    if stage == "nvd":
        frac = (row["stage_pct"] or 0) / 100
        here = spent * (1 - frac) / frac if frac >= 0.1 else 60
        return here + later_nuclei
    if stage == "nuclei":
        left = (row["stage_est"] or 600) - spent
        return left if left > 0 else -1       # -1: running later than estimated
    return 0


@app.context_processor
def inject_current_scan():
    """Gives every page the running scan (if any) for the 'Current scan' item in the top bar."""
    if g.get("user") is None or not scan_lock.locked():
        return {"current_scan": None}
    try:
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE status = 'running' ORDER BY id DESC LIMIT 1"
            ).fetchone()
    except Exception:
        return {"current_scan": None}
    if row is None or not (is_admin() or row["owner"] == g.user["username"]):
        return {"current_scan": None}
    return {"current_scan": {"id": row["id"], "target": row["target"],
                             "progress": compute_progress(row)}}


@app.route("/api/current-scan")
def api_current_scan():
    return jsonify(inject_current_scan()["current_scan"] or {})


# ---------- Login, CSRF and permissions ----------
def get_csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = get_csrf_token


@app.context_processor
def inject_user():
    return {"current_user": g.get("user")}


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not g.get("user") or not g.user["is_admin"]:
            return "Admins only.", 403
        return f(*args, **kwargs)
    return wrapper


@app.before_request
def security_checks():
    if request.endpoint == "static":
        return None

    # 1) CSRF: every POST must carry the token of the session
    if request.method == "POST":
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        if not sent or not hmac.compare_digest(sent.encode(), session.get("csrf", "").encode()):
            return "Invalid or expired form. Go back, reload the page and try again.", 400

    # 2) First run: no users yet, create the admin
    if user_count() == 0:
        return None if request.endpoint == "setup" else redirect(url_for("setup"))
    if request.endpoint in ("login", "setup"):
        return None

    # 3) Everything else needs a logged-in user that still exists
    g.user = get_user(session.get("user"))
    if g.user is not None and g.user["blocked"]:
        # a blocked account loses access immediately, even with an open session
        audit_log("blocked_access", details="request refused: account is blocked",
                  username=g.user["username"])
        session.clear()
        g.user = None
        if request.path.startswith("/api/") or request.path.endswith("/status"):
            return jsonify({"error": "account blocked"}), 401
        flash("This account is blocked. Contact the administrator.")
        return redirect(url_for("login"))
    if g.user is None:
        session.pop("user", None)
        if request.path.startswith("/api/") or request.path.endswith("/status"):
            return jsonify({"error": "login required"}), 401
        return redirect(url_for("login"))
    return None


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if user_count() > 0:
        return redirect(url_for("login"))
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        try:
            if request.form.get("password") != request.form.get("confirm"):
                raise ValueError("Passwords do not match.")
            create_user(name, request.form.get("password", ""), is_admin=True)
        except ValueError as e:
            flash(str(e))
            return redirect(url_for("setup"))
        audit_log("setup_admin", details="first administrator created", username=name)
        return redirect(url_for("login"))
    return render_template("setup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if get_user(session.get("user")):
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip, uname = request.remote_addr or "?", username.lower()
        wait = max(seconds_locked(ip), seconds_locked(uname))
        if wait:
            audit_log("login_locked", details=f"too many failures for '{username[:32]}'", username=username[:32])
            flash(f"Too many failed attempts. Try again in {wait // 60 + 1} minute(s).")
            return redirect(url_for("login"))
        real_name = check_login(username, password)
        if real_name and get_user(real_name)["blocked"]:
            audit_log("login_blocked", details="correct password but the account is blocked",
                      username=real_name)
            flash("This account is blocked. Contact the administrator.")
            return redirect(url_for("login"))
        if real_name:
            clear_failures(ip)
            clear_failures(uname)
            session.clear()
            session.permanent = True
            session["user"] = real_name
            audit_log("login", username=real_name)
            return redirect(url_for("index"))
        record_failure(ip)
        record_failure(uname)
        audit_log("login_failed", details=f"wrong credentials for '{username[:32]}'", username=username[:32])
        flash("Incorrect username or password.")
        return redirect(url_for("login"))
    return render_template("login.html")


@app.route("/logout")
def logout():
    audit_log("logout")
    session.clear()
    return redirect(url_for("login"))


@app.route("/users", methods=["GET", "POST"])
@admin_required
def users():
    if request.method == "POST":
        try:
            if request.form.get("password") != request.form.get("confirm"):
                raise ValueError("Passwords do not match.")
            name = request.form.get("username", "").strip()
            make_admin = bool(request.form.get("is_admin"))
            create_user(name, request.form.get("password", ""), is_admin=make_admin)
            audit_log("user_added", name, "admin" if make_admin else "user")
            flash(f"User {name} was added.", "ok")
        except ValueError as e:
            flash(str(e))
        return redirect(url_for("users"))
    return render_template("users.html", users=list_users())


@app.route("/users/<int:user_id>/block", methods=["POST"])
@admin_required
def users_block(user_id):
    target = next((u for u in list_users() if u["id"] == user_id), None)
    if target is None:
        flash("Unknown user.")
    elif user_id == g.user["id"]:
        flash("You cannot block your own account.")
    elif target["is_admin"] and not target["blocked"] and active_admin_count(user_id) == 0:
        flash("You cannot block the last active administrator.")
    else:
        block = not target["blocked"]          # the same button blocks or unblocks
        set_blocked(user_id, block)
        audit_log("user_blocked" if block else "user_unblocked", target["username"])
        flash(f"User {target['username']} was {'blocked' if block else 'unblocked'}.", "ok")
    return redirect(url_for("users"))

@app.route("/scope", methods=["GET", "POST"])
@admin_required
def scope_page():
    if request.method == "POST":
        try:
            value = add_allowed(request.form.get("entry", ""), request.form.get("note", ""),
                                g.user["username"])
            audit_log("scope_added", value, request.form.get("note", "")[:200])
            flash(f"{value} was added to the allowed targets.", "ok")
        except ValueError as e:
            flash(str(e))
        return redirect(url_for("scope_page"))
    return render_template("scope.html", entries=list_allowed())


@app.route("/scope/<int:entry_id>/delete", methods=["POST"])
@admin_required
def scope_delete(entry_id):
    entry = next((e["entry"] for e in list_allowed() if e["id"] == entry_id), None)
    delete_allowed(entry_id)
    audit_log("scope_removed", entry)
    flash("Entry removed.", "ok")
    return redirect(url_for("scope_page"))


@app.route("/audit")
@admin_required
def audit_page():
    return render_template("audit.html", rows=audit_recent(300))


# ---------- Scans ----------
@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        username = g.user["username"]
        raw_target = request.form.get("target", "")[:255]
        if not request.form.get("consent"):
            audit_log("scan_blocked", raw_target, "authorization checkbox not confirmed")
            flash("You must confirm that you own the system or have permission to scan it.")
            return redirect(url_for("index"))
        try:
            target = validate_target(raw_target)
        except ValueError:
            audit_log("scan_blocked", raw_target, "invalid target")
            flash("Invalid target. Enter a valid IP address or domain name.")
            return redirect(url_for("index"))

        profile = request.form.get("profile", "quick")
        ports = request.form.get("ports", "")
        timing = request.form.get("timing", "3")
        try:
            scan_args = build_scan_args(profile, ports, timing)
        except ValueError as e:
            flash(str(e))
            return redirect(url_for("index"))
        use_nuclei = bool(request.form.get("nuclei"))
        criticality = request.form.get("criticality", "medium")
        if criticality not in CRITICALITY:
            criticality = "medium"

        # Scope control: private/lab addresses or targets an admin allow-listed
        allowed, reason = check_scope(target)
        if not allowed:
            audit_log("scan_blocked", target, f"out of scope: {reason}")
            flash(reason)
            return redirect(url_for("index"))

        # One scan at a time. Checked BEFORE the hourly limit, so a user who starts a second scan
        # while one is running is told the real reason (a scan is running) and not "limit reached".
        if scan_lock.locked():
            return reject_busy(target)

        # Rate limit per user
        if MAX_SCANS_PER_HOUR and scans_last_hour(username) >= MAX_SCANS_PER_HOUR:
            audit_log("scan_blocked", target, f"rate limit ({MAX_SCANS_PER_HOUR} scans per hour)")
            flash(f"Scan limit reached: {MAX_SCANS_PER_HOUR} scans per hour. Try again later.")
            return redirect(url_for("index"))

        # Take the lock for this scan (also covers two requests arriving at the same moment)
        if not scan_lock.acquire(blocking=False):
            return reject_busy(target)

        try:
            est_nmap = estimate_nmap_seconds(profile, ports, timing)
            estimate = est_nmap + 30 + (600 if use_nuclei else 0)
            options = {"ports": ports.replace(" ", "") if profile == "custom" else None,
                       "timing": timing if profile == "custom" else None,
                       "nuclei": use_nuclei, "criticality": criticality}
            scan_id = create_scan(target, profile, options, estimate, owner=username)
            audit_log("scan_started", target,
                      f"scan #{scan_id}, profile={profile}, ports={options['ports']}, "
                      f"nuclei={use_nuclei}, criticality={criticality}, authorization=confirmed")
            threading.Thread(target=run_scan_job,
                             args=(scan_id, target, scan_args, use_nuclei, est_nmap, username),
                             daemon=True).start()
        except Exception as e:
            scan_lock.release()
            flash(f"Could not start the scan: {e}")
            return redirect(url_for("index"))
        return redirect(url_for("scan_page", scan_id=scan_id))

    return render_template("index.html")


@app.route("/scan/<int:scan_id>")
def scan_page(scan_id):
    if get_scan_row(scan_id) is None:
        return "Scan not found", 404
    return render_template("status.html", scan_id=scan_id)


@app.route("/scan/<int:scan_id>/stop", methods=["POST"])
def stop_scan(scan_id):
    row = get_scan_row(scan_id)
    if row is None:
        return jsonify({"ok": False}), 404
    if row["status"] == "running":
        control.cancel(scan_id)
        audit_log("scan_stop_requested", row["target"], f"scan #{scan_id}")
    return jsonify({"ok": True})


@app.route("/scan/<int:scan_id>/status")
def scan_status(scan_id):
    row = get_scan_row(scan_id)
    if row is None:
        return jsonify({"status": "failed", "error": "Scan not found"}), 404
    try:
        opts = json.loads(row["options"] or "{}")
    except ValueError:
        opts = {}
    started = row["started_ts"] or time.time()
    return jsonify({
        "status": row["status"], "error": row["error"], "stage": row["stage"],
        "progress": compute_progress(row), "elapsed": time.time() - started,
        "estimate": row["estimate"],
        "remaining": remaining_seconds(row, opts.get("nuclei", True)),
        "target": row["target"],
        "profile": SCAN_TYPES.get(row["profile"], "Quick"),
        "ports": opts.get("ports"), "timing": opts.get("timing"),
        "nuclei": opts.get("nuclei", True),
    })


@app.route("/result/<int:scan_id>")
def result(scan_id):
    row = get_scan_row(scan_id)
    if row is None:
        return "Scan not found", 404
    if row["status"] != "done":
        return redirect(url_for("scan_page", scan_id=scan_id))
    return render_template("result.html", report=build_report(scan_id))


@app.route("/scan/<int:scan_id>/export.json")
def export_json(scan_id):
    if get_scan_row(scan_id) is None:
        return "Scan not found", 404
    report = build_report(scan_id)
    audit_log("export", f"scan #{scan_id}", "json")
    return Response(json.dumps(report, indent=2, ensure_ascii=False),
                    mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=scan_{scan_id}.json"})


@app.route("/scan/<int:scan_id>/export.pdf")
def export_pdf(scan_id):
    if get_scan_row(scan_id) is None:
        return "Scan not found", 404
    report = build_report(scan_id)
    try:
        pdf = make_pdf(report)
    except ImportError:
        return "PDF export needs the reportlab package. Run: pip install reportlab", 500
    audit_log("export", f"scan #{scan_id}", "pdf")
    return Response(pdf, mimetype="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename=scan_{scan_id}_report.pdf"})


@app.route("/scan/<int:scan_id>/export.xlsx")
def export_excel(scan_id):
    if get_scan_row(scan_id) is None:
        return "Scan not found", 404
    report = build_report(scan_id)
    try:
        xlsx = make_xlsx(report)
    except ImportError:
        return "Excel export needs the openpyxl package. Run: pip install openpyxl", 500
    audit_log("export", f"scan #{scan_id}", "xlsx")
    return Response(xlsx,
                    mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f"attachment; filename=scan_{scan_id}_report.xlsx"})


@app.route("/history")
def history():
    with get_db() as conn:
        scans = conn.execute("""
            SELECT s.id, s.target, s.created_at, s.owner,
                   COUNT(sv.id) AS ports,
                   SUM(CASE WHEN sv.status = 'potential' THEN 1 ELSE 0 END) AS potential
            FROM scans s LEFT JOIN services sv ON sv.scan_id = s.id
            WHERE (? = 1 OR s.owner = ?)
            GROUP BY s.id ORDER BY s.id DESC""",
            (1 if is_admin() else 0, g.user["username"])).fetchall()
    return render_template("history.html", scans=scans)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
