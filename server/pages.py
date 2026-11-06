"""Rute halaman HTML (dashboard, project, scan, jadwal, user, settings)."""
import hashlib
import json
import secrets
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from flask import (Blueprint, flash, jsonify, redirect, render_template,
                   request, send_file, session, url_for)
from werkzeug.security import generate_password_hash

from . import auth, db, jobs, license as license_mod, notify
from .auth import admin_required, analyst_required, current_user, login_required

pages = Blueprint("pages", __name__)

VERDICT_LABEL = {
    "VULNERABLE": "RENTAN",
    "FIXED": "AMAN",
    "NO_SIGNAL": "TIDAK ADA SINYAL",
    "UNKNOWN": "TIDAK DIKETAHUI",
    "NOT_PHP": "PHP TIDAK TERDETEKSI",
    "INCONCLUSIVE": "TIDAK KONKLUSIF",
    "ERROR": "GAGAL",
}


def _safe_next(target):
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("pages.dashboard")


# ---------------------------------------------------------------------------
# Autentikasi
# ---------------------------------------------------------------------------

@pages.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("pages.dashboard"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        row = db.query("SELECT * FROM users WHERE username=?", (username,),
                       one=True)
        if auth.check_password(row, password):
            session_id = row["id"]
            session.clear()
            session["user_id"] = session_id
            session.permanent = True
            db.execute("UPDATE users SET last_login=? WHERE id=?",
                       (db.utcnow(), session_id))
            db.log_action(session_id, "login", username)
            return redirect(_safe_next(request.args.get("next")))
        db.log_action(None, "login.failed", username)
        flash("Username atau password salah.", "error")
    return render_template("login.html")


@pages.post("/logout")
@login_required
def logout():
    user = current_user()
    if user:
        db.log_action(user["id"], "logout")
    session.clear()
    return redirect(url_for("pages.login"))


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@pages.get("/")
@login_required
def dashboard():
    conn = db.connect()
    try:
        cur = conn.cursor()
        n_projects = cur.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
        n_targets = cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(enabled),0) FROM targets"
        ).fetchone()
        n_scans = cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(status='done'),0), "
            "COALESCE(SUM(status IN ('queued','running')),0) FROM scans"
        ).fetchone()
        vuln_targets = cur.execute(
            "SELECT COUNT(*) FROM ("
            "  SELECT target, MAX(id) mid FROM scan_results GROUP BY target"
            ") x JOIN scan_results r ON r.id=x.mid "
            "WHERE r.verdict='VULNERABLE'"
        ).fetchone()[0]
        verdict_rows = cur.execute(
            "SELECT verdict, COUNT(*) n FROM ("
            "  SELECT target, MAX(id) mid FROM scan_results GROUP BY target"
            ") x JOIN scan_results r ON r.id=x.mid GROUP BY verdict"
        ).fetchall()

        since = (datetime.now(timezone.utc) - timedelta(days=13)).strftime(
            "%Y-%m-%d"
        )
        trend_rows = cur.execute(
            "SELECT substr(created_at,1,10) d, COUNT(*) n, "
            "COALESCE(SUM(vulnerable_count),0) v FROM scans "
            "WHERE status='done' AND substr(created_at,1,10)>=? "
            "GROUP BY d",
            (since,),
        ).fetchall()

        recent = cur.execute(
            "SELECT s.*, p.name project_name FROM scans s "
            "LEFT JOIN projects p ON p.id=s.project_id "
            "ORDER BY s.id DESC LIMIT 8"
        ).fetchall()
        running = cur.execute(
            "SELECT s.*, p.name project_name FROM scans s "
            "LEFT JOIN projects p ON p.id=s.project_id "
            "WHERE s.status IN ('queued','running') ORDER BY s.id DESC LIMIT 5"
        ).fetchall()
        latest_vuln = cur.execute(
            "SELECT r.target, r.reason, r.php_version, r.checked_at FROM ("
            "  SELECT target, MAX(id) mid FROM scan_results GROUP BY target"
            ") x JOIN scan_results r ON r.id=x.mid "
            "WHERE r.verdict='VULNERABLE' ORDER BY r.id DESC LIMIT 8"
        ).fetchall()
    finally:
        conn.close()

    # Rentangkan data tren 14 hari
    days, vuln_series, scan_series = [], [], []
    trend = {row["d"]: row for row in trend_rows}
    for i in range(14):
        day = (datetime.now(timezone.utc) - timedelta(days=13 - i)).strftime(
            "%Y-%m-%d"
        )
        days.append(day[5:])  # MM-DD
        row = trend.get(day)
        scan_series.append(row["n"] if row else 0)
        vuln_series.append(row["v"] if row else 0)

    verdict_map = {row["verdict"]: row["n"] for row in verdict_rows}
    risk = (
        "KRITIS" if verdict_map.get("VULNERABLE")
        else "AMAN" if verdict_map and not any(
            verdict_map.get(k) for k in ("UNKNOWN", "NO_SIGNAL",
                                         "INCONCLUSIVE", "ERROR"))
        else "PERLU VERIFIKASI"
    )

    return render_template(
        "dashboard.html",
        n_projects=n_projects,
        n_targets=n_targets[0],
        n_targets_enabled=n_targets[1],
        n_scans=n_scans[0],
        n_scans_done=n_scans[1],
        n_running=n_scans[2],
        vuln_targets=vuln_targets,
        risk=risk,
        verdict_map=verdict_map,
        verdict_label=VERDICT_LABEL,
        days=days,
        scan_series=scan_series,
        vuln_series=vuln_series,
        recent=[dict(r) for r in recent],
        running=[dict(r) for r in running],
        latest_vuln=[dict(r) for r in latest_vuln],
        projects=db.query("SELECT * FROM projects ORDER BY name"),
    )


# ---------------------------------------------------------------------------
# Scan manual (ad-hoc) dari dashboard
# ---------------------------------------------------------------------------

@pages.post("/scans/run")
@analyst_required
def run_adhoc_scan():
    urls = [
        u.strip()
        for u in (request.form.get("targets") or "").replace("\r", "").split("\n")
        if u.strip() and not u.strip().startswith("#")
    ]
    if not urls:
        flash("Masukkan minimal satu URL target.", "error")
        return redirect(url_for("pages.dashboard"))
    if len(urls) > 500:
        flash("Maksimal 500 target per scan.", "error")
        return redirect(url_for("pages.dashboard"))
    mode = request.form.get("mode", "passive")
    scan_id = jobs.create_scan(
        mode=mode if mode in ("passive", "probe") else "passive",
        user_id=current_user()["id"],
        trigger="manual",
        name=request.form.get("name") or "Scan manual",
        ad_hoc_targets=urls,
    )
    flash(f"Scan #{scan_id} masuk antrean ({len(urls)} target).", "ok")
    return redirect(url_for("pages.scan_detail", scan_id=scan_id))


# ---------------------------------------------------------------------------
# Projects & targets
# ---------------------------------------------------------------------------

@pages.get("/projects")
@login_required
def projects_list():
    rows = db.query(
        "SELECT p.*, COUNT(t.id) target_count, "
        "COALESCE(SUM(t.enabled),0) enabled_count "
        "FROM projects p LEFT JOIN targets t ON t.project_id=p.id "
        "GROUP BY p.id ORDER BY p.name"
    )
    return render_template("projects.html", projects=[dict(r) for r in rows])


@pages.post("/projects")
@analyst_required
def project_create():
    name = (request.form.get("name") or "").strip()
    if not name:
        flash("Nama project wajib diisi.", "error")
        return redirect(url_for("pages.projects_list"))
    pid = db.execute(
        "INSERT INTO projects(name,description,color,created_by,created_at) "
        "VALUES(?,?,?,?,?)",
        (
            name[:120],
            (request.form.get("description") or "")[:500],
            request.form.get("color") or "#38bdf8",
            current_user()["id"],
            db.utcnow(),
        ),
    )
    db.log_action(current_user()["id"], "project.create", name)
    # Impor target awal bila ada
    urls = [
        u.strip()
        for u in (request.form.get("targets") or "").replace("\r", "").split("\n")
        if u.strip() and not u.strip().startswith("#")
    ]
    for url in urls[:500]:
        db.execute(
            "INSERT OR IGNORE INTO targets(project_id,url,created_at) "
            "VALUES(?,?,?)",
            (pid, url, db.utcnow()),
        )
    flash(f"Project '{name}' dibuat.", "ok")
    return redirect(url_for("pages.project_detail", project_id=pid))


@pages.get("/projects/<int:project_id>")
@login_required
def project_detail(project_id):
    project = db.query("SELECT * FROM projects WHERE id=?", (project_id,),
                       one=True)
    if not project:
        flash("Project tidak ditemukan.", "error")
        return redirect(url_for("pages.projects_list"))
    targets = db.query(
        "SELECT * FROM targets WHERE project_id=? ORDER BY id", (project_id,)
    )
    scans = db.query(
        "SELECT * FROM scans WHERE project_id=? ORDER BY id DESC LIMIT 15",
        (project_id,),
    )
    # Status terakhir per target
    latest = {}
    for row in db.query(
        "SELECT r.target, r.verdict, r.php_version FROM scan_results r "
        "JOIN (SELECT target, MAX(id) mid FROM scan_results GROUP BY target) x "
        "ON x.mid=r.id"
    ):
        latest[row["target"]] = row
    return render_template(
        "project_detail.html",
        project=dict(project),
        targets=[dict(t) for t in targets],
        scans=[dict(s) for s in scans],
        latest=latest,
        verdict_label=VERDICT_LABEL,
    )


@pages.post("/projects/<int:project_id>")
@analyst_required
def project_update(project_id):
    project = db.query("SELECT * FROM projects WHERE id=?", (project_id,),
                       one=True)
    if not project:
        flash("Project tidak ditemukan.", "error")
        return redirect(url_for("pages.projects_list"))
    db.execute(
        "UPDATE projects SET name=?, description=?, color=? WHERE id=?",
        (
            (request.form.get("name") or project["name"])[:120],
            (request.form.get("description") or "")[:500],
            request.form.get("color") or project["color"],
            project_id,
        ),
    )
    flash("Project diperbarui.", "ok")
    return redirect(url_for("pages.project_detail", project_id=project_id))


@pages.post("/projects/<int:project_id>/delete")
@admin_required
def project_delete(project_id):
    db.execute("DELETE FROM projects WHERE id=?", (project_id,))
    db.log_action(current_user()["id"], "project.delete", project_id)
    flash("Project dihapus beserta target & riwayatnya.", "ok")
    return redirect(url_for("pages.projects_list"))


@pages.post("/projects/<int:project_id>/targets")
@analyst_required
def target_add(project_id):
    project = db.query("SELECT id FROM projects WHERE id=?", (project_id,),
                       one=True)
    if not project:
        flash("Project tidak ditemukan.", "error")
        return redirect(url_for("pages.projects_list"))
    urls = [
        u.strip()
        for u in (request.form.get("targets") or "").replace("\r", "").split("\n")
        if u.strip() and not u.strip().startswith("#")
    ]
    added = 0
    for url in urls[:500]:
        added += db.execute(
            "INSERT OR IGNORE INTO targets(project_id,url,label,tags,"
            "created_at) VALUES(?,?,?,?,?)",
            (
                project_id,
                url,
                (request.form.get("label") or "")[:80],
                (request.form.get("tags") or "")[:200],
                db.utcnow(),
            ),
        ) or 0
    flash(f"{added} target ditambahkan.", "ok" if added else "error")
    return redirect(url_for("pages.project_detail", project_id=project_id))


@pages.post("/targets/<int:target_id>/update")
@analyst_required
def target_update(target_id):
    row = db.query("SELECT * FROM targets WHERE id=?", (target_id,), one=True)
    if not row:
        flash("Target tidak ditemukan.", "error")
        return redirect(url_for("pages.projects_list"))
    enabled = 1 if request.form.get("enabled") == "1" else 0
    db.execute(
        "UPDATE targets SET label=?, tags=?, enabled=? WHERE id=?",
        (
            (request.form.get("label") or "")[:80],
            (request.form.get("tags") or "")[:200],
            enabled,
            target_id,
        ),
    )
    flash("Target diperbarui.", "ok")
    return redirect(url_for("pages.project_detail", project_id=row["project_id"]))


@pages.post("/targets/<int:target_id>/delete")
@analyst_required
def target_delete(target_id):
    row = db.query("SELECT * FROM targets WHERE id=?", (target_id,), one=True)
    if not row:
        flash("Target tidak ditemukan.", "error")
        return redirect(url_for("pages.projects_list"))
    db.execute("DELETE FROM targets WHERE id=?", (target_id,))
    flash("Target dihapus.", "ok")
    return redirect(url_for("pages.project_detail", project_id=row["project_id"]))


@pages.post("/projects/<int:project_id>/scan")
@analyst_required
def project_scan(project_id):
    project = db.query("SELECT id FROM projects WHERE id=?", (project_id,),
                       one=True)
    if not project:
        flash("Project tidak ditemukan.", "error")
        return redirect(url_for("pages.projects_list"))
    count = db.query(
        "SELECT COUNT(*) n FROM targets WHERE project_id=? AND enabled=1",
        (project_id,), one=True,
    )["n"]
    if not count:
        flash("Project belum punya target aktif.", "error")
        return redirect(url_for("pages.project_detail", project_id=project_id))
    mode = "probe" if request.form.get("mode") == "probe" else "passive"
    scan_id = jobs.create_scan(
        project_id=project_id,
        mode=mode,
        user_id=current_user()["id"],
        trigger="manual",
        name=f"Scan {project_id}",
    )
    db.log_action(current_user()["id"], "scan.start",
                  f"project#{project_id} mode={mode}")
    flash(f"Scan #{scan_id} dimulai untuk {count} target.", "ok")
    return redirect(url_for("pages.scan_detail", scan_id=scan_id))


# ---------------------------------------------------------------------------
# Riwayat & detail scan
# ---------------------------------------------------------------------------

@pages.get("/scans")
@login_required
def scans_list():
    page = max(int(request.args.get("page", 1) or 1), 1)
    per_page = 20
    status = request.args.get("status", "")
    where, args = [], []
    if status:
        where.append("s.status=?")
        args.append(status)
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    total = db.query(
        f"SELECT COUNT(*) n FROM scans s{where_sql}", tuple(args), one=True
    )["n"]
    rows = db.query(
        f"SELECT s.*, p.name project_name FROM scans s "
        f"LEFT JOIN projects p ON p.id=s.project_id{where_sql} "
        f"ORDER BY s.id DESC LIMIT ? OFFSET ?",
        tuple(args + [per_page, (page - 1) * per_page]),
    )
    pages_count = max((total + per_page - 1) // per_page, 1)
    return render_template(
        "scans.html",
        scans=[dict(r) for r in rows],
        page=page,
        pages_count=pages_count,
        total=total,
        status=status,
        verdict_label=VERDICT_LABEL,
    )


def _get_scan(scan_id):
    return db.query("SELECT * FROM scans WHERE id=?", (scan_id,), one=True)


@pages.get("/scans/<int:scan_id>")
@login_required
def scan_detail(scan_id):
    scan = _get_scan(scan_id)
    if not scan:
        flash("Scan tidak ditemukan.", "error")
        return redirect(url_for("pages.scans_list"))
    verdict = request.args.get("verdict", "")
    sql = "SELECT * FROM scan_results WHERE scan_id=?"
    args = [scan_id]
    if verdict:
        sql += " AND verdict=?"
        args.append(verdict)
    sql += " ORDER BY id"
    results = db.query(sql, tuple(args))
    project = None
    if scan["project_id"]:
        project = db.query("SELECT * FROM projects WHERE id=?",
                           (scan["project_id"],), one=True)
    summary = db.loads(scan["summary"])
    return render_template(
        "scan_detail.html",
        scan=dict(scan),
        results=[dict(r) for r in results],
        summary=summary,
        project=dict(project) if project else None,
        verdict=verdict,
        verdict_label=VERDICT_LABEL,
    )


@pages.get("/scans/<int:scan_id>/status")
@login_required
def scan_status(scan_id):
    scan = _get_scan(scan_id)
    if not scan:
        return jsonify({"error": "not found"}), 404
    latest = db.query(
        "SELECT id,target,verdict,php_version,sapi,reason,duration_ms "
        "FROM scan_results WHERE scan_id=? ORDER BY id DESC LIMIT 30",
        (scan_id,),
    )
    return jsonify({
        "status": scan["status"],
        "total": scan["total_targets"],
        "completed": scan["completed_targets"],
        "vulnerable": scan["vulnerable_count"],
        "error": scan["error"],
        "summary": db.loads(scan["summary"]),
        "latest": [dict(r) for r in latest],
    })


@pages.post("/scans/<int:scan_id>/delete")
@admin_required
def scan_delete(scan_id):
    db.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    db.log_action(current_user()["id"], "scan.delete", scan_id)
    flash(f"Scan #{scan_id} dihapus.", "ok")
    return redirect(url_for("pages.scans_list"))


def _result_dicts(scan_id):
    rows = db.query("SELECT * FROM scan_results WHERE scan_id=? ORDER BY id",
                    (scan_id,))
    return [{k: row[k] for k in row.keys()} for row in rows]


@pages.get("/scans/<int:scan_id>/export.json")
@login_required
def scan_export_json(scan_id):
    scan = _get_scan(scan_id)
    if not scan:
        flash("Scan tidak ditemukan.", "error")
        return redirect(url_for("pages.scans_list"))
    import json as _json

    payload = {
        "metadata": {
            "app": db.get_setting("app_name"),
            "scan_id": scan_id,
            "mode": scan["mode"],
            "status": scan["status"],
            "generated_at": db.utcnow(),
            "cves": ["CVE-2026-109618", "CVE-2026-109619", "CVE-2026-115560"],
        },
        "summary": db.loads(scan["summary"]),
        "results": _result_dicts(scan_id),
    }
    tmp = tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False, encoding="utf-8"
    )
    _json.dump(payload, tmp, indent=2, ensure_ascii=False)
    tmp.close()
    return send_file(
        tmp.name,
        as_attachment=True,
        download_name=f"php2shell-scan-{scan_id}.json",
    )


@pages.get("/scans/<int:scan_id>/export.html")
@login_required
def scan_export_html(scan_id):
    scan = _get_scan(scan_id)
    if not scan:
        flash("Scan tidak ditemukan.", "error")
        return redirect(url_for("pages.scans_list"))
    try:
        from php2shell_scanner import save_html
    except ImportError:
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from php2shell_scanner import save_html

    results = _result_dicts(scan_id)
    summary = db.loads(scan["summary"]) or {}
    if not summary:
        from php2shell_scanner import build_summary

        summary = build_summary(results)
    opts = SimpleNamespace(probe=scan["mode"] == "probe", sapi="auto")
    tmp = tempfile.NamedTemporaryFile(suffix=".html", delete=False)
    tmp.close()
    save_html(results, summary, opts, tmp.name)
    return send_file(
        tmp.name,
        as_attachment=True,
        download_name=f"php2shell-scan-{scan_id}.html",
    )


# ---------------------------------------------------------------------------
# Jadwal scan (premium)
# ---------------------------------------------------------------------------

@pages.get("/schedules")
@admin_required
def schedules_list():
    rows = db.query(
        "SELECT s.*, p.name project_name FROM schedules s "
        "LEFT JOIN projects p ON p.id=s.project_id ORDER BY s.id DESC"
    )
    return render_template(
        "schedules.html",
        schedules=[dict(r) for r in rows],
        premium=license_mod.is_premium(),
        projects=db.query("SELECT * FROM projects ORDER BY name"),
    )


@pages.post("/schedules")
@admin_required
def schedule_create():
    if not license_mod.is_premium():
        flash("Jadwal scan adalah fitur premium — aktifkan lisensi dulu.",
              "error")
        return redirect(url_for("pages.upsell"))
    name = (request.form.get("name") or "").strip()
    project_id = request.form.get("project_id") or None
    if not name or not project_id:
        flash("Nama dan project wajib dipilih.", "error")
        return redirect(url_for("pages.schedules_list"))
    interval = request.form.get("interval_minutes") or None
    daily = request.form.get("daily_time") or None
    if not interval and not daily:
        flash("Pilih interval harian/mingguan ATAU jam harian.", "error")
        return redirect(url_for("pages.schedules_list"))
    sid = db.execute(
        "INSERT INTO schedules(name,project_id,mode,interval_minutes,"
        "daily_time,notify_vulnerable,enabled,created_at) "
        "VALUES(?,?,?,?,?,?,1,?)",
        (
            name[:120],
            int(project_id),
            "probe" if request.form.get("mode") == "probe" else "passive",
            int(interval) if interval else None,
            daily if daily else None,
            1 if request.form.get("notify_vulnerable") else 0,
            db.utcnow(),
        ),
    )
    row = db.query("SELECT * FROM schedules WHERE id=?", (sid,), one=True)
    db.execute("UPDATE schedules SET next_run_at=? WHERE id=?",
               (jobs.compute_next(row), sid))
    flash(f"Jadwal '{name}' dibuat.", "ok")
    return redirect(url_for("pages.schedules_list"))


@pages.post("/schedules/<int:sid>/toggle")
@admin_required
def schedule_toggle(sid):
    if not license_mod.is_premium():
        flash("Fitur premium — aktifkan lisensi dulu.", "error")
        return redirect(url_for("pages.upsell"))
    row = db.query("SELECT * FROM schedules WHERE id=?", (sid,), one=True)
    if row:
        enabled = 0 if row["enabled"] else 1
        next_run = jobs.compute_next(row) if enabled else None
        db.execute(
            "UPDATE schedules SET enabled=?, next_run_at=? WHERE id=?",
            (enabled, next_run, sid),
        )
        flash("Jadwal diaktifkan." if enabled else "Jadwal dinonaktifkan.",
              "ok")
    return redirect(url_for("pages.schedules_list"))


@pages.post("/schedules/<int:sid>/delete")
@admin_required
def schedule_delete(sid):
    db.execute("DELETE FROM schedules WHERE id=?", (sid,))
    flash("Jadwal dihapus.", "ok")
    return redirect(url_for("pages.schedules_list"))


# ---------------------------------------------------------------------------
# Pengguna (admin, multi-user = premium)
# ---------------------------------------------------------------------------

@pages.get("/users")
@admin_required
def users_list():
    rows = db.query("SELECT * FROM users ORDER BY id")
    return render_template(
        "users.html",
        users=[dict(r) for r in rows],
        premium=license_mod.is_premium(),
        role_label=auth.ROLE_LABEL,
    )


@pages.post("/users")
@admin_required
def user_create():
    if not license_mod.is_premium():
        flash("Multi-user adalah fitur premium — aktifkan lisensi dulu.",
              "error")
        return redirect(url_for("pages.upsell"))
    username = (request.form.get("username") or "").strip().lower()
    password = request.form.get("password") or ""
    role = request.form.get("role", "analyst")
    if not username or len(password) < 8:
        flash("Username wajib & password minimal 8 karakter.", "error")
        return redirect(url_for("pages.users_list"))
    if role not in auth.ROLES:
        role = "analyst"
    try:
        db.execute(
            "INSERT INTO users(username,email,password_hash,role,created_at) "
            "VALUES(?,?,?,?,?)",
            (
                username,
                (request.form.get("email") or "")[:120],
                generate_password_hash(password),
                role,
                db.utcnow(),
            ),
        )
        db.log_action(current_user()["id"], "user.create", username)
        flash(f"Pengguna '{username}' dibuat.", "ok")
    except Exception:
        flash("Username sudah dipakai.", "error")
    return redirect(url_for("pages.users_list"))


@pages.post("/users/<int:uid>/update")
@admin_required
def user_update(uid):
    if not license_mod.is_premium():
        flash("Manajemen pengguna adalah fitur premium.", "error")
        return redirect(url_for("pages.upsell"))
    role = request.form.get("role")
    active = 1 if request.form.get("is_active") == "1" else 0
    if role in auth.ROLES:
        db.execute("UPDATE users SET role=?, is_active=? WHERE id=?",
                   (role, active, uid))
        flash("Pengguna diperbarui.", "ok")
    return redirect(url_for("pages.users_list"))


@pages.post("/users/<int:uid>/password")
@admin_required
def user_reset_password(uid):
    password = request.form.get("password") or ""
    if len(password) < 8:
        flash("Password minimal 8 karakter.", "error")
        return redirect(url_for("pages.users_list"))
    auth.set_password(uid, password)
    db.log_action(current_user()["id"], "user.reset_password", uid)
    flash("Password pengguna direset.", "ok")
    return redirect(url_for("pages.users_list"))


@pages.post("/users/<int:uid>/delete")
@admin_required
def user_delete(uid):
    if uid == current_user()["id"]:
        flash("Tidak bisa menghapus akun sendiri.", "error")
        return redirect(url_for("pages.users_list"))
    db.execute("DELETE FROM users WHERE id=?", (uid,))
    db.log_action(current_user()["id"], "user.delete", uid)
    flash("Pengguna dihapus.", "ok")
    return redirect(url_for("pages.users_list"))


# ---------------------------------------------------------------------------
# Settings: umum, password, API key, notifikasi, lisensi
# ---------------------------------------------------------------------------

@pages.get("/settings")
@admin_required
def settings():
    return render_template(
        "settings.html",
        app_name=db.get_setting("app_name", "PHP2Shell Guard"),
        scan_timeout=db.get_setting("scan_timeout", "60"),
        tls_insecure=db.get_setting("tls_insecure", "0"),
        footer_credit=db.get_setting("footer_credit", "1"),
        lic=license_mod.license_status(),
        api_keys=db.query(
            "SELECT k.*, u.username FROM api_keys k "
            "LEFT JOIN users u ON u.id=k.user_id ORDER BY k.id DESC"
        ),
        notifications=db.query(
            "SELECT * FROM notifications ORDER BY id DESC"
        ),
        premium=license_mod.is_premium(),
    )


@pages.post("/settings/general")
@admin_required
def settings_general():
    db.set_setting("app_name",
                   (request.form.get("app_name") or "PHP2Shell Guard")[:60])
    db.set_setting("scan_timeout",
                   str(max(5, min(int(request.form.get("scan_timeout") or 60),
                                  300))))
    db.set_setting("tls_insecure",
                   "1" if request.form.get("tls_insecure") == "1" else "0")
    if license_mod.is_premium():
        db.set_setting("footer_credit",
                       "1" if request.form.get("footer_credit") == "1" else "0")
    flash("Pengaturan umum disimpan.", "ok")
    return redirect(url_for("pages.settings"))


@pages.post("/settings/password")
@admin_required
def settings_password():
    old = request.form.get("old_password") or ""
    new = request.form.get("new_password") or ""
    user = db.query("SELECT * FROM users WHERE id=?",
                    (current_user()["id"],), one=True)
    if not auth.check_password(user, old):
        flash("Password lama salah.", "error")
    elif len(new) < 8:
        flash("Password baru minimal 8 karakter.", "error")
    else:
        auth.set_password(user["id"], new)
        flash("Password berhasil diganti.", "ok")
    return redirect(url_for("pages.settings"))


@pages.post("/settings/apikeys")
@admin_required
def apikey_create():
    if not license_mod.is_premium():
        flash("API key adalah fitur premium — aktifkan lisensi dulu.", "error")
        return redirect(url_for("pages.upsell"))
    import hashlib
    import secrets

    name = (request.form.get("name") or "API key")[:60]
    raw = "p2s_" + secrets.token_urlsafe(32)
    key_hash = hashlib.sha256(raw.encode()).hexdigest()
    kid = db.execute(
        "INSERT INTO api_keys(name,key_prefix,key_hash,user_id,created_at) "
        "VALUES(?,?,?,?,?)",
        (name, raw[:11] + "…", key_hash, current_user()["id"], db.utcnow()),
    )
    db.log_action(current_user()["id"], "apikey.create", name)
    # Kunci mentah hanya tampil sekali — simpan di sesi untuk template
    session["revealed_api_key"] = raw
    flash(f"API key '{name}' dibuat — salin sekarang, hanya tampil sekali.",
          "ok")
    return redirect(url_for("pages.settings") + "#apikeys")


@pages.post("/settings/apikeys/<int:kid>/revoke")
@admin_required
def apikey_revoke(kid):
    db.execute("UPDATE api_keys SET revoked=1 WHERE id=?", (kid,))
    flash("API key dicabut.", "ok")
    return redirect(url_for("pages.settings") + "#apikeys")


@pages.post("/settings/notifications")
@admin_required
def notification_create():
    if not license_mod.is_premium():
        flash("Notifikasi adalah fitur premium — aktifkan lisensi dulu.",
              "error")
        return redirect(url_for("pages.upsell"))
    ntype = request.form.get("type", "webhook")
    if ntype not in ("webhook", "email"):
        ntype = "webhook"
    if ntype == "webhook":
        config = {
            "url": (request.form.get("url") or "").strip(),
            "token": (request.form.get("token") or "").strip(),
        }
        if not config["url"]:
            flash("URL webhook wajib diisi.", "error")
            return redirect(url_for("pages.settings") + "#notifications")
    else:
        config = {
            "smtp_host": (request.form.get("smtp_host") or "").strip(),
            "smtp_port": int(request.form.get("smtp_port") or 587),
            "smtp_user": (request.form.get("smtp_user") or "").strip(),
            "smtp_pass": (request.form.get("smtp_pass") or "").strip(),
            "from": (request.form.get("from") or "").strip(),
            "to": (request.form.get("to") or "").strip(),
            "use_tls": "1" if request.form.get("use_tls") == "1" else "0",
        }
        if not config["smtp_host"]:
            flash("SMTP host wajib diisi.", "error")
            return redirect(url_for("pages.settings") + "#notifications")
    nid = db.execute(
        "INSERT INTO notifications(type,name,config,enabled,on_vulnerable,"
        "created_at) VALUES(?,?,?,1,1,?)",
        (ntype, (request.form.get("name") or ntype)[:60],
         db.dumps(config), db.utcnow()),
    )
    # Uji kirim otomatis bila diminta
    if request.form.get("test") == "1":
        try:
            notify.test_channel(ntype, config)
            flash("Kanal notifikasi tersimpan & uji kirim berhasil.", "ok")
        except Exception as exc:
            flash(f"Tersimpan, tetapi uji kirim gagal: {exc}", "error")
    else:
        flash("Kanal notifikasi tersimpan.", "ok")
    return redirect(url_for("pages.settings") + "#notifications")


@pages.post("/settings/notifications/<int:nid>/toggle")
@admin_required
def notification_toggle(nid):
    row = db.query("SELECT * FROM notifications WHERE id=?", (nid,), one=True)
    if row:
        db.execute("UPDATE notifications SET enabled=? WHERE id=?",
                   (0 if row["enabled"] else 1, nid))
        flash("Status kanal diperbarui.", "ok")
    return redirect(url_for("pages.settings") + "#notifications")


@pages.post("/settings/notifications/<int:nid>/test")
@admin_required
def notification_test(nid):
    row = db.query("SELECT * FROM notifications WHERE id=?", (nid,), one=True)
    if not row:
        flash("Kanal tidak ditemukan.", "error")
        return redirect(url_for("pages.settings") + "#notifications")
    try:
        notify.test_channel(row, db.loads(row["config"], {}))
        flash("Uji kirim berhasil.", "ok")
    except Exception as exc:
        flash(f"Uji kirim gagal: {exc}", "error")
    return redirect(url_for("pages.settings") + "#notifications")


@pages.post("/settings/notifications/<int:nid>/delete")
@admin_required
def notification_delete(nid):
    db.execute("DELETE FROM notifications WHERE id=?", (nid,))
    flash("Kanal notifikasi dihapus.", "ok")
    return redirect(url_for("pages.settings") + "#notifications")


@pages.post("/settings/license")
@admin_required
def license_activate():
    key = (request.form.get("license_key") or "").strip()
    ok, msg = license_mod.activate(key)
    flash(msg, "ok" if ok else "error")
    if ok:
        db.log_action(current_user()["id"], "license.activate",
                      license_mod.mask_key(key))
    return redirect(url_for("pages.settings") + "#lisensi")


@pages.post("/settings/license/deactivate")
@admin_required
def license_deactivate():
    _, msg = license_mod.deactivate()
    flash(msg, "ok")
    return redirect(url_for("pages.settings") + "#lisensi")


# ---------------------------------------------------------------------------
# Halaman upsell (open core)
# ---------------------------------------------------------------------------

@pages.get("/upsell")
@login_required
def upsell():
    return render_template(
        "upsell.html", lic=license_mod.license_status()
    )
