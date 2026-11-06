"""REST API v1 (fitur premium) — autentikasi via API key.

Contoh:
  curl -H "X-API-Key: p2s_..." http://127.0.0.1:5000/api/v1/scans
  curl -X POST -H "X-API-Key: p2s_..." -H "Content-Type: application/json" \
       -d '{"targets":["https://example.com"],"mode":"passive"}' \
       http://127.0.0.1:5000/api/v1/scans
"""
import hashlib
import json
import time
from functools import wraps

from flask import Blueprint, jsonify, request

from . import db, jobs, license as license_mod

api = Blueprint("api", __name__, url_prefix="/api/v1")

RATE_LIMIT_PER_MIN = 120
_rate = {}  # key_hash -> (window_start, count)


def _client_key():
    key = request.headers.get("X-API-Key", "").strip()
    if not key:
        auth = request.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            key = auth[7:].strip()
    if not key:
        key = (request.args.get("api_key") or "").strip()
    return key


def _hash_key(key):
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _rate_limit(key_hash):
    now = int(time.time() // 60)
    window, count = _rate.get(key_hash, (now, 0))
    if window != now:
        window, count = now, 0
    count += 1
    _rate[key_hash] = (window, count)
    return count <= RATE_LIMIT_PER_MIN


def require_api_key(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not license_mod.is_premium():
            return jsonify({
                "error": "REST API adalah fitur premium.",
                "upgrade": "Aktifkan lisensi di menu Settings → Lisensi.",
            }), 402

        key = _client_key()
        if not key:
            return jsonify({"error": "API key tidak ditemukan. "
                            "Kirim header X-API-Key."}), 401

        key_hash = _hash_key(key)
        row = db.query(
            "SELECT k.*, u.username FROM api_keys k "
            "LEFT JOIN users u ON u.id=k.user_id "
            "WHERE k.key_hash=? AND k.revoked=0",
            (key_hash,), one=True,
        )
        if not row:
            return jsonify({"error": "API key tidak valid atau dicabut."}), 401

        if not _rate_limit(key_hash):
            return jsonify({"error": "Rate limit terlampaui "
                            f"(maks {RATE_LIMIT_PER_MIN}/menit)."}), 429

        db.execute(
            "UPDATE api_keys SET last_used=? WHERE id=?", (db.utcnow(), row["id"])
        )
        request.api_key = row
        return view(*args, **kwargs)

    return wrapper


def _json_body():
    if not request.data:
        return {}
    try:
        body = request.get_json(silent=True)
    except Exception:
        body = None
    if body is None:
        return None
    return body if isinstance(body, dict) else None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@api.get("/health")
def health():
    return jsonify({
        "status": "ok",
        "app": db.get_setting("app_name", "PHP2Shell Guard"),
        "version": "1.0.0",
        "license": license_mod.license_status()["tier"],
        "time": db.utcnow(),
    })


@api.get("/me")
@require_api_key
def me():
    key = request.api_key
    return jsonify({
        "name": key["name"],
        "owner": key["username"],
        "created_at": key["created_at"],
        "last_used": key["last_used"],
        "rate_limit_per_min": RATE_LIMIT_PER_MIN,
    })


@api.get("/stats")
@require_api_key
def stats():
    totals = db.query(
        "SELECT COUNT(*) targets, "
        "SUM(CASE WHEN enabled=1 THEN 1 ELSE 0 END) enabled FROM targets",
        one=True,
    )
    scans = db.query(
        "SELECT COUNT(*) total, SUM(CASE WHEN status='done' THEN 1 ELSE 0 END) done "
        "FROM scans",
        one=True,
    )
    vuln = db.query(
        "SELECT COUNT(DISTINCT target) n FROM scan_results "
        "WHERE verdict='VULNERABLE'",
        one=True,
    )
    return jsonify({
        "projects": db.query("SELECT COUNT(*) n FROM projects", one=True)["n"],
        "targets": totals["targets"] or 0,
        "scans": scans["total"] or 0,
        "scans_done": scans["done"] or 0,
        "vulnerable_targets": vuln["n"] or 0,
    })


@api.get("/projects")
@require_api_key
def projects():
    rows = db.query(
        "SELECT p.*, COUNT(t.id) target_count FROM projects p "
        "LEFT JOIN targets t ON t.project_id=p.id "
        "GROUP BY p.id ORDER BY p.name"
    )
    return jsonify({
        "projects": [
            {
                "id": r["id"],
                "name": r["name"],
                "description": r["description"],
                "targets": r["target_count"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
    })


@api.post("/scans")
@require_api_key
def start_scan():
    body = _json_body()
    if body is None:
        return jsonify({"error": "Body JSON tidak valid."}), 400

    mode = body.get("mode", "passive")
    if mode not in ("passive", "probe"):
        return jsonify({"error": "mode harus 'passive' atau 'probe'."}), 400

    project_id = body.get("project_id")
    ad_hoc = None
    if project_id:
        project = db.query(
            "SELECT id FROM projects WHERE id=?", (project_id,), one=True
        )
        if not project:
            return jsonify({"error": "Project tidak ditemukan."}), 404
        enabled = db.query(
            "SELECT COUNT(*) n FROM targets WHERE project_id=? AND enabled=1",
            (project_id,), one=True,
        )["n"]
        if not enabled:
            return jsonify({"error": "Project tidak punya target aktif."}), 400
    else:
        targets = body.get("targets") or []
        if not isinstance(targets, list) or not targets:
            return jsonify({
                "error": "Butuh 'targets' (list URL) atau 'project_id'."
            }), 400
        if len(targets) > 500:
            return jsonify({"error": "Maks 500 target per scan."}), 400
        ad_hoc = [str(t).strip() for t in targets if str(t).strip()]

    scan_id = jobs.create_scan(
        project_id=project_id,
        mode=mode,
        trigger="api",
        name=str(body.get("name") or "API scan")[:120],
        ad_hoc_targets=ad_hoc,
    )
    return jsonify({
        "scan_id": scan_id,
        "status": "queued",
        "status_url": f"/api/v1/scans/{scan_id}",
    }), 202


@api.get("/scans")
@require_api_key
def list_scans():
    limit = min(int(request.args.get("limit", 20)), 100)
    offset = max(int(request.args.get("offset", 0)), 0)
    status = request.args.get("status", "")
    sql = "SELECT * FROM scans"
    args = []
    if status:
        sql += " WHERE status=?"
        args.append(status)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    args += [limit, offset]
    rows = db.query(sql, tuple(args))
    return jsonify({"scans": [_scan_json(r) for r in rows]})


@api.get("/scans/<int:scan_id>")
@require_api_key
def scan_detail(scan_id):
    row = db.query("SELECT * FROM scans WHERE id=?", (scan_id,), one=True)
    if not row:
        return jsonify({"error": "Scan tidak ditemukan."}), 404
    data = _scan_json(row)
    data["results"] = [
        _result_json(r)
        for r in db.query(
            "SELECT * FROM scan_results WHERE scan_id=? ORDER BY id", (scan_id,)
        )
    ]
    return jsonify(data)


@api.get("/scans/<int:scan_id>/results")
@require_api_key
def scan_results(scan_id):
    row = db.query("SELECT id FROM scans WHERE id=?", (scan_id,), one=True)
    if not row:
        return jsonify({"error": "Scan tidak ditemukan."}), 404
    verdict = request.args.get("verdict", "")
    limit = min(int(request.args.get("limit", 100)), 500)
    offset = max(int(request.args.get("offset", 0)), 0)
    sql = "SELECT * FROM scan_results WHERE scan_id=?"
    args = [scan_id]
    if verdict:
        sql += " AND verdict=?"
        args.append(verdict)
    sql += " ORDER BY id LIMIT ? OFFSET ?"
    args += [limit, offset]
    return jsonify({
        "results": [_result_json(r) for r in db.query(sql, tuple(args))]
    })


@api.get("/findings")
@require_api_key
def findings():
    """Hasil terbaru per target; default hanya yang RENTAN."""
    verdict = request.args.get("verdict", "VULNERABLE")
    limit = min(int(request.args.get("limit", 50)), 200)
    rows = db.query(
        "SELECT r.* FROM scan_results r "
        "JOIN (SELECT target, MAX(id) mid FROM scan_results GROUP BY target) x "
        "ON x.mid=r.id WHERE r.verdict=? ORDER BY r.id DESC LIMIT ?",
        (verdict, limit),
    )
    return jsonify({"findings": [_result_json(r) for r in rows]})


def _scan_json(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "project_id": row["project_id"],
        "mode": row["mode"],
        "status": row["status"],
        "trigger": row["trigger_type"],
        "total_targets": row["total_targets"],
        "completed_targets": row["completed_targets"],
        "vulnerable_count": row["vulnerable_count"],
        "summary": db.loads(row["summary"]),
        "error": row["error"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "created_at": row["created_at"],
    }


def _result_json(row):
    return {
        "target": row["target"],
        "verdict": row["verdict"],
        "php_version": row["php_version"],
        "sapi": row["sapi"],
        "reason": row["reason"],
        "signals": db.loads(row["signals"], []),
        "duration_ms": row["duration_ms"],
        "checked_at": row["checked_at"],
    }
