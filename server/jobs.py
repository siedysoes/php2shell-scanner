"""Antrean scan latar belakang + penjadwal (thread scheduler).

Semua pekerjaan berjalan di thread daemon di dalam proses Flask —
cukup untuk self-hosted tim kecil/sedang tanpa dependensi berat.
"""
import json
import queue
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from . import db, notify

# Impor mesin scanner dari CLI (dipakai bersama)
try:
    from php2shell_scanner import build_summary, scan_target
except ImportError:  # pragma: no cover - fallback bila struktur berubah
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from php2shell_scanner import build_summary, scan_target

_queue = queue.Queue()
_started = False
_lock = threading.Lock()

WORKER_COUNT = 2
SCHEDULER_TICK = 20  # detik


# ---------------------------------------------------------------------------
# Pembuatan & pemuatan scan
# ---------------------------------------------------------------------------

def create_scan(project_id=None, mode="passive", user_id=None,
                trigger="manual", name="", ad_hoc_targets=None):
    """Insert scan berstatus queued lalu masukkan ke antrean."""
    scan_id = db.execute(
        "INSERT INTO scans(project_id,name,mode,status,trigger_type,"
        "triggered_by,ad_hoc_targets,created_at) VALUES(?,?,?,?,?,?,?,?)",
        (
            project_id,
            name or "",
            mode if mode in ("passive", "probe") else "passive",
            "queued",
            trigger,
            user_id,
            db.dumps(ad_hoc_targets) if ad_hoc_targets else None,
            db.utcnow(),
        ),
    )
    _queue.put(scan_id)
    return scan_id


def load_targets(scan):
    """Daftar URL untuk satu scan (project atau ad-hoc)."""
    if scan["ad_hoc_targets"]:
        urls = db.loads(scan["ad_hoc_targets"], []) or []
        return [u for u in urls if isinstance(u, str) and u.strip()]
    if scan["project_id"]:
        return [
            row["url"]
            for row in db.query(
                "SELECT url FROM targets WHERE project_id=? AND enabled=1 "
                "ORDER BY id",
                (scan["project_id"],),
            )
        ]
    return []


def scanner_options(scan):
    return SimpleNamespace(
        timeout=int(db.get_setting("scan_timeout", "60")),
        insecure=db.get_setting("tls_insecure", "0") == "1",
        follow_redirects=False,
        probe=scan["mode"] == "probe",
        sapi="auto",
        verbose=False,
    )


# ---------------------------------------------------------------------------
# Pelaksanaan scan
# ---------------------------------------------------------------------------

def _persist_result(scan_id, res):
    db.execute(
        "INSERT INTO scan_results(scan_id,target,verdict,php_version,sapi,"
        "reason,signals,evidence,duration_ms,checked_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            scan_id,
            res.get("target", ""),
            res.get("verdict", "ERROR"),
            res.get("php_version"),
            res.get("sapi"),
            res.get("reason") or res.get("error"),
            json.dumps(res.get("signals") or [], ensure_ascii=False),
            json.dumps(res.get("evidence") or {}, ensure_ascii=False)
            if res.get("evidence") else None,
            int(res.get("duration_ms") or 0),
            res.get("checked_at") or db.utcnow(),
        ),
    )


def run_scan(scan_id):
    row = db.query("SELECT * FROM scans WHERE id=?", (scan_id,), one=True)
    if not row or row["status"] not in ("queued", "running"):
        return
    scan = dict(row)

    db.execute(
        "UPDATE scans SET status='running', started_at=?, error=NULL WHERE id=?",
        (db.utcnow(), scan_id),
    )

    try:
        urls = load_targets(scan)
        if not urls:
            raise ValueError("Tidak ada target aktif untuk scan ini")

        db.execute(
            "UPDATE scans SET total_targets=? WHERE id=?", (len(urls), scan_id)
        )

        opts = scanner_options(scan)
        results = []
        vulnerable = 0
        completed = 0
        max_workers = min(10, len(urls))

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {
                pool.submit(scan_target, url, opts, None): url for url in urls
            }
            for future in as_completed(futures):
                url = futures[future]
                try:
                    res = future.result()
                except Exception as exc:  # target gagal tidak mematikan scan
                    res = {
                        "target": url,
                        "verdict": "ERROR",
                        "vulnerable": None,
                        "reason": f"kesalahan tak terduga: {exc}",
                        "signals": [],
                        "duration_ms": 0,
                        "checked_at": db.utcnow(),
                    }
                results.append(res)
                _persist_result(scan_id, res)
                completed += 1
                if res.get("verdict") == "VULNERABLE":
                    vulnerable += 1
                db.execute(
                    "UPDATE scans SET completed_targets=?, "
                    "vulnerable_count=? WHERE id=?",
                    (completed, vulnerable, scan_id),
                )

        summary = build_summary(results)
        db.execute(
            "UPDATE scans SET status='done', summary=?, finished_at=?, "
            "completed_targets=?, vulnerable_count=? WHERE id=?",
            (db.dumps(summary), db.utcnow(), completed, vulnerable, scan_id),
        )

        fresh = db.query("SELECT * FROM scans WHERE id=?", (scan_id,), one=True)
        try:
            notify.notify_scan(fresh, summary)
        except Exception as exc:  # notifikasi gagal bukan kegagalan scan
            db.log_action(None, "notify.error", f"scan#{scan_id}: {exc}")

        db.log_action(scan.get("triggered_by"), "scan.done",
                      f"scan#{scan_id} selesai: {vulnerable}/{len(urls)} rentan")

    except Exception as exc:
        db.execute(
            "UPDATE scans SET status='failed', error=?, finished_at=? WHERE id=?",
            (str(exc)[:1000], db.utcnow(), scan_id),
        )
        db.log_action(None, "scan.failed", f"scan#{scan_id}: {exc}")


def _worker_loop():
    while True:
        scan_id = _queue.get()
        try:
            run_scan(scan_id)
        except Exception as exc:  # jaring pengaman terakhir
            db.execute(
                "UPDATE scans SET status='failed', error=?, finished_at=? "
                "WHERE id=?",
                (f"worker error: {exc}"[:1000], db.utcnow(), scan_id),
            )
        finally:
            _queue.task_done()


# ---------------------------------------------------------------------------
# Penjadwal scan otomatis (fitur premium)
# ---------------------------------------------------------------------------

def _parse_daily(hhmm):
    """Waktu HH:MM (lokal) berikutnya -> datetime UTC aware."""
    try:
        hour, minute = (int(x) for x in str(hhmm).split(":"))
    except (ValueError, AttributeError):
        return None
    now_local = datetime.now().astimezone()
    candidate = now_local.replace(hour=hour, minute=minute, second=0,
                                  microsecond=0)
    if candidate <= now_local:
        candidate += timedelta(days=1)
    return candidate.astimezone(timezone.utc)


def compute_next(schedule):
    if schedule["interval_minutes"]:
        return (
            datetime.now(timezone.utc)
            + timedelta(minutes=int(schedule["interval_minutes"]))
        ).isoformat().replace("+00:00", "Z")
    if schedule["daily_time"]:
        nxt = _parse_daily(schedule["daily_time"])
        return nxt.isoformat().replace("+00:00", "Z") if nxt else None
    return None


def _scheduler_loop():
    while True:
        try:
            if _premium():
                _tick_scheduler()
        except Exception as exc:
            db.log_action(None, "scheduler.error", str(exc)[:300])
        time.sleep(SCHEDULER_TICK)


def _premium():
    from . import license as license_mod

    return license_mod.is_premium()


def _tick_scheduler():
    now_iso = db.utcnow()
    for row in db.query("SELECT * FROM schedules WHERE enabled=1"):
        if not row["next_run_at"]:
            db.execute(
                "UPDATE schedules SET next_run_at=? WHERE id=?",
                (compute_next(row), row["id"]),
            )
            continue
        if row["next_run_at"] > now_iso:
            continue
        # Waktunya jalankan
        scan_id = create_scan(
            project_id=row["project_id"],
            mode=row["mode"],
            trigger="schedule",
            name=f"Jadwal: {row['name']}",
        )
        db.execute(
            "UPDATE schedules SET last_run_at=?, next_run_at=? WHERE id=?",
            (now_iso, compute_next(row), row["id"]),
        )
        db.log_action(None, "schedule.run",
                      f"jadwal#{row['id']} -> scan#{scan_id}")


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------

def start_workers():
    """Mulai thread worker + scheduler (sekali per proses)."""
    global _started
    with _lock:
        if _started:
            return
        _started = True

        # Rescan antrian yang tertinggal saat proses mati mendadak
        for row in db.query(
            "SELECT id FROM scans WHERE status IN ('queued','running')"
        ):
            db.execute("UPDATE scans SET status='queued' WHERE id=?", (row["id"],))
            _queue.put(row["id"])

        for _ in range(WORKER_COUNT):
            threading.Thread(target=_worker_loop, daemon=True,
                             name="scan-worker").start()
        threading.Thread(target=_scheduler_loop, daemon=True,
                         name="scan-scheduler").start()


def queue_size():
    return _queue.qsize()


def is_running(scan_id):
    row = db.query("SELECT status FROM scans WHERE id=?", (scan_id,), one=True)
    return bool(row and row["status"] in ("queued", "running"))
