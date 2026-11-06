"""Notifikasi saat scan menemukan target rentan: Email (SMTP) & Webhook."""
import json
import smtplib
import ssl
import urllib.request
from email.mime.text import MIMEText

from . import db

USER_AGENT = "PHP2Shell-Guard/1.0"


def build_payload(scan, summary):
    scan = dict(scan)  # sqlite3.Row tidak punya .get()
    vuln = []
    for row in db.query(
        "SELECT target,reason,php_version FROM scan_results "
        "WHERE scan_id=? AND verdict='VULNERABLE'",
        (scan["id"],),
    ):
        vuln.append(
            {
                "target": row["target"],
                "reason": row["reason"],
                "php_version": row["php_version"],
            }
        )
    return {
        "event": "scan.completed",
        "app": db.get_setting("app_name", "PHP2Shell Guard"),
        "scan_id": scan["id"],
        "name": scan["name"] or "",
        "mode": scan["mode"],
        "trigger": scan["trigger_type"],
        "total_targets": summary.get("total", 0),
        "vulnerable": summary.get("vulnerable", 0),
        "risk": summary.get("risk", "-"),
        "cves": summary.get("cves", []),
        "vulnerable_targets": vuln,
        "finished_at": scan.get("finished_at") or db.utcnow(),
    }


def send_webhook(config, payload):
    url = (config or {}).get("url", "").strip()
    if not url or not url.startswith(("http://", "https://")):
        raise ValueError("URL webhook tidak valid")
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            **({"Authorization": "Bearer " + config["token"]}
               if config.get("token") else {}),
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status >= 400:
            raise RuntimeError(f"webhook menjawab HTTP {resp.status}")
    return True


def send_email(config, subject, body_text):
    host = (config or {}).get("smtp_host", "").strip()
    if not host:
        raise ValueError("SMTP host belum diisi")
    port = int(config.get("smtp_port") or 587)
    to_addrs = [
        a.strip()
        for a in str(config.get("to", "")).replace(";", ",").split(",")
        if a.strip()
    ]
    if not to_addrs:
        raise ValueError("Alamat tujuan kosong")

    msg = MIMEText(body_text, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = config.get("from") or config.get("smtp_user") or "php2shell-guard"
    msg["To"] = ", ".join(to_addrs)

    context = ssl.create_default_context()
    with smtplib.SMTP(host, port, timeout=15) as server:
        if str(config.get("use_tls", "1")) in ("1", "true", "True"):
            server.starttls(context=context)
        user = config.get("smtp_user", "").strip()
        if user:
            server.login(user, config.get("smtp_pass", ""))
        server.sendmail(msg["From"], to_addrs, msg.as_string())
    return True


def format_email(scan, summary, payload):
    lines = [
        f"Scan '{payload['name'] or 'tanpa nama'}' selesai.",
        "",
        f"Total target : {payload['total_targets']}",
        f"Rentan       : {payload['vulnerable']}",
        f"Level risiko : {payload['risk']}",
        f"Mode         : {payload['mode']}",
        "",
        "Target rentan:",
    ]
    for item in payload["vulnerable_targets"]:
        lines.append(f"  - {item['target']}")
        if item.get("reason"):
            lines.append(f"    {item['reason']}")
    if not payload["vulnerable_targets"]:
        lines.append("  (tidak ada)")
    lines += [
        "",
        "CVE: " + ", ".join(payload["cves"]),
        f"Detail: lihat riwayat scan #{payload['scan_id']} di dashboard.",
    ]
    return "\n".join(lines)


def notify_scan(scan, summary):
    """Kirim notifikasi ke semua kanal aktif bila ada temuan rentan."""
    if not summary.get("vulnerable"):
        return []
    payload = build_payload(scan, summary)
    sent = []
    for row in db.query("SELECT * FROM notifications WHERE enabled=1"):
        cfg = db.loads(row["config"], {}) or {}
        try:
            if row["type"] == "webhook":
                send_webhook(cfg, payload)
            elif row["type"] == "email":
                send_email(
                    cfg,
                    f"[{payload['risk']}] {payload['vulnerable']} target rentan "
                    f"PHP2Shell terdeteksi",
                    format_email(scan, summary, payload),
                )
            sent.append(f"{row['type']}:{row['name'] or row['id']}")
        except Exception as exc:  # kanal gagal tidak boleh mematikan scan
            db.log_action(None, "notify.failed",
                          f"{row['type']}#{row['id']}: {exc}")
    return sent


def test_channel(row_or_type, config):
    """Uji coba satu kanal notifikasi dari halaman settings."""
    payload = {
        "event": "test",
        "app": db.get_setting("app_name", "PHP2Shell Guard"),
        "message": "Notifikasi uji dari PHP2Shell Guard.",
        "timestamp": db.utcnow(),
    }
    if isinstance(row_or_type, str):
        ntype = row_or_type
    else:
        ntype = row_or_type["type"]
    if ntype == "webhook":
        send_webhook(config, payload)
    else:
        send_email(
            config,
            "[Uji] Notifikasi PHP2Shell Guard",
            "Email uji berhasil dikirim dari PHP2Shell Guard.",
        )
    return True
