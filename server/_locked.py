"""Rute cadangan bila modul premium BELUM terpasang (open core).

Endpoint yang didaftarkan di sini identik dengan endpoint modul premium
(`premium.<nama_fungsi>`), sehingga `url_for()` pada template core tetap
sah. Pengunjung diarahkan ke halaman upsell — pintu jualan yang wajar
untuk model open core.
"""
from flask import Blueprint, flash, jsonify, redirect, url_for

# (method, rule, endpoint) — HARUS identik dengan server.premium.routes
_PAGE_RULES = [
    ("GET", "/schedules", "schedules_list"),
    ("POST", "/schedules", "schedule_create"),
    ("POST", "/schedules/<int:sid>/toggle", "schedule_toggle"),
    ("POST", "/schedules/<int:sid>/delete", "schedule_delete"),
    ("GET", "/users", "users_list"),
    ("POST", "/users", "user_create"),
    ("POST", "/users/<int:uid>/update", "user_update"),
    ("POST", "/users/<int:uid>/password", "user_reset_password"),
    ("POST", "/users/<int:uid>/delete", "user_delete"),
    ("POST", "/settings/apikeys", "apikey_create"),
    ("POST", "/settings/apikeys/<int:kid>/revoke", "apikey_revoke"),
    ("POST", "/settings/notifications", "notification_create"),
    ("POST", "/settings/notifications/<int:nid>/toggle", "notification_toggle"),
    ("POST", "/settings/notifications/<int:nid>/test", "notification_test"),
    ("POST", "/settings/notifications/<int:nid>/delete", "notification_delete"),
]

# (method, rule, endpoint) — endpoint HARUS identik dengan nama fungsi di
# server.premium.api (tak boleh mengandung titik — aturan Blueprint Flask)
_API_RULES = [
    ("GET", "/me", "me"),
    ("GET", "/stats", "stats"),
    ("POST", "/scans", "start_scan"),
    ("GET", "/scans", "list_scans"),
    ("GET", "/scans/<int:scan_id>", "scan_detail"),
    ("GET", "/scans/<int:scan_id>/results", "scan_results"),
    ("GET", "/findings", "findings"),
]

_LOCKED_MSG = (
    "Modul premium belum terpasang pada instalasi ini. "
    "Hubungi penjual untuk memperoleh file modul & kunci lisensinya."
)


def register(app):
    page_bp = Blueprint("premium", __name__)

    def locked(**_kwargs):
        flash(_LOCKED_MSG, "info")
        return redirect(url_for("pages.upsell"))

    for method, rule, endpoint in _PAGE_RULES:
        page_bp.add_url_rule(rule, endpoint, locked, methods=[method])
    app.register_blueprint(page_bp)

    api_bp = Blueprint("api", __name__, url_prefix="/api/v1")

    def locked_api(**_kwargs):
        return jsonify({"error": _LOCKED_MSG,
                        "upgrade": "/upsell"}), 402

    api_bp.add_url_rule("/health", "health", _health, methods=["GET"])
    for method, rule, endpoint in _API_RULES:
        api_bp.add_url_rule(rule, endpoint, locked_api, methods=[method])
    app.register_blueprint(api_bp)


def _health():
    """Endpoint kesehatan tetap publik walau modul premium absen."""
    from . import db, license as license_mod

    return jsonify({
        "status": "ok",
        "app": db.get_setting("app_name", "PHP2Shell Guard"),
        "version": "1.0.0",
        "license": license_mod.license_status()["tier"],
        "premium_module": False,
        "time": db.utcnow(),
    })
