"""Factory aplikasi web PHP2Shell Guard (Flask)."""
import json
import secrets

from flask import Flask, abort, request, session

from . import db


def create_app(db_path=None, start_workers=True, testing=False):
    app = Flask(__name__)
    app.config["TESTING"] = testing

    if db_path:
        db.set_db_path(db_path)
    db.init_db()

    app.secret_key = db.get_setting("secret_key") or secrets.token_hex(32)
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 7,
    )
    # Ekstensi Jinja yang dipakai template (mis. {% do %})
    app.jinja_env.add_extension("jinja2.ext.do")

    from datetime import datetime, timezone

    @app.template_filter("localtime")
    def _localtime(value):
        """Tampilkan timestamp ISO (UTC/Z) dalam waktu lokal pengguna."""
        if not value:
            return "-"
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone().strftime("%d %b %Y %H:%M")
        except (ValueError, TypeError):
            return str(value)

    @app.template_filter("fromjson")
    def _fromjson(value):
        """Parse string JSON di template (aman bila kosong/rusak)."""
        if not value:
            return []
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            return []

    from . import auth, features, license as license_mod
    from .pages import pages

    app.register_blueprint(pages)

    # Modul premium dimuat otomatis bila file-nya ada (dipasok ke pelanggan);
    # tanpa modul, rute premium diganti halaman upsell oleh server._locked.
    if features.AVAILABLE:
        from . import premium as _premium

        _premium.register(app, start_workers=start_workers and not testing)
    else:
        from . import _locked

        _locked.register(app)

    @app.before_request
    def _before_request():
        # Perlindungan CSRF untuk semua POST form (rute /api memakai API key)
        if request.method == "POST" and not request.path.startswith("/api/"):
            expected = session.get("csrf_token")
            if not expected or request.form.get("csrf_token") != expected:
                abort(400, description=(
                    "Token keamanan (CSRF) tidak valid. "
                    "Muat ulang halaman lalu ulangi."
                ))
        auth.load_user()

    @app.context_processor
    def _inject_globals():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {
            "csrf_token": session["csrf_token"],
            "app_name": db.get_setting("app_name", "PHP2Shell Guard"),
            "lic": license_mod.license_status(),
            "footer_credit": db.get_setting("footer_credit", "1") == "1",
            "current_user": auth.current_user(),
            "premium_available": features.AVAILABLE,
            "verdict_labels": {
                "VULNERABLE": "RENTAN",
                "FIXED": "AMAN",
                "NO_SIGNAL": "TIDAK ADA SINYAL",
                "UNKNOWN": "TIDAK DIKETAHUI",
                "NOT_PHP": "PHP TIDAK TERDETEKSI",
                "INCONCLUSIVE": "TIDAK KONKLUSIF",
                "ERROR": "GAGAL",
            },
        }

    @app.errorhandler(404)
    def _not_found(err):
        from flask import render_template

        return render_template("error.html", code=404,
                               message="Halaman tidak ditemukan."), 404

    @app.errorhandler(403)
    def _forbidden(err):
        from flask import render_template

        return render_template("error.html", code=403,
                               message="Akses ditolak."), 403

    @app.errorhandler(400)
    def _bad_request(err):
        from flask import render_template

        message = getattr(err, "description", None) or "Permintaan tidak valid."
        return render_template("error.html", code=400, message=message), 400

    if start_workers and not testing:
        from . import jobs

        jobs.start_workers()

    return app
