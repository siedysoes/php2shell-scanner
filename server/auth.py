"""Autentikasi sesi, peran (role), dan penjaga rute."""
from functools import wraps

from flask import g, redirect, request, session, url_for

from . import db

ROLES = ("viewer", "analyst", "admin")
ROLE_LABEL = {"viewer": "Viewer", "analyst": "Analyst", "admin": "Admin"}


def load_user():
    """Dipanggil before_request: isi g.user dari sesi."""
    g.user = None
    uid = session.get("user_id")
    if not uid:
        return
    row = db.query(
        "SELECT id,username,email,role,is_active FROM users WHERE id=?",
        (uid,), one=True,
    )
    if row and row["is_active"]:
        g.user = row
    else:
        session.clear()


def current_user():
    return getattr(g, "user", None)


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            if request.path.startswith("/api/"):
                return {"error": "autentikasi dibutuhkan"}, 401
            return redirect(url_for("pages.login", next=request.path))
        return view(*args, **kwargs)

    return wrapper


def role_required(*roles):
    """Izinkan hanya peran tertentu (selain admin selalu lolos)."""

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                return redirect(url_for("pages.login", next=request.path))
            if user["role"] == "admin" or user["role"] in roles:
                return view(*args, **kwargs)
            if request.path.startswith("/api/"):
                return {"error": "izin tidak cukup"}, 403
            return (
                "<div style='padding:40px;font-family:sans-serif'>"
                "403 — peran Anda tidak memiliki akses ke halaman ini. "
                "<a href='/'>Kembali ke dashboard</a></div>",
                403,
            )

        return wrapper

    return decorator


admin_required = role_required()
analyst_required = role_required("analyst")


def check_password(row, password):
    from werkzeug.security import check_password_hash

    if not row or not row["is_active"]:
        return False
    return check_password_hash(row["password_hash"], password)


def set_password(user_id, password):
    from werkzeug.security import generate_password_hash

    db.execute(
        "UPDATE users SET password_hash=? WHERE id=?",
        (generate_password_hash(password), user_id),
    )
