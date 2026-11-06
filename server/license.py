"""Lisensi Open Core (trust-based signing).

Free tier : dashboard, project/target, scan manual, ekspor, CLI, 1 admin.
Premium   : jadwal scan, REST API + API key, notifikasi, multi-user,
            white-label (sembunyikan kredit footer).

Kunci ditandatangani HMAC-SHA256. Ini gerbang fitur (bukan DRM keras):
wajar untuk model open-core, namun bukan pengaman tanpa bobol —
hapus modul premium dari repo publik bila ingin proteksi lebih kuat.
"""
import base64
import hashlib
import hmac
import json
import time

from . import db

# Secret untuk penandatanganan kunci lisensi.
# Ganti nilai ini SEBELUM menjual (atau sebelum repo dipublikasikan).
SIGNING_SECRET = b"84bb5d492b38ec56c902fef0b7dc11c95658d41686d8d546919dbf810c4c2bda"

KEY_PREFIX = "P2S"
PREMIUM_TIERS = ("premium", "enterprise")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def make_license_key(tier="premium", expires_unix=0, note=""):
    """Buat kunci lisensi. Dipakai oleh make_license.py (penjual)."""
    payload = {
        "t": tier,
        "e": int(expires_unix or 0),
        "n": note[:64],
        "i": hashlib.sha256(str(time.time()).encode()).hexdigest()[:10],
    }
    body = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64url(hmac.new(SIGNING_SECRET, body.encode(), hashlib.sha256).digest())
    return f"{KEY_PREFIX}-{tier.upper()}-{body}.{sig}"


def verify_license_key(key):
    """Validasi kunci. Mengembalikan dict payload atau None."""
    if not key or not isinstance(key, str):
        return None
    key = key.strip()
    parts = key.split(".", 1)
    if len(parts) != 2:
        return None
    head, sig = parts
    # format: P2S-<TIER>-<body>.<sig> — HMAC hanya menutupi <body>
    if not head.startswith(KEY_PREFIX + "-"):
        return None
    rest = head[len(KEY_PREFIX) + 1:]
    tier_in_key, sep, body = rest.partition("-")
    if not sep or not body:
        return None
    expected = _b64url(
        hmac.new(SIGNING_SECRET, body.encode(), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(expected, sig):
        return None
    try:
        payload = json.loads(_b64url_decode(body))
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict) or payload.get("t") not in (
        "premium",
        "enterprise",
        "trial",
    ):
        return None
    if payload.get("t") != tier_in_key.lower():
        return None  # tier di prefix harus cocok dengan isi payload
    return payload


def license_status():
    """Status lisensi saat ini dari settings."""
    key = db.get_setting("license_key", "")
    if not key:
        return {
            "valid": False,
            "tier": "free",
            "premium": False,
            "reason": "Belum ada lisensi aktif.",
            "key_masked": "",
            "expires": None,
        }
    payload = verify_license_key(key)
    if not payload:
        return {
            "valid": False,
            "tier": "free",
            "premium": False,
            "reason": "Kunci lisensi tidak valid atau rusak.",
            "key_masked": mask_key(key),
            "expires": None,
        }
    expires = payload.get("e") or 0
    if expires and time.time() > expires:
        return {
            "valid": False,
            "tier": "free",
            "premium": False,
            "reason": "Lisensi sudah kedaluwarsa.",
            "key_masked": mask_key(key),
            "expires": expires,
        }
    return {
        "valid": True,
        "tier": payload.get("t", "premium"),
        "premium": payload.get("t") in PREMIUM_TIERS or payload.get("t") == "trial",
        "reason": "Lisensi aktif.",
        "key_masked": mask_key(key),
        "expires": expires or None,
        "note": payload.get("n", ""),
    }


def is_premium():
    return license_status()["premium"]


def mask_key(key):
    key = (key or "").strip()
    if len(key) <= 16:
        return key
    return key[:12] + "…" + key[-6:]


def activate(key):
    """Simpan kunci bila valid. Mengembalikan (ok, pesan)."""
    payload = verify_license_key(key)
    if not payload:
        return False, "Kunci lisensi tidak valid."
    expires = payload.get("e") or 0
    if expires and time.time() > expires:
        return False, "Kunci lisensi sudah kedaluwarsa."
    db.set_setting("license_key", key.strip())
    return True, f"Lisensi {payload.get('t')} aktif. Fitur premium terbuka."


def deactivate():
    db.set_setting("license_key", "")
    return True, "Lisensi dinonaktifkan. Kembali ke mode Free."
