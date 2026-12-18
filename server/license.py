"""Lisensi Open Core (Ed25519 signing — tanda tangan asimetris).

Free tier : dashboard, project/target, scan manual, ekspor, CLI, 1 admin.
Premium   : jadwal scan, REST API + API key, notifikasi, multi-user,
            white-label (sembunyikan kredit footer).

Hanya PUBLIC KEY yang ada di kode ini — aman dipublikasikan ke repo publik.
PRIVATE KEY hanya ada di mesin penjual (`make_license.py`, repo privat
`php2shell-premium`), sehingga pembeli repo publik TIDAK bisa menerbitkan
kunci lisensi palsu.

Format kunci: P2S-<TIER>-<body-b64url>.<sig-ed25519-b64url>
"""
import base64
import json
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from . import db

# Public key (raw 32 byte, base64url tanpa padding). Ganti bila membuat
# pasangan kunci baru — private-nya disimpan di instance/license_private.pem
# (tidak ikut repo) dan disalin ke repo privat php2shell-premium.
LICENSE_PUBLIC_KEY = "7GIA1WiR2bNfnfDymQfdz4tyvQ3xW7fWKGAvosn6phY"

KEY_PREFIX = "P2S"
PREMIUM_TIERS = ("premium", "enterprise")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _public_key() -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(_b64url_decode(LICENSE_PUBLIC_KEY))


def verify_license_key(key):
    """Validasi kunci. Mengembalikan dict payload atau None."""
    if not key or not isinstance(key, str):
        return None
    key = key.strip()
    parts = key.split(".", 1)
    if len(parts) != 2:
        return None
    head, sig = parts
    # format: P2S-<TIER>-<body>.<sig> — tanda tangan hanya menutupi <body>
    if not head.startswith(KEY_PREFIX + "-"):
        return None
    rest = head[len(KEY_PREFIX) + 1:]
    tier_in_key, sep, body = rest.partition("-")
    if not sep or not body:
        return None
    try:
        _public_key().verify(_b64url_decode(sig), body.encode("ascii"))
    except (InvalidSignature, ValueError, TypeError):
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
