"""Deteksi keberadaan modul premium pada instalasi ini.

Modul premium (`server/premium/`) sengaja TIDAK dipublikasikan ke repo
publik — hanya pelanggan yang menerima file modulnya. Core tetap berjalan
penuh tanpa modul: rute premium diganti halaman upsell oleh `server._locked`.
"""
import importlib.util


def premium_available() -> bool:
    """True bila package `server.premium` ada dan bisa dimuat."""
    try:
        spec = importlib.util.find_spec(f"{__name__.rsplit('.', 1)[0]}.premium")
        return spec is not None
    except (ImportError, ValueError, AttributeError):
        return False


# Dipakai sekali saat aplikasi dibuat; modul tidak berubah selama proses hidup.
AVAILABLE = premium_available()
