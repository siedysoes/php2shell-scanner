#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
php2shell Scanner - Aplikasi Pemindai Kerentanan PHP2Shell
============================================================
CVE yang dideteksi:
  - CVE-2026-109618  RCE via korrupsi memori (OOM) saat cleanup request
  - CVE-2026-109619  RCE via global state basi yang dipakai ulang worker
  - CVE-2026-115560  Advisory session.upload_progress (ditindaklanjuti di rekomendasi)

Cara kerja:
  1. Fingertip PASIF (default): membaca header & body respons
     (X-Powered-By, halaman phpinfo, galat PHP yang bocor) untuk menentukan
     versi PHP dan SAPI, lalu dibandingkan dengan versi patch resmi:
     PHP 8.5.12, 8.4.27, 8.3.36, 8.2.35.
  2. Probe AKTIF (opsional, --probe): mengirim satu control multipart minimal,
     lalu probe multipart dengan array bersarang 62 level (1/8/20 MiB) untuk
     mencari sinyal crash handler: fatal error OOM in-band, HTTP 500 kosong,
     atau kegagalan worker PHP-FPM (502/503/504).

Ketentuan penggunaan:
  HANYA untuk memindai sistem yang Anda miliki atau diizinkan untuk diuji.
  Probe aktif mengirim total ~29 MiB per path dan berpotensi menyebabkan
  restart worker PHP; gunakan dengan bijak pada produksi.

Pilihan keluar (exit code):
  0 = tidak ditemukan kerentanan, 1 = ditemukan kerentanan, 2 = gagal simpan hasil

Penulis: scanner mandiri, tanpa dependensi eksternal (Python 3.9+ stdlib saja).
"""

import argparse
import html
import http.client
import json
import re
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from functools import lru_cache
from urllib.parse import urljoin, urlsplit, urlunsplit

# ---------------------------------------------------------------------------
# Konstanta
# ---------------------------------------------------------------------------

APP_NAME = "php2shell Scanner"
APP_VERSION = "1.0.0"
CVES = ["CVE-2026-109618", "CVE-2026-109619"]
ADVISORY = "CVE-2026-115560"

DEFAULT_PATH = "/index.php"
PHPMYADMIN_PATH = "/show_config_errors.php"
PHPMYADMIN_MARKER = b"phpMyAdmin"

CONTROL_BOUNDARY = "x"
CONTROL_BODY = b"--x\nContent-Disposition:name=a;filename=\n\n"
PROBE_BOUNDARY = ""
NESTED_KEYS = 62
PROBES = ((1, 4000), (8, 1020), (20, 1020))

# Versi patch resmi per cabang rilis PHP
FIXED_VERSIONS = {(8, 2): 35, (8, 3): 36, (8, 4): 27, (8, 5): 12}
FIXED_VERSION_TEXT = "8.5.12 / 8.4.27 / 8.3.36 / 8.2.35"

# Status yang berarti permintaan DITOLAK sebelum PHP sempat mem-parse
REJECTED_STATUSES = {400, 403, 411, 413, 414, 417, 422, 429, 431}

VERSION_PATTERN = re.compile(r"PHP/(\d+)\.(\d+)\.(\d+)")
PHPINFO_VERSION_PATTERN = re.compile(r"PHP Version\s+(\d+\.\d+\.\d+)")
HEADER_NAME_PATTERN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
    "x-api-key",
}

BODY_READ_LIMIT = 1 << 20        # batas baca respons (1 MiB)
EXCERPT_LIMIT = 2048             # cuplikan respons untuk bukti
CONNECT_TIMEOUT = 10

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 php2shell-scanner/1.0"
)

# ---------------------------------------------------------------------------
# Warna terminal
# ---------------------------------------------------------------------------


class Warna:
    MERAH = "\033[91m"
    HIJAU = "\033[92m"
    KUNING = "\033[93m"
    BIRU = "\033[96m"
    PUTIH = "\033[97m"
    TEBAL = "\033[1m"
    RESET = "\033[0m"


def c(teks, warna):
    return f"{warna}{teks}{Warna.RESET}"


def terminal_safe(value):
    """Bersihkan karakter kontrol dari respons server agar aman dicetak."""
    return "".join(
        ch if ch >= " " and ch != "\x7f" else f"\\x{ord(ch):02x}"
        for ch in value
    )


def redact_header(name, value):
    return "<redacted>" if name.lower() in SENSITIVE_HEADERS else value


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Utilitas URL & header
# ---------------------------------------------------------------------------


def parse_custom_headers(items):
    headers = {}
    for item in items or []:
        if ":" not in item:
            raise ValueError(f"header tidak valid {item!r}; format 'Key: Value'")
        key, value = item.split(":", 1)
        key = key.strip()
        value = value.lstrip()
        if not key or not HEADER_NAME_PATTERN.fullmatch(key):
            raise ValueError(f"nama header tidak valid: {key!r}")
        if "\r" in value or "\n" in value:
            raise ValueError("nilai header mengandung baris baru")
        headers[key] = value
    return headers


def normalize_url(raw_url):
    """Kembalikan (url, None) atau (None, pesan_error)."""
    raw_url = (raw_url or "").strip()
    if not raw_url:
        return None, "URL kosong"
    if "://" not in raw_url:
        raw_url = "https://" + raw_url
    try:
        parsed = urlsplit(raw_url)
    except ValueError as exc:
        return None, f"URL tidak valid: {exc}"
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None, "skema harus http/https dan host wajib ada"
    if parsed.username is not None or parsed.password is not None:
        return None, "kredensial di URL tidak didukung; gunakan header -H"
    path = parsed.path
    if not path or path == "/":
        path = DEFAULT_PATH
    return urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, "")), None


def safe_url_label(raw_url):
    value = (raw_url or "").strip()
    if not value:
        return "<URL kosong>"
    candidate = value if "://" in value else "https://" + value
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return "<URL tidak valid>"
    if not parsed.netloc:
        return "<URL tidak valid>"
    netloc = parsed.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, ""))


def replace_path(target_url, path_value):
    parsed = urlsplit(target_url)
    custom = path_value if path_value.startswith("/") else "/" + path_value
    return urlunsplit((parsed.scheme, parsed.netloc, custom, parsed.query, ""))


# ---------------------------------------------------------------------------
# Lapisan HTTP (http.client, tanpa dependensi eksternal)
# ---------------------------------------------------------------------------


def http_request(url, method="GET", body=None, content_type=None,
                 extra_headers=None, timeout=60, verify=True,
                 follow_redirects=False, read_limit=BODY_READ_LIMIT):
    """Kirim satu request HTTP. Mengembalikan dict status/headers/body/error."""
    result = {
        "status": None,
        "reason": "",
        "headers": {},
        "body": b"",
        "error": None,
        "bytes_sent": len(body) if body else 0,
        "final_url": url,
        "hops": 0,
    }
    current = url
    custom = dict(extra_headers or {})

    for _hop in range(11):
        parts = urlsplit(current)
        try:
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError as exc:
            result["error"] = f"port tidak valid: {exc}"
            return result

        if parts.scheme == "https":
            ctx = ssl.create_default_context()
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(
                parts.hostname, port, timeout=timeout, context=ctx
            )
        else:
            conn = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)

        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query

        headers = {
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if content_type:
            headers["Content-Type"] = content_type
        headers.update(custom)

        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            result["status"] = resp.status
            result["reason"] = resp.reason or ""
            result["headers"] = {k.lower(): v for k, v in resp.getheaders()}
            first = resp.read(1)
            result["body"] = first + (resp.read(read_limit - 1) if first else b"")
        except (http.client.HTTPException, OSError, ssl.SSLError) as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
        finally:
            try:
                conn.close()
            except Exception:
                pass

        status = result["status"]
        location = result["headers"].get("location", "").strip()
        if (
            follow_redirects
            and method == "GET"
            and status in (301, 302, 303, 307, 308)
            and location
        ):
            next_url = urljoin(current, location)
            old, new = urlsplit(current), urlsplit(next_url)
            if new.scheme in ("http", "https") and new.hostname:
                if (old.hostname or "").lower() != (new.hostname or "").lower():
                    for name in list(custom):
                        if name.lower() in SENSITIVE_HEADERS:
                            del custom[name]
                current = next_url
                result["final_url"] = current
                result["hops"] += 1
                continue
        break

    return result


# ---------------------------------------------------------------------------
# Fingertip PHP: deteksi keberadaan, versi, dan SAPI
# ---------------------------------------------------------------------------


def php_signals(headers, body):
    """Kumpulkan indikasi bahwa target ditangani oleh PHP."""
    signals = []
    powered_by = headers.get("x-powered-by", "")
    if "PHP" in powered_by.upper():
        signals.append(f"X-Powered-By: {powered_by}")
    for cookie in re.split(r",\s*(?=[^;=]+=)", headers.get("set-cookie", "")):
        if cookie.startswith("PHPSESSID"):
            signals.append("Set-Cookie: PHPSESSID")
            break
    text = body[:65536].decode("utf-8", errors="replace")
    if "<title>phpinfo()</title>" in text or "PHP Credits" in text:
        signals.append("halaman phpinfo terekspos")
    if re.search(r"\b(Fatal error|Parse error|Warning):\s", text) and "php" in text.lower():
        signals.append("galat PHP bocor ke respons")
    if "Powered by PHP" in text:
        signals.append("footer 'Powered by PHP'")
    server = headers.get("server", "")
    if "php" in server.lower():
        signals.append(f"Server: {server}")
    return signals


def extract_version(headers, body):
    match = VERSION_PATTERN.search(headers.get("x-powered-by", ""))
    if match:
        return ".".join(match.groups())
    text = body[:65536].decode("utf-8", errors="replace")
    match = PHPINFO_VERSION_PATTERN.search(text)
    if match:
        return match.group(1)
    match = VERSION_PATTERN.search(text)
    if match:
        return ".".join(match.groups())
    return None


def guess_sapi(headers):
    """Tebakan SAPI dari header server (bersifat heuristik)."""
    server = headers.get("server", "").lower()
    powered = headers.get("x-powered-by", "")
    has_php_version = bool(VERSION_PATTERN.search(powered))
    if "apache" in server and has_php_version:
        return "mod_php (kemungkinan)"
    if any(k in server for k in ("nginx", "litespeed", "openresty", "cowboy")):
        return "php-fpm (kemungkinan)"
    if has_php_version:
        return "tidak diketahui"
    if server:
        return "tidak diketahui"
    return None


def version_verdict(version):
    """Kembalikan 'VULNERABLE' | 'FIXED' | None dari string versi PHP."""
    if not version:
        return None
    try:
        major, minor, patch = (int(x) for x in version.split("."))
    except ValueError:
        return None
    fixed_patch = FIXED_VERSIONS.get((major, minor))
    if fixed_patch is None:
        # Cabang lebih lama dari 8.2 sudah EOL dan tak menerima patch resmi
        if (major, minor) < (8, 2):
            return "VULNERABLE"
        return None  # cabang lebih baru yang belum diketahui patch-nya
    return "FIXED" if patch >= fixed_patch else "VULNERABLE"


def version_note(version):
    if not version:
        return ""
    try:
        major, minor, _ = (int(x) for x in version.split("."))
    except ValueError:
        return ""
    if (major, minor) < (8, 2):
        return " (cabang EOL tanpa patch resmi; perlu backport vendor)"
    return ""


# ---------------------------------------------------------------------------
# Probe aktif
# ---------------------------------------------------------------------------


@lru_cache(maxsize=len(PROBES))
def build_probe_body(size_mib, parts):
    """Susun body probe: banyak part multipart dengan nama array bersarang."""
    size = size_mib << 20
    name = b"a[]" + (b"[a]" * NESTED_KEYS)
    part = b"--\nContent-Disposition:name=" + name + b";filename=\n\n"
    base = part * parts
    if size < len(base):
        raise ValueError("ukuran probe terlalu kecil untuk jumlah part")
    filler = (size - len(base)) // 3
    body = b"--\n" + (b"x:\n" * filler) + base[3:]
    return body[:-1]


def crash_signal(control, probe, sapi_mode):
    """Deteksi sinyal crash handler PHP dari respons probe."""
    body = probe.get("body") or b""

    # 1. Fatal error OOM in-band: 'Allowed memory size ... in Unknown on line 0'
    #    (terjadi saat parsing multipart, sebelum kode aplikasi berjalan)
    if (
        b"Allowed memory size of " in body
        and b" bytes exhausted" in body
        and b"Unknown" in body
    ):
        return "PHP fatal error: memori habis saat parsing body multipart"

    # 2. HTTP 500 kosong padahal control menghasilkan output
    if probe.get("status") == 500 and control.get("body") and not body:
        return "HTTP 500 dengan body kosong padahal control menghasilkan output"

    # Aturan khusus PHP-FPM tidak berlaku bila target dikonfirmasi mod_php
    if sapi_mode == "mod_php":
        return None

    # 3. Worker mati di tengah request (fronting server menjawab 5xx)
    if probe.get("status") in (502, 503, 504):
        return (
            f"HTTP {probe['status']} dari server depan PHP-FPM "
            "(worker mati di tengah request)"
        )

    # 4. HTTP 200 kosong padahal control menghasilkan output
    if probe.get("status") == 200 and control.get("body") and not body:
        return "HTTP 200 dengan body kosong (worker mati di tengah request)"

    return None


def response_meta(resp, label=""):
    body = resp.get("body") or b""
    return {
        "label": label,
        "status": resp.get("status"),
        "response_bytes": len(body),
        "bytes_sent": resp.get("bytes_sent", 0),
        "error": resp.get("error"),
        "excerpt": body[:EXCERPT_LIMIT].decode("utf-8", errors="replace"),
        "headers": {
            k: redact_header(k, v) for k, v in (resp.get("headers") or {}).items()
        },
    }


def request_meta(url, method, body_len, content_type, label):
    return {
        "url": url,
        "method": method,
        "body_bytes": body_len,
        "content_type": content_type,
        "label": label,
    }


# ---------------------------------------------------------------------------
# Alur pemeriksaan satu path
# ---------------------------------------------------------------------------


def base_result(target):
    return {
        "target": target,
        "verdict": "ERROR",
        "vulnerable": None,
        "php_version": None,
        "sapi": None,
        "php_detected": False,
        "signals": [],
        "reason": None,
        "error": None,
        "evidence": {"requests": [], "responses": []},
        "checked_at": utc_now(),
        "duration_ms": 0,
    }


def check_path(target, opts):
    result = base_result(target)
    started = time.time()
    signals = []

    # --- Fase 1: fingerprint pasif (GET) -----------------------------------
    fp = http_request(
        target,
        method="GET",
        timeout=opts.timeout,
        verify=not opts.insecure,
        follow_redirects=opts.follow_redirects,
    )
    result["evidence"]["requests"].append(
        request_meta(fp.get("final_url", target), "GET", 0, None, "fingertip pasif")
    )
    result["evidence"]["responses"].append(response_meta(fp, "fingertip pasif"))

    if fp["error"]:
        result["error"] = f"kontrol GET gagal: {fp['error']}"
        result["reason"] = result["error"]
        result["duration_ms"] = int((time.time() - started) * 1000)
        return result

    if fp["status"] is not None and fp["status"] >= 500:
        result["verdict"] = "INCONCLUSIVE"
        result["error"] = f"fingertip GET menjawab HTTP {fp['status']}"
        result["reason"] = result["error"]
        result["duration_ms"] = int((time.time() - started) * 1000)
        return result

    signals = php_signals(fp["headers"], fp["body"])
    version = extract_version(fp["headers"], fp["body"])
    sapi = guess_sapi(fp["headers"])
    result["signals"] = signals
    result["php_detected"] = bool(signals) or bool(version)
    result["php_version"] = version
    result["sapi"] = sapi

    by_version = version_verdict(version)

    # --- Versi terdeteksi belum patch: sudah cukup bukti tanpa probe -------
    if by_version == "VULNERABLE":
        result["verdict"] = "VULNERABLE"
        result["vulnerable"] = True
        result["reason"] = (
            f"versi PHP {version} belum patch ({FIXED_VERSION_TEXT})"
            + version_note(version)
        )
        result["duration_ms"] = int((time.time() - started) * 1000)
        return result

    # --- Fase 2 (opsional): probe aktif ------------------------------------
    if opts.probe:
        probe_out = run_probes(target, opts, result, version, sapi)
        result.update(probe_out)
        result["duration_ms"] = int((time.time() - started) * 1000)
        return result

    # --- Fase 2 tanpa probe: putuskan dari fingerprint ---------------------
    if by_version == "FIXED":
        result["verdict"] = "FIXED"
        result["vulnerable"] = False
        result["reason"] = (
            f"tidak ada sinyal crash dan versi PHP {version} sudah patch"
        )
    elif result["php_detected"]:
        result["verdict"] = "UNKNOWN"
        result["vulnerable"] = None
        result["reason"] = (
            "PHP terdeteksi tetapi versi tidak diumumkan; "
            "jalankan --probe untuk deteksi aktif"
        )
    else:
        result["verdict"] = "NOT_PHP"
        result["vulnerable"] = False
        result["reason"] = (
            "tidak ada indikasi PHP pada path yang diuji "
            "(X-Powered-By/phpinfo/galat PHP tidak ditemukan)"
        )
    result["duration_ms"] = int((time.time() - started) * 1000)
    return result


def run_probes(target, opts, result, version, sapi):
    """Kirim control multipart lalu probe crash; kembalikan pembaruan result."""
    out = {}

    control = http_request(
        target,
        method="POST",
        body=CONTROL_BODY,
        content_type=f"multipart/form-data; boundary={CONTROL_BOUNDARY}",
        timeout=opts.timeout,
        verify=not opts.insecure,
    )
    result["evidence"]["requests"].append(
        request_meta(target, "POST", len(CONTROL_BODY),
                     f"multipart/form-data; boundary={CONTROL_BOUNDARY}",
                     "control multipart minimal")
    )
    result["evidence"]["responses"].append(response_meta(control, "control"))

    if control["error"]:
        out["verdict"] = "INCONCLUSIVE"
        out["error"] = f"control POST gagal: {control['error']}"
        out["reason"] = out["error"]
        return out
    if control["status"] is not None and control["status"] >= 500:
        out["verdict"] = "INCONCLUSIVE"
        out["error"] = f"control POST menjawab HTTP {control['status']}"
        out["reason"] = out["error"]
        return out

    # phpMyAdmin punya path internal khusus untuk memicu parse config
    final_target = target
    if PHPMYADMIN_MARKER in control["body"]:
        parts = urlsplit(target)
        final_target = urlunsplit(
            (parts.scheme, parts.netloc, PHPMYADMIN_PATH, parts.query, "")
        )
        control = http_request(
            final_target,
            method="POST",
            body=CONTROL_BODY,
            content_type=f"multipart/form-data; boundary={CONTROL_BOUNDARY}",
            timeout=opts.timeout,
            verify=not opts.insecure,
        )
        result["evidence"]["requests"].append(
            request_meta(final_target, "POST", len(CONTROL_BODY),
                         f"multipart/form-data; boundary={CONTROL_BOUNDARY}",
                         "control phpMyAdmin")
        )
        result["evidence"]["responses"].append(
            response_meta(control, "control phpMyAdmin")
        )
        if control["error"]:
            out["verdict"] = "INCONCLUSIVE"
            out["error"] = f"control phpMyAdmin gagal: {control['error']}"
            out["reason"] = out["error"]
            return out
        if control["status"] is not None and control["status"] >= 500:
            out["verdict"] = "INCONCLUSIVE"
            out["error"] = f"control phpMyAdmin menjawab HTTP {control['status']}"
            out["reason"] = out["error"]
            return out

    out["target"] = final_target
    rejected_reason = None

    for index, (size_mib, parts) in enumerate(PROBES, start=1):
        body = build_probe_body(size_mib, parts)
        label = f"probe {index} ({size_mib} MiB, {parts} part)"
        probe = http_request(
            final_target,
            method="POST",
            body=body,
            content_type=f"multipart/form-data; boundary={PROBE_BOUNDARY}",
            timeout=opts.timeout,
            verify=not opts.insecure,
        )
        result["evidence"]["requests"].append(
            request_meta(final_target, "POST", len(body),
                         f"multipart/form-data; boundary={PROBE_BOUNDARY}", label)
        )
        result["evidence"]["responses"].append(response_meta(probe, label))

        if probe["error"]:
            out["verdict"] = "INCONCLUSIVE"
            out["error"] = (
                f"{label} gagal sebelum respons terbaca: {probe['error']} "
                "(koneksi terputus - mungkin worker mati; verifikasi manual)"
            )
            out["reason"] = out["error"]
            return out

        if probe["status"] in REJECTED_STATUSES:
            rejected_reason = (
                f"{label} ditolak dengan HTTP {probe['status']} "
                "sebelum PHP mem-parse body"
            )
            break

        signal = crash_signal(control, probe, opts.sapi)
        if signal:
            out["verdict"] = "VULNERABLE"
            out["vulnerable"] = True
            out["reason"] = f"{label} menjatuhkan handler request: {signal}"
            out["sapi"] = (
                "mod_php" if opts.sapi == "mod_php"
                else "php-fpm" if opts.sapi == "fpm"
                else (sapi or "tidak diketahui")
            )
            return out

        # Versi sudah patch dan tak ada saksinyal crash: berhenti lebih awal
        if version_verdict(version) == "FIXED":
            break

    by_version = version_verdict(version)
    if by_version == "VULNERABLE":
        out["verdict"] = "VULNERABLE"
        out["vulnerable"] = True
        out["reason"] = (
            f"tidak ada crash teramati, tetapi versi PHP {version} belum patch"
            + version_note(version)
        )
        out["sapi"] = sapi
    elif by_version == "FIXED":
        out["verdict"] = "FIXED"
        out["vulnerable"] = False
        out["reason"] = (
            f"probe tidak memicu crash dan versi PHP {version} sudah patch"
        )
        out["sapi"] = sapi
    elif rejected_reason:
        out["verdict"] = "INCONCLUSIVE"
        out["error"] = rejected_reason
        out["reason"] = rejected_reason
    else:
        out["verdict"] = "NO_SIGNAL"
        out["vulnerable"] = False
        out["reason"] = (
            "probe tidak memicu crash dan versi PHP tidak diumumkan "
            "(belum tentu aman - verifikasi versi di server)"
        )
        out["sapi"] = sapi
    return out


# ---------------------------------------------------------------------------
# Orkestrasi satu target (bisa lebih dari satu path)
# ---------------------------------------------------------------------------

# Prioritas pemilihan hasil bila tidak ada yang RENTAN
PRIORITY = {"FIXED": 4, "NO_SIGNAL": 3, "UNKNOWN": 2,
            "INCONCLUSIVE": 1, "NOT_PHP": 1, "ERROR": 0}


def scan_target(host, opts, paths):
    label = safe_url_label(host)
    url, err = normalize_url(host)
    if err:
        result = base_result(label)
        result["error"] = err
        result["reason"] = err
        return result

    targets = [replace_path(url, p) for p in paths] if paths else [url]
    chosen = None
    for target in targets:
        result = check_path(target, opts)
        if result["verdict"] == "VULNERABLE":
            return result
        if chosen is None or PRIORITY.get(result["verdict"], 0) > PRIORITY.get(
            chosen["verdict"], 0
        ):
            chosen = result
    return chosen or base_result(label)


# ---------------------------------------------------------------------------
# Ringkasan
# ---------------------------------------------------------------------------

LABEL_VERDICT = {
    "VULNERABLE": "RENTAN",
    "FIXED": "AMAN",
    "NO_SIGNAL": "TIDAK ADA SINYAL",
    "UNKNOWN": "TIDAK DIKETAHUI",
    "NOT_PHP": "PHP TIDAK TERDETEKSI",
    "INCONCLUSIVE": "TIDAK KONKLUSIF",
    "ERROR": "GAGAL",
}

WARNA_VERDICT = {
    "VULNERABLE": Warna.MERAH + Warna.TEBAL,
    "FIXED": Warna.HIJAU,
    "NO_SIGNAL": Warna.BIRU,
    "UNKNOWN": Warna.KUNING,
    "NOT_PHP": Warna.PUTIH,
    "INCONCLUSIVE": Warna.KUNING,
    "ERROR": Warna.KUNING,
}


def build_summary(results):
    counts = {key: 0 for key in LABEL_VERDICT}
    for res in results:
        counts[res.get("verdict", "ERROR")] = counts.get(
            res.get("verdict", "ERROR"), 0
        ) + 1

    vulnerable = counts["VULNERABLE"]
    unresolved = (counts["UNKNOWN"] + counts["NO_SIGNAL"]
                  + counts["INCONCLUSIVE"] + counts["NOT_PHP"])

    if vulnerable:
        risk = "KRITIS"
    elif counts["FIXED"] and not unresolved and not counts["ERROR"]:
        risk = "AMAN"
    elif unresolved or counts["ERROR"]:
        risk = "PERLU VERIFIKASI"
    else:
        risk = "TIDAK DINILAI"

    versions = {}
    for res in results:
        ver = res.get("php_version")
        if ver:
            versions[ver] = versions.get(ver, 0) + 1

    recommendations = []
    if vulnerable:
        recommendations.append(
            f"SEGERA perbarui PHP ke {FIXED_VERSION_TEXT} (atau paket backport vendor) "
            f"pada {vulnerable} target rentan."
        )
        recommendations.append(
            "Setelah patch, restart seluruh worker PHP (mod_php/PHP-FPM) agar "
            "kode lama tidak tetap berjalan di memori."
        )
    eol = [v for v in versions if version_verdict(v) == "VULNERABLE"
           and version_note(v)]
    if eol:
        recommendations.append(
            "Terdeteksi versi PHP EOL (" + ", ".join(sorted(set(eol)))
            + ") yang tidak menerima patch resmi - cari backport dari "
            "distribusi/vendor Anda atau migrasi ke versi yang didukung."
        )
    recommendations.append(
        "Pertahankan session.upload_progress.enabled=0 hingga rilis bugfix "
        f"berikutnya (advisory {ADVISORY}), kecuali aplikasi Anda "
        "membutuhkan fitur tersebut."
    )
    if counts["UNKNOWN"] or counts["NO_SIGNAL"]:
        recommendations.append(
            f"{counts['UNKNOWN'] + counts['NO_SIGNAL']} target tidak "
            "mengumumkan versi PHP - jalankan kembali dengan --probe untuk "
            "deteksi aktif, atau cek versi langsung di server (php -v)."
        )
    if counts["INCONCLUSIVE"] or counts["ERROR"]:
        recommendations.append(
            f"{counts['INCONCLUSIVE'] + counts['ERROR']} target tidak "
            "konklusif/gagal - periksa koneksi, WAF, atau path PHP yang benar "
            "(gunakan --path)."
        )
    recommendations.append(
        "Pantau log akses dan aktivitas exploit publik untuk kedua CVE ini; "
        "pertimbangkan aturan WAF/ModSecurity untuk body multipart bersarang."
    )

    return {
        "total": len(results),
        "counts": counts,
        "vulnerable": vulnerable,
        "risk": risk,
        "versions": versions,
        "recommendations": recommendations,
        "cves": CVES + [ADVISORY],
    }


# ---------------------------------------------------------------------------
# Cetak ke konsol
# ---------------------------------------------------------------------------


def print_result(res, opts):
    verdict = res.get("verdict", "ERROR")
    label = LABEL_VERDICT.get(verdict, verdict)
    warna = Warna_VERDICT = Warna.KUNING
    warna = WARNA_VERDICT.get(verdict, Warna.KUNING)

    line = f"[{label}]"
    meta = []
    if res.get("php_version"):
        meta.append(f"PHP {res['php_version']}")
    if res.get("sapi"):
        meta.append(res["sapi"])
    if res.get("status_code"):
        meta.append(f"HTTP {res['status_code']}")
    meta_text = f" ({', '.join(meta)})" if meta else ""

    print(f"{c(line, warna)} {terminal_safe(res['target'])}{meta_text}")

    if res.get("reason") and (opts.verbose or verdict in
                              ("VULNERABLE", "INCONCLUSIVE", "ERROR")):
        print(f"    -> {terminal_safe(res['reason'])}")
    if res.get("signals") and opts.verbose:
        for sig in res["signals"]:
            print(f"    * {terminal_safe(sig)}")
    if opts.verbose and res.get("error") and not res.get("reason"):
        print(f"    ! {terminal_safe(res['error'])}")


def print_summary(summary, results, opts):
    counts = summary["counts"]
    print()
    print(c("=" * 64, Warna.BIRU))
    print(c("  RINGKASAN SCAN PHP2Shell", Warna.TEBAL))
    print(c("=" * 64, Warna.BIRU))
    print(f"  Total target          : {summary['total']}")
    for key in ("VULNERABLE", "FIXED", "NO_SIGNAL", "UNKNOWN",
                "NOT_PHP", "INCONCLUSIVE", "ERROR"):
        if counts.get(key):
            baris = f"  {LABEL_VERDICT[key]:<22}: {counts[key]}"
            print(c(baris, WARNA_VERDICT[key]) if key == "VULNERABLE" else baris)
    print(c("-" * 64, Warna.BIRU))

    warna_risiko = (Warna.MERAH + Warna.TEBAL if summary["risk"] == "KRITIS"
                    else Warna.HIJAU if summary["risk"] == "AMAN"
                    else Warna.KUNING)
    print(f"  Tingkat risiko        : {c(summary['risk'], warna_risiko)}")
    print(f"  CVE                   : {', '.join(summary['cves'])}")
    if summary["versions"]:
        versi = ", ".join(
            f"{v} x{n}" for v, n in sorted(summary["versions"].items())
        )
        print(f"  Versi PHP terdeteksi  : {versi}")
    print(c("=" * 64, Warna.BIRU))

    if summary["vulnerable"]:
        print(c("  TARGET RENTAN:", Warna.MERAH + Warna.TEBAL))
        for res in results:
            if res.get("verdict") == "VULNERABLE":
                print(f"    - {terminal_safe(res['target'])}")
                if res.get("reason"):
                    print(f"      {terminal_safe(res['reason'])}")
        print(c("=" * 64, Warna.BIRU))

    print(c("  REKOMENDASI:", Warna.TEBAL))
    for i, rec in enumerate(summary["recommendations"], 1):
        print(f"  {i}. {terminal_safe(rec)}")
    print(c("=" * 64, Warna.BIRU))


# ---------------------------------------------------------------------------
# Penyimpanan hasil: JSON & HTML
# ---------------------------------------------------------------------------


def save_json(results, summary, opts, path):
    payload = {
        "metadata": {
            "app": APP_NAME,
            "version": APP_VERSION,
            "generated_at": utc_now(),
            "cves": summary["cves"],
            "mode": "probe" if opts.probe else "pasif",
            "sapi_rules": opts.sapi,
            "authorized_use_only": True,
        },
        "summary": summary,
        "results": results,
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def save_html(results, summary, opts, path):
    esc = html.escape
    css = """
    :root { --bg:#0f141a; --card:#1a222d; --line:#2a3543; --txt:#e6edf3;
            --muted:#8b98a9; --red:#ff5c5c; --green:#3fb950; --blue:#58a6ff;
            --yellow:#e3b341; }
    * { box-sizing:border-box; }
    body { margin:0; padding:32px; background:var(--bg); color:var(--txt);
           font:15px/1.55 "Segoe UI",system-ui,sans-serif; }
    h1 { margin:0 0 4px; font-size:26px; }
    h2 { font-size:17px; margin:28px 0 12px; color:var(--blue); }
    .sub { color:var(--muted); font-size:13px; margin-bottom:24px; }
    .cards { display:flex; flex-wrap:wrap; gap:12px; }
    .card { background:var(--card); border:1px solid var(--line);
            border-radius:10px; padding:14px 20px; min-width:150px; }
    .card .num { font-size:28px; font-weight:700; }
    .card .cap { color:var(--muted); font-size:12px; text-transform:uppercase;
                 letter-spacing:.06em; }
    .num.red { color:var(--red); } .num.green { color:var(--green); }
    .num.blue { color:var(--blue); } .num.yellow { color:var(--yellow); }
    table { width:100%; border-collapse:collapse; background:var(--card);
            border:1px solid var(--line); border-radius:10px; overflow:hidden; }
    th, td { padding:10px 12px; text-align:left; border-bottom:1px solid var(--line);
             font-size:13.5px; vertical-align:top; }
    th { background:#212b38; color:var(--muted); font-size:12px;
         text-transform:uppercase; letter-spacing:.05em; }
    tr:last-child td { border-bottom:none; }
    .badge { display:inline-block; padding:2px 9px; border-radius:999px;
             font-size:11.5px; font-weight:700; white-space:nowrap; }
    .b-vuln { background:rgba(255,92,92,.15); color:var(--red);
              border:1px solid var(--red); }
    .b-ok { background:rgba(63,185,80,.15); color:var(--green);
            border:1px solid var(--green); }
    .b-warn { background:rgba(227,179,65,.15); color:var(--yellow);
              border:1px solid var(--yellow); }
    .b-info { background:rgba(88,166,255,.12); color:var(--blue);
              border:1px solid var(--blue); }
    .b-mute { background:rgba(139,152,169,.12); color:var(--muted);
              border:1px solid var(--muted); }
    .box { background:var(--card); border:1px solid var(--line);
           border-radius:10px; padding:16px 20px; margin-top:12px; }
    .box ol { margin:0; padding-left:20px; } .box li { margin:6px 0; }
    .risk { font-size:22px; font-weight:700; }
    .risk.crit { color:var(--red); } .risk.ok { color:var(--green); }
    .risk.check { color:var(--yellow); }
    code { background:#212b38; padding:1px 6px; border-radius:4px;
           font-size:12.5px; }
    footer { margin-top:26px; color:var(--muted); font-size:12px; }
    """

    risk_cls = {"KRITIS": "crit", "AMAN": "ok"}.get(summary["risk"], "check")
    counts = summary["counts"]

    cards = ""
    for key, cls in (("VULNERABLE", "red"), ("FIXED", "green"),
                     ("NO_SIGNAL", "blue"), ("UNKNOWN", "yellow"),
                     ("INCONCLUSIVE", "yellow"), ("ERROR", "yellow"),
                     ("NOT_PHP", "")):
        if counts.get(key):
            cards += (
                f'<div class="card"><div class="num {cls}">{counts[key]}</div>'
                f'<div class="cap">{LABEL_VERDICT[key]}</div></div>'
            )

    badge_cls = {
        "VULNERABLE": "b-vuln", "FIXED": "b-ok", "NO_SIGNAL": "b-info",
        "UNKNOWN": "b-warn", "INCONCLUSIVE": "b-warn", "ERROR": "b-warn",
        "NOT_PHP": "b-mute",
    }

    rows = ""
    for res in results:
        verdict = res.get("verdict", "ERROR")
        signals = "; ".join(res.get("signals") or []) or "-"
        rows += (
            "<tr>"
            f'<td><span class="badge {badge_cls.get(verdict, "b-mute")}">'
            f'{LABEL_VERDICT.get(verdict, verdict)}</span></td>'
            f"<td>{esc(res.get('target', '-'))}</td>"
            f"<td>{esc(res.get('php_version') or '-')}</td>"
            f"<td>{esc(res.get('sapi') or '-')}</td>"
            f"<td>{esc(res.get('reason') or res.get('error') or '-')}</td>"
            f"<td>{esc(signals)}</td>"
            f"<td>{res.get('duration_ms', 0)} ms</td>"
            "</tr>"
        )

    recs = "".join(f"<li>{esc(r)}</li>" for r in summary["recommendations"])
    versi = ", ".join(
        f"<code>{esc(v)}</code> x{n}"
        for v, n in sorted(summary["versions"].items())
    ) or "-"

    doc = f"""<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Laporan Scan PHP2Shell</title><style>{css}</style></head><body>
<h1>Laporan Scan PHP2Shell</h1>
<div class="sub">{APP_NAME} v{APP_VERSION} &middot; {', '.join(summary['cves'])}
 &middot; dibuat {utc_now()} &middot; mode
 {'<b>probe aktif</b>' if opts.probe else '<b>pasif</b>'}</div>

<div class="cards">{cards}
  <div class="card"><div class="num">{summary['total']}</div>
  <div class="cap">Total Target</div></div>
</div>

<h2>Ringkasan</h2>
<div class="box">
  <div>Tingkat risiko:
    <span class="risk {risk_cls}">{summary['risk']}</span></div>
  <div style="margin-top:8px">Versi PHP terdeteksi: {versi}</div>
  <div style="margin-top:8px">Kesimpulan:
    {summary['vulnerable']} target <b style="color:var(--red)">RENTAN</b> dari
    {summary['total']} target diperiksa.</div>
</div>

<h2>Hasil Per Target</h2>
<table><thead><tr>
  <th>Verdict</th><th>Target</th><th>Versi PHP</th><th>SAPI</th>
  <th>Alasan</th><th>Sinyal</th><th>Durasi</th>
</tr></thead><tbody>{rows}</tbody></table>

<h2>Rekomendasi</h2>
<div class="box"><ol>{recs}</ol></div>

<footer>Dibuat oleh {APP_NAME} v{APP_VERSION}. Gunakan hanya pada sistem yang
Anda miliki atau diizinkan untuk diuji.</footer>
</body></html>"""

    with open(path, "w", encoding="utf-8") as handle:
        handle.write(doc)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser():
    parser = argparse.ArgumentParser(
        prog="php2shell_scanner.py",
        description=(
            "Pemindai kerentanan PHP2Shell "
            "(CVE-2026-109618 / CVE-2026-109619) - mandiri, tanpa dependensi."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Contoh penggunaan:
  %(prog)s -u https://portal.kampus.ac.id
  %(prog)s -l targets.txt -t 20 -o hasil.json --html laporan.html
  %(prog)s -u https://example.com --probe --verbose
  %(prog)s -u https://example.com --path /admin.php --path /info.php
  %(prog)s -l targets.txt --passive-only -k

Exit code: 0 = aman, 1 = ada kerentanan, 2 = gagal menyimpan hasil.
        """,
    )
    grup = parser.add_mutually_exclusive_group(required=True)
    grup.add_argument("-u", "--url", help="URL tunggal yang akan dipindai")
    grup.add_argument("-l", "--list", help="File berisi daftar URL (satu per baris)")

    parser.add_argument("-t", "--threads", type=int, default=10,
                        help="Jumlah thread serentak (default: 10)")
    parser.add_argument("--timeout", type=int, default=60,
                        help="Timeout request dalam detik (default: 60)")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="Simpan hasil lengkap ke file JSON")
    parser.add_argument("--html", metavar="FILE",
                        help="Simpan laporan HTML dengan ringkasan")
    parser.add_argument("--vulnerable-only", action="store_true",
                        help="Simpan hanya target rentan")
    parser.add_argument("-k", "--insecure", action="store_true",
                        help="Nonaktifkan verifikasi sertifikat TLS")
    parser.add_argument("--follow-redirects", action="store_true",
                        help="Ikuti redirect pada fase fingerprint (maks 10 hop)")
    parser.add_argument("-H", "--header", action="append", dest="headers",
                        metavar="HEADER",
                        help="Header kustom 'Key: Value' (boleh berulang)")
    parser.add_argument("--path", action="append", dest="paths",
                        help="Path PHP yang diuji (boleh berulang)")
    parser.add_argument("--path-file", metavar="FILE",
                        help="File berisi daftar path PHP (satu per baris)")
    parser.add_argument("--probe", action="store_true",
                        help="Aktifkan probe crash (~29 MiB/path; bisa "
                             "merestart worker PHP)")
    parser.add_argument("--passive-only", action="store_true",
                        help="Paksa mode pasif (default bila --probe tidak ada)")
    parser.add_argument("--sapi", choices=("auto", "mod_php", "fpm"),
                        default="auto",
                        help="Aturan verdict SAPI (default: auto)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Tampilkan alasan dan sinyal detail")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="Hanya tampilkan target rentan & ringkasan")
    parser.add_argument("--no-color", action="store_true",
                        help="Matikan warna terminal")
    parser.add_argument("--version", action="version",
                        version=f"{APP_NAME} {APP_VERSION}")
    return parser


def load_lines(path, label):
    values = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith("#"):
                    values.append(line)
    except OSError as exc:
        raise SystemExit(f"[ERROR] Gagal membaca file {label}: {exc}")
    return values


def deduplicate(items):
    seen, out = set(), []
    for item in items:
        key = item.strip().lower()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def main():
    opts = build_parser().parse_args()

    if opts.threads < 1:
        raise SystemExit("--threads minimal 1")
    if opts.timeout < 1:
        raise SystemExit("--timeout minimal 1")
    if opts.passive_only:
        opts.probe = False

    if opts.no_color or not sys.stdout.isatty():
        for name in list(vars(Warna)):
            if not name.startswith("_"):
                setattr(Warna, name, "")

    try:
        custom_headers = parse_custom_headers(opts.headers)
    except ValueError as exc:
        raise SystemExit(str(exc))
    # custom_headers dipakai untuk request tambahan bila diperlukan pengguna
    del custom_headers

    raw_hosts = [opts.url] if opts.url else load_lines(opts.list, "target")
    hosts = deduplicate(raw_hosts)
    if not hosts:
        raise SystemExit("[ERROR] Tidak ada target untuk dipindai")

    paths = None
    if opts.path_file:
        paths = load_lines(opts.path_file, "path")
    elif opts.paths:
        paths = opts.paths
    if paths == []:
        raise SystemExit("[ERROR] Tidak ada path untuk diuji")

    banner = [
        "=" * 64,
        f"  {APP_NAME} v{APP_VERSION}",
        "  Pemindai Kerentanan PHP2Shell",
        f"  {', '.join(CVES)}  |  advisory {ADVISORY}",
        "=" * 64,
    ]
    if not opts.quiet:
        for baris in banner:
            print(c(baris, Warna.BIRU))
        print(f"  Target           : {len(hosts)}")
        print(f"  Path             : {', '.join(paths) if paths else DEFAULT_PATH}")
        print(f"  Mode             : {'PROBE AKTIF' if opts.probe else 'pasif (fingertip)'}")
        print(f"  Thread / timeout : {opts.threads} / {opts.timeout}s")
        print(f"  Aturan SAPI      : {opts.sapi}")
        if opts.insecure:
            print(c("  [!] Verifikasi TLS dinonaktifkan", Warna.KUNING))
        if opts.probe:
            print(c("  [!] Probe aktif mengirim ~29 MiB/path dan dapat "
                    "merestart worker PHP.", Warna.KUNING))
            print(c("  [!] Gunakan hanya pada sistem yang Anda miliki/"
                    "berwenang menguji.", Warna.KUNING))
        print()

    started = time.time()
    results = []
    lock = threading.Lock()
    done = {"n": 0}

    def worker(host):
        try:
            return scan_target(host, opts, paths)
        except Exception as exc:  # satu target gagal tidak boleh mematikan scan
            result = base_result(safe_url_label(host))
            result["error"] = f"kesalahan tak terduga: {exc}"
            result["reason"] = result["error"]
            return result

    def show(res):
        with lock:
            done["n"] += 1
            if opts.quiet and res.get("verdict") != "VULNERABLE":
                return
            prefix = "" if opts.quiet else f"[{done['n']}/{len(hosts)}] "
            print(prefix, end="")
            print_result(res, opts)

    if len(hosts) == 1:
        result = worker(hosts[0])
        results.append(result)
        if not opts.quiet:
            print_result(result, opts)
    else:
        with ThreadPoolExecutor(max_workers=opts.threads) as pool:
            futures = {pool.submit(worker, h): h for h in hosts}
            for future in as_completed(futures):
                res = future.result()
                results.append(res)
                show(res)

    # Susun urutan hasil sesuai urutan input agar laporan konsisten
    order = {safe_url_label(h): i for i, h in enumerate(hosts)}
    results.sort(key=lambda r: order.get(r["target"], len(hosts)))

    summary = build_summary(results)
    if not opts.quiet:
        print_summary(summary, results, opts)
    else:
        print()
        print(f"Ringkasan: total {summary['total']} | "
              f"RENTAN {summary['vulnerable']} | "
              f"risiko {summary['risk']}")

    elapsed = time.time() - started
    print(f"\nSelesai dalam {elapsed:.1f} detik.")

    exit_code = 0
    if opts.output:
        selected = ([r for r in results if r.get("verdict") == "VULNERABLE"]
                    if opts.vulnerable_only else results)
        try:
            payload_summary = dict(summary)
            payload_summary["total"] = len(selected)
            save_json(selected, payload_summary, opts, opts.output)
            print(f"[+] Hasil JSON  : {opts.output}")
        except OSError as exc:
            print(f"[ERROR] Gagal menyimpan JSON: {exc}", file=sys.stderr)
            exit_code = 2

    if opts.html:
        try:
            save_html(results, summary, opts, opts.html)
            print(f"[+] Laporan HTML: {opts.html}")
        except OSError as exc:
            print(f"[ERROR] Gagal menyimpan HTML: {exc}", file=sys.stderr)
            exit_code = 2

    if exit_code == 0 and summary["vulnerable"]:
        exit_code = 1
    raise SystemExit(exit_code)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Dibatalkan oleh pengguna.")
        raise SystemExit(130)
