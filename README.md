# PHP2Shell Guard

> Scanner kerentanan **PHP2Shell** — **CVE-2026-109618** & **CVE-2026-109619**
> (RCE pre-auth pada penanganan `session.upload_progress`/request PHP),
> plus advisory **CVE-2026-115560**.

**Open core**: dashboard web bergaya SaaS untuk tim keamanan — kelola project,
jalankan scan, pantau riwayat, otomatiskan lewat jadwal, dan integrasikan via
REST API. Modul inti gratis selamanya; otomasi & tim dijual sebagai lisensi
Premium.

> ⚠️ **Gunakan hanya pada sistem yang Anda miliki atau diizinkan untuk diuji.**

## Fitur

| Fitur | Free | Premium |
| --- | :---: | :---: |
| Dashboard + riwayat scan | ✅ | ✅ |
| Manajemen project & target | ✅ | ✅ |
| Scan manual (pasif & probe) | ✅ | ✅ |
| Ekspor JSON & laporan HTML | ✅ | ✅ |
| CLI mandiri (satu file, tanpa dependensi) | ✅ | ✅ |
| Jadwal scan otomatis (harian/interval) | — | ✅ |
| REST API + API key (rate limit 120/menit) | — | ✅ |
| Notifikasi webhook & email saat ada temuan | — | ✅ |
| Multi-user & peran (admin/analyst/viewer) | — | ✅ |
| White-label (sembunyikan kredit footer) | — | ✅ |

## Quickstart (web)

```powershell
git clone https://github.com/siedysoes/php2shell-scanner.git
cd php2shell-scanner
pip install -r requirements.txt

python run.py --admin-user admin --admin-pass "ganti-ini"
```

Buka **<http://127.0.0.1:5000>**, masuk, lalu:

1. **Project & Target** → buat project, tempel daftar URL target.
2. Klik **Scan** — progres tampil real-time, selesai dengan ringkasan,
   skor risiko, dan rekomendasi perbaikan.
3. Buka detail scan untuk **Ekspor JSON/HTML**.

### Uji cepat dengan mock server (lokal saja)

```powershell
python mock_server.py 8099               # terminal 1 — target dummy
python run.py --admin-user admin --admin-pass admin12345   # terminal 2
```

Tambahkan `http://127.0.0.1:8099/index.php` (RENTAN),
`http://127.0.0.1:8099/patched.php` (AMAN), dan
`http://127.0.0.1:8099/hidden.php` sebagai target.

### Konfigurasi

| Variabel / flag | Fungsi |
| --- | --- |
| `--port` | Port HTTP (default `5000`). |
| `--admin-user`, `--admin-pass` | Membuat admin bila belum ada. |
| `--db` | Path SQLite (default `instance/php2shell.db`). |

Untuk produksi jalankan di belakang reverse proxy (HTTPS) dengan
gunicorn/waitress — `run.py` memakai server development bawaan Flask.

## Aktivasi lisensi Premium

Kunci lisensi dibuat oleh penjual/reseller dengan tool di repo privat
(`php2shell-premium`), lalu dibagikan ke pelanggan:

```powershell
python make_license.py --tier premium --days 365 --note "Klien PT XYZ"
```

Bagikan kunci `P2S-PREMIUM-…` ke pelanggan, lalu mereka aktifkan di
**Pengaturan → Lisensi**. Verifikasi memakai **tanda tangan Ed25519**
(publik key tertanam di `server/license.py`) — murni lokal, tanpa
panggilan eksternal, tanpa telemetri.

> 🔐 Karena hanya *public key* yang ada di kode ini, pembeli repo publik
> **tidak bisa** menerbitkan kunci palsu — private key tidak dipublikasikan.

## REST API (Premium)

Buat API key di **Pengaturan → API**, lalu:

```powershell
# Statistik
curl -H "X-API-Key: p2s_..." http://127.0.0.1:5000/api/v1/stats

# Jalankan scan baru
curl -X POST -H "X-API-Key: p2s_..." -H "Content-Type: application/json" `
     -d '{"project_id": 1, "mode": "passive"}' `
     http://127.0.0.1:5000/api/v1/scans

# Pantau progres
curl -H "X-API-Key: p2s_..." http://127.0.0.1:5000/api/v1/scans/<id>
```

| Endpoint | Method | Fungsi |
| --- | --- | --- |
| `/api/v1/health` | GET | Status aplikasi (tanpa key). |
| `/api/v1/me` | GET | Info API key. |
| `/api/v1/stats` | GET | Ringkasan project/target/scan. |
| `/api/v1/scans` | GET / POST | Daftar scan / buat scan baru. |
| `/api/v1/scans/<id>` | GET | Detail + summary + rekomendasi. |

Respons `402` bila lisensi Free, `401` tanpa key, `429` bila rate limit terlampaui.

## CLI mandiri

Mesin scan berjalan juga sebagai satu file Python tanpa dependensi eksternal:

```powershell
# Satu target (mode pasif)
python php2shell_scanner.py -u https://portal.kampus.ac.id

# Daftar target + laporan JSON & HTML, 20 thread
python php2shell_scanner.py -l targets.txt -t 20 -o hasil.json --html laporan.html

# Probe aktif (deteksi crash) + detail verbose
python php2shell_scanner.py -u https://example.com --probe --verbose

# Path PHP kustom, TLS self-signed, header auth
python php2shell_scanner.py -u https://192.168.1.10/ -k -H "Cookie: session=abc" --path /admin.php
```

| Opsi | Fungsi |
| --- | --- |
| `-u` / `-l` | Satu URL / file daftar URL (satu per baris, `#` = komentar). |
| `-t`, `--timeout` | Jumlah thread (default 10) & timeout detik (default 60). |
| `-o`, `--html` | Ekspor hasil JSON & laporan HTML. |
| `--probe` | Aktifkan probe crash (~29 MiB/path, bisa merestart worker PHP). |
| `--passive-only` | Paksa hanya fingerprint pasif. |
| `--path`, `--path-file` | Path PHP yang diuji (default `/index.php`). |
| `-H`, `-k`, `--follow-redirects` | Header kustom, abaikan TLS, ikuti redirect. |
| `--sapi {auto,mod_php,fpm}` | Aturan verdict per SAPI. |
| `-v`, `-q`, `--no-color` | Verbose, hanya rentan, matikan warna. |

| Exit code | Arti |
| --- | --- |
| `0` | Tidak ada kerentanan terdeteksi. |
| `1` | Ditemukan target **RENTAN** (cocok untuk CI/monitoring). |
| `2` | Gagal menyimpan hasil. |
| `130` | Dibatalkan pengguna (Ctrl+C). |

## Cara kerja deteksi

| Fase | Mode | Mekanisme |
| --- | --- | --- |
| 1. Fingertip | selalu (pasif) | GET membaca `X-Powered-By`, halaman phpinfo, galat PHP yang bocor → versi PHP + tebakan SAPI. Versi dibandingkan patch resmi: **8.5.12 / 8.4.27 / 8.3.36 / 8.2.35**. |
| 2. Probe crash | `--probe` / mode probe | Control multipart minimal, lalu probe multipart array bersarang **62 level** (1 → 8 → 20 MiB). Sinyal: fatal error OOM in-band, HTTP 500 kosong, atau worker PHP-FPM mati (502/503/504, HTTP 200 kosong). |

### Verdict

| Label | Arti |
| --- | --- |
| **RENTAN** | Versi belum patch dan/atau probe memicu crash handler. |
| **AMAN** | Versi sudah patch dan tidak ada sinyal crash. |
| **TIDAK ADA SINYAL** | Probe tidak memicu crash, versi tidak diumumkan (bukti lemah). |
| **TIDAK DIKETAHUI** | PHP terdeteksi tapi versi tak bocor (mode pasif). |
| **PHP TIDAK TERDETEKSI** | Tidak ada indikasi PHP pada path yang diuji. |
| **TIDAK KONKLUSIF / GAGAL** | Ditolak WAF, kontrol gagal, atau koneksi bermasalah. |

## Struktur proyek

```
php2shell-scanner/
├── run.py                  # entry point web: python run.py
├── php2shell_scanner.py    # mesin scan CLI (juga dipakai server)
├── mock_server.py          # server mock HANYA untuk pengujian internal
├── requirements.txt        # Flask + cryptography (verifikasi lisensi)
├── server/
│   ├── __init__.py         # factory aplikasi + pemuat modul premium
│   ├── db.py               # SQLite (skema, koneksi, audit log)
│   ├── auth.py             # login, sesi, peran
│   ├── license.py          # lisensi Ed25519 (free/premium)
│   ├── features.py         # deteksi keberadaan modul premium
│   ├── _locked.py          # stub rute bila modul premium absen (→ upsell)
│   ├── jobs.py             # worker scan + hook on_scan_done
│   ├── pages.py            # rute halaman web (inti)
│   ├── templates/          # template inti (tema gelap SaaS)
│   └── static/             # CSS + JS vanilla
├── targets.txt / demo_targets.txt   # contoh daftar target
└── instance/php2shell.db   # database (dibuat otomatis, di-gitignore)

# Modul premium (TIDAK ikut repo ini — repo privat php2shell-premium):
# server/premium/  → jadwal scan, REST API + API key, notifikasi,
#                    multi-user & role, template schedules/users
```

## Batasan (penting)

- **Versi tak diumumkan** (`expose_php=Off`, tanpa phpinfo): mode pasif tidak bisa
  memastikan → hasil *TIDAK DIKETAHUI*; gunakan mode probe atau cek `php -v` di server.
- **False positive probe**: bila `memory_limit` kecil (2M–32M) atau
  `max_multipart_body_parts` sangat tinggi, PHP terpatch pun bisa memunculkan
  HTTP 500 kosong. Selalu cocokkan hasil dengan versi PHP aktual & backport vendor.
- **Dampak probe**: mengirim total ±29 MiB per path dan dapat menyebabkan
  restart worker — jangan dijalankan sembarangan di produksi.
- **Bukan pengganti patch**: mitigasi (`session.upload_progress.enabled=0`,
  restart worker) bersifat sementara; rilis patch tetap wajib.

## Lisensi

[PolyForm Noncommercial 1.0.0](LICENSE) — bebas dipakai untuk keperluan
non-komersial (riset, pendidikan, pengujian internal, organisasi nirlaba).
Penggunaan komersial (mis. dijual sebagai layanan, atau dipakai dalam produk
berbayar) memerlukan lisensi komersial dari pemilik — hubungi untuk perolehan
kunci Premium & izin komersial.

## Referensi

- NCSC-NL: <https://github.com/NCSC-NL/php2shell>
- CERT-EU Advisory 2026-018: <https://cert.europa.eu/publications/security-advisories/2026-018/>
- PHP advisory 21 Okt 2026 & informational advisory 23 Okt 2026: <https://www.php.net/archive/2026.php>
- Teknik deteksi serupa: Assetnote php2shell-scanner (MIT), penemuan asli oleh tim Calif — <https://calif.io/php2shell/>
