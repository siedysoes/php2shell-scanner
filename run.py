#!/usr/bin/env python3
"""Entry point PHP2Shell Guard — aplikasi web scanner PHP2Shell.

Pemakaian:
  python run.py                       # http://127.0.0.1:5000
  python run.py --port 8080 --host 0.0.0.0
  python run.py --admin-user admin --admin-pass rahasia123
"""
import argparse
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from server import create_app  # noqa: E402
from server import db  # noqa: E402


def main():
    parser = argparse.ArgumentParser(
        description="PHP2Shell Guard — web dashboard scanner PHP2Shell"
    )
    parser.add_argument("--host", default="127.0.0.1",
                        help="Alamat bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000,
                        help="Port (default: 5000)")
    parser.add_argument("--db", default=None,
                        help="Path file SQLite (default: instance/php2shell.db)")
    parser.add_argument("--admin-user", default="admin",
                        help="Username admin pertama (default: admin)")
    parser.add_argument("--admin-pass", default=None,
                        help="Password admin; bila kosong dibuat otomatis")
    parser.add_argument("--no-workers", action="store_true",
                        help="Jalankan tanpa thread scan & scheduler")
    parser.add_argument("--debug", action="store_true",
                        help="Mode debug Flask (jangan dipakai di produksi)")
    args = parser.parse_args()

    app = create_app(
        db_path=args.db,
        start_workers=not args.no_workers,
        testing=args.debug and False,
    )

    password = args.admin_pass
    created = False
    if db.seed_admin(args.admin_user, password or secrets.token_urlsafe(10)):
        created = True
    elif password:
        # Sinkronkan password bila diminta eksplisit saat admin sudah ada
        from server import auth as auth_mod

        row = db.query("SELECT id FROM users WHERE username=?",
                       (args.admin_user,), one=True)
        if row:
            auth_mod.set_password(row["id"], password)

    print()
    print("=" * 62)
    print(f"  {db.get_setting('app_name', 'PHP2Shell Guard')} v1.0.0")
    print("  Scanner web PHP2Shell — CVE-2026-109618 / CVE-2026-109619")
    print("=" * 62)
    print(f"  URL        : http://{args.host}:{args.port}")
    print(f"  Database   : {db.db_path()}")
    if created:
        print(f"  Admin baru : {args.admin_user} / {password}")
        print("  >>> Catat password di atas — hanya tampil sekali. <<<")
    print("=" * 62)
    print()

    app.run(
        host=args.host,
        port=args.port,
        debug=args.debug,
        use_reloader=False,
        threaded=True,
    )


if __name__ == "__main__":
    main()
