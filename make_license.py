#!/usr/bin/env python3
"""Generator kunci lisensi PHP2Shell Guard (untuk penjual/reseller).

Pemakaian:
  python make_license.py --tier premium
  python make_license.py --tier premium --days 365
  python make_license.py --tier enterprise --note "Klien PT XYZ"

Kunci dicetak ke terminal — bagikan ke pelanggan, lalu mereka tempelkan di
menu Pengaturan -> Lisensi dashboard.
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from server.license import make_license_key  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description="Buat kunci lisensi premium")
    parser.add_argument("--tier", choices=("premium", "enterprise", "trial"),
                        default="premium",
                        help="Jenis lisensi (default: premium)")
    parser.add_argument("--days", type=int, default=0,
                        help="Masa berlaku dalam hari (0 = selamanya)")
    parser.add_argument("--note", default="",
                        help="Catatan internal (maks 64 karakter)")
    args = parser.parse_args()

    expires = int(time.time() + args.days * 86400) if args.days > 0 else 0
    key = make_license_key(tier=args.tier, expires_unix=expires,
                           note=args.note)

    print()
    print("=" * 66)
    print(f"  Lisensi : {args.tier.upper()}")
    print(f"  Berlaku : {'selamanya' if not expires else time.strftime('%Y-%m-%d %H:%M', time.localtime(expires))}")
    if args.note:
        print(f"  Catatan : {args.note}")
    print("-" * 66)
    print(f"  {key}")
    print("=" * 66)
    print()


if __name__ == "__main__":
    main()
