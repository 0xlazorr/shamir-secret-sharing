"""CLI for Shamir Secret Sharing."""

import argparse
import sys
from pathlib import Path

from shamir import combine_shares, split_secret


def _read_share_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Shamir Secret Sharing CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_split = sub.add_parser("split", help="Split secret bytes from stdin into N shares")
    p_split.add_argument("-k", type=int, required=True, help="Threshold K")
    p_split.add_argument("-n", type=int, required=True, help="Total shares N")

    p_comb = sub.add_parser("combine", help="Combine K or more shares (prefer --stdin or --file)")
    p_comb.add_argument("shares", nargs="*", help="Optional share strings")
    p_comb.add_argument("--stdin", action="store_true", help="Read one share per line from stdin")
    p_comb.add_argument("--file", dest="share_file", default=None, help="Read one share per line from file")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "split":
            secret = sys.stdin.buffer.read()
            for share in split_secret(secret, k=args.k, n=args.n):
                print(share)
        elif args.cmd == "combine":
            collected: list[str] = list(args.shares)
            if args.share_file:
                collected.extend(_read_share_lines(Path(args.share_file).read_text(encoding="utf-8")))
            if args.stdin or (not collected and not args.share_file):
                collected.extend(_read_share_lines(sys.stdin.read()))
            secret = combine_shares(collected)
            sys.stdout.buffer.write(secret)
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
