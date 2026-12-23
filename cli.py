"""CLI for Shamir Secret Sharing."""

import argparse
import sys

from shamir import combine_shares, split_secret


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Shamir Secret Sharing CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_split = sub.add_parser("split", help="Split secret string from stdin into N shares")
    p_split.add_argument("-k", type=int, required=True, help="Threshold K")
    p_split.add_argument("-n", type=int, required=True, help="Total shares N")

    p_comb = sub.add_parser("combine", help="Combine K or more shares")
    p_comb.add_argument("shares", nargs="+", help="Share strings")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "split":
            secret = sys.stdin.buffer.read()
            for share in split_secret(secret, k=args.k, n=args.n):
                print(share)
        elif args.cmd == "combine":
            secret = combine_shares(args.shares)
            sys.stdout.buffer.write(secret)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
