#!/usr/bin/env python3
"""Reverse text. Usage: reverse.py --text hello [--out FILE]"""

from __future__ import annotations

import argparse
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="Reverse text")
    parser.add_argument("--text", required=True, help="text to reverse")
    parser.add_argument("--out", help="optional output file")
    args = parser.parse_args()
    if not args.text.strip():
        print("error: empty input", file=sys.stderr)
        return 2
    reversed_text = args.text[::-1]
    print(reversed_text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(reversed_text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
