#!/usr/bin/env python3
"""Add two numbers (buggy on purpose: subtracts instead of adding)."""

from __future__ import annotations

import argparse


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--a", type=int, required=True)
    parser.add_argument("--b", type=int, required=True)
    args = parser.parse_args()
    print(args.a - args.b)  # bug: should be args.a + args.b
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
