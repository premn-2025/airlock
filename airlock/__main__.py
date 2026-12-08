"""Command line entry point: `python -m airlock <command>`."""
from __future__ import annotations

import argparse
import sys

from .audit import verify
from .config import load_settings


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    log = args.log or load_settings().audit_log_path
    try:
        res = verify(log, head_path=args.head, expect_hash=args.expect_hash)
    except FileNotFoundError:
        print(f"FAIL audit log {log} not found")
        return 2
    print(f"entries: {res.entries}")
    if res.head:
        print(f"chain head: seq={res.head['seq']} hash={res.head['hash']}")
    for e in res.errors:
        print(f"FAIL {e}")
    print("OK: chain intact" if res.ok else "TAMPERING OR CORRUPTION DETECTED")
    return 0 if res.ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="airlock")
    sub = p.add_subparsers(dest="cmd", required=True)

    audit = sub.add_parser("audit", help="audit log tools").add_subparsers(dest="audit_cmd", required=True)
    v = audit.add_parser("verify", help="verify the hash chain")
    v.add_argument("--log", help="audit log path (default: AUDIT_LOG_PATH)")
    v.add_argument("--head", help="head file path (default: <log>.head)")
    v.add_argument("--expect-hash", help="chain head hash you recorded out-of-band")
    v.set_defaults(func=_cmd_audit_verify)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
