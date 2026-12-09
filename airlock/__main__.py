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


def _cmd_run(args: argparse.Namespace) -> int:
    from .audit import redact
    from .cli_run import run_once

    s = load_settings()
    try:
        return run_once(args.request, s, mock=args.mock, model=args.model)
    except Exception as e:  # noqa: BLE001  config/auth problems: a clean message, never a secret
        print(f"FAIL {type(e).__name__}: {redact(str(e))[:300]}")
        return 1


def _cmd_llm_check(args: argparse.Namespace) -> int:
    from .cli_run import llm_check

    return llm_check(load_settings(), model=args.model)


def _cmd_ui(args: argparse.Namespace) -> int:
    from .web.server import BindRefused, build_ui, check_bind_host, serve

    try:
        check_bind_host(args.host)
    except BindRefused as e:
        print(f"FAIL {e}")
        return 2
    app, _ = build_ui(load_settings(), port=args.port, mock=args.mock, scripted_demo=args.scripted_demo)
    mode = "scripted demo (fake model, mock Google)" if args.scripted_demo else (
        "mock Google" if args.mock else "LIVE Google")
    print(f"Airlock approval UI ({mode}): http://127.0.0.1:{args.port}/   (Ctrl+C to stop)")
    serve(app, args.host, args.port)
    return 0


def _cmd_auth(args: argparse.Namespace) -> int:
    from .google.auth import SCOPES, AuthError, run_auth_flow

    s = load_settings()
    print("Requesting exactly these scopes:")
    for sc in SCOPES:
        print(f"  {sc}")
    try:
        granted = run_auth_flow(s.google_credentials_path, s.google_token_path)
    except AuthError as e:
        print(f"FAIL {e}")
        return 1
    print(f"Token saved to {s.google_token_path} (owner-only; gitignored). Granted: {', '.join(granted)}")
    print("Note: in Testing mode Google expires this refresh token after about 7 days; "
          "re-run `python -m airlock auth` before recording a demo.")
    return 0


SMOKE_FLAG = "--yes-create-a-real-draft-and-event"


def _cmd_smoke_test(args: argparse.Namespace) -> int:
    if not args.yes:
        print("smoke-test talks to your REAL Google account: it reads one allowlisted sheet, creates one\n"
              "Gmail draft (never sent) and one calendar event titled '[Airlock smoke test]'.\n"
              f"Re-run with {SMOKE_FLAG} to do it.")
        return 2
    from .audit import redact
    from .google.auth import AuthError
    from .google.real import GoogleCallError, RealGoogleBackend
    from .runtime import build_runtime
    from .smoke import SmokeError, run_smoke_test

    s = load_settings()
    try:
        rt = build_runtime(s, backend=RealGoogleBackend.from_settings(s))
        run_smoke_test(rt, sheet_id=args.sheet, a1_range=args.range, to=args.to)
    except (AuthError, GoogleCallError, SmokeError) as e:
        print(f"FAIL {e}")
        return 1
    except Exception as e:  # noqa: BLE001  e.g. ExecutionFailed / Refused; never print secrets
        print(f"FAIL {type(e).__name__}: {redact(str(e))[:300]}")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="airlock")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="one-shot: run the agent on a request and print proposals (cannot approve)")
    r.add_argument("request", help="the request, in quotes")
    r.add_argument("--mock", action="store_true", help="use the mock Google backend with a fixture sheet")
    r.add_argument("--model", help="override GROQ_MODEL for this run")
    r.set_defaults(func=_cmd_run)

    u = sub.add_parser("ui", help="local approval UI on 127.0.0.1 (the only place approvals happen)")
    u.add_argument("--mock", action="store_true", help="mock Google backend with a fixture sheet (real LLM)")
    u.add_argument("--scripted-demo", action="store_true",
                   help="fake LLM + mock Google: try the UI with no API keys or Google account")
    u.add_argument("--port", type=int, default=8765)
    u.add_argument("--host", default="127.0.0.1", help="must be 127.0.0.1; anything else is refused")
    u.set_defaults(func=_cmd_ui)

    lc = sub.add_parser("llm-check", help="one tiny real LLM call to verify the key and tool calling (manual)")
    lc.add_argument("--model", help="override GROQ_MODEL")
    lc.set_defaults(func=_cmd_llm_check)

    a = sub.add_parser("auth", help="run the Google OAuth desktop flow (3 scopes) and store the token")
    a.set_defaults(func=_cmd_auth)

    st = sub.add_parser("smoke-test", help="verify a real Google setup by hand (never in CI)")
    st.add_argument(SMOKE_FLAG, dest="yes", action="store_true", help="required: actually touch Google")
    st.add_argument("--sheet", help="spreadsheet ID (default: first allowed_spreadsheet_ids entry)")
    st.add_argument("--range", default="A1:C5", help="A1 range to read (default A1:C5)")
    st.add_argument("--to", help="draft recipient (must pass the allowlist; default: first allowed_recipients)")
    st.set_defaults(func=_cmd_smoke_test)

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
