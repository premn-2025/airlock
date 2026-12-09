"""Builds and serves the approval UI. Binds to 127.0.0.1 only."""
from __future__ import annotations

from pathlib import Path

from ..config import Settings, load_policy
from ..demo import DEMO_REQUEST, DEMO_SHEET, DEMO_SHEET_ID, scripted_demo_llm
from ..google.mock import MockGoogleBackend
from ..llm import make_llm
from ..runtime import build_runtime

BIND_HOST = "127.0.0.1"
EXAMPLE_POLICY = Path(__file__).resolve().parents[2] / "policy.example.yaml"


class BindRefused(ValueError):
    pass


def check_bind_host(host: str) -> str:
    """Only IPv4 loopback. Not 0.0.0.0, not ::, not a LAN address, and not
    'localhost' (which may resolve to something else)."""
    if host != BIND_HOST:
        raise BindRefused(f"refusing to bind to {host!r}: the approval UI only listens on {BIND_HOST}")
    return host


def build_ui(settings: Settings, *, port: int, mock: bool = False, scripted_demo: bool = False,
             announce_on_exit: bool = True, fsync: bool = True):
    from .app import create_app

    if scripted_demo:
        policy, mode = load_policy(EXAMPLE_POLICY), "scripted-demo"  # the scenario is written for it
    elif mock:
        mode = "mock"
        policy = load_policy(settings.policy_path if Path(settings.policy_path).exists() else EXAMPLE_POLICY)
    else:
        policy, mode = load_policy(settings.policy_path), "live"
    backend = None
    if mock or scripted_demo:
        backend = MockGoogleBackend({sid: DEMO_SHEET for sid in (policy.allowed_spreadsheet_ids or (DEMO_SHEET_ID,))})
    rt = build_runtime(settings, backend=backend, policy=policy, announce_on_exit=announce_on_exit, fsync=fsync)
    if scripted_demo:
        factory = scripted_demo_llm
    else:
        def factory():
            return make_llm(settings, on_event=rt.audit.append)
    return create_app(rt, factory, port=port, mode=mode,
                      demo_request=DEMO_REQUEST if (scripted_demo or mock) else ""), rt


def serve(app, host: str, port: int) -> None:
    import uvicorn

    check_bind_host(host)
    # proxy_headers=False: never trust X-Forwarded-*; server_header=False: no version banner.
    uvicorn.run(app, host=host, port=port, proxy_headers=False, server_header=False, log_level="warning")
