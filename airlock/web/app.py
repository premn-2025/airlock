"""The local approval UI. This is the ONLY layer that may approve or execute
(enforced by a source scan, see tests/test_separation.py).

Request hardening, in order, for EVERY request:
  1. Host must be exactly 127.0.0.1:<port> or localhost:<port>. This defends
     against DNS rebinding: a rebound attacker page sends its own hostname.
  2. Non-GET requests:
     * must be POST;
     * must carry a Content-Length no larger than MAX_BODY_BYTES;
     * Origin, Referer and Sec-Fetch-Site are checked when present.
  3. POST handlers check the per-process random CSRF token in the form.
  4. Security headers are added to every response, errors included.
GET handlers never change state. They do not even run the TTL sweep. An
expired proposal is SHOWN as expired, and the transition happens on the next POST.
"""
from __future__ import annotations

import hmac
import re
import secrets
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from ..approval import ExecutionFailed, Proposal, Refused, Status
from ..audit import redact, sha256_hex
from ..llm.base import LLMClient
from ..policy import Outcome, Session
from ..runtime import Runtime
from .render import all_strings, char_stats, final_text, visible

HERE = Path(__file__).resolve().parent
MAX_BODY_BYTES = 64 * 1024
MAX_REQUEST_CHARS = 2000
REFRESH_SECONDS = 2

SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'none'; style-src 'self'; form-action 'self'; "
                                "base-uri 'none'; frame-ancestors 'none'"),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

# Flash messages are chosen from this fixed table; user input is never reflected via the URL.
MESSAGES = {
    "executed": ("ok", "Approved and executed."),
    "rejected": ("ok", "Rejected."),
    "edited": ("ok", "Edit created as a NEW proposal. It needs its own approval; the original is superseded."),
    "edit_blocked": ("warn", "The edit was BLOCKED by policy. The original proposal is unchanged and still pending."),
    "failed": ("err", "Execution failed. Nothing is retried automatically; see the reason below."),
}

TOOL_LABELS = {
    "gmail_create_draft": "Gmail DRAFT (never sent: you send it yourself from Gmail)",
    "calendar_create_event": "Calendar event (no attendees, no invitations: sendUpdates=none)",
}


@dataclass
class SessionRun:
    session: Session
    request: str
    started: datetime
    status: str = "running"  # running | done | error
    stopped: str = ""
    steps: int = 0
    final_text: str = ""
    error: str = ""
    thread: threading.Thread | None = field(default=None, repr=False)


class UIState:
    def __init__(self, rt: Runtime, llm_factory: Callable[[], LLMClient], *, mode: str, demo_request: str = ""):
        self.rt, self.llm_factory, self.mode, self.demo_request = rt, llm_factory, mode, demo_request
        self.csrf = secrets.token_urlsafe(32)
        self.sessions: dict[str, SessionRun] = {}
        self.lock = threading.Lock()

    def running(self) -> bool:
        return any(r.status == "running" for r in self.sessions.values())


def _origin_ok(value: str, allowed: set[str]) -> bool:
    parts = urlsplit(value)
    return f"{parts.scheme}://{parts.netloc}" in allowed


def create_app(rt: Runtime, llm_factory: Callable[[], LLMClient], *, port: int, mode: str = "live",
               demo_request: str = "", run_in_thread: bool = True) -> FastAPI:
    state = UIState(rt, llm_factory, mode=mode, demo_request=demo_request)
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}
    env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=True,
                      undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
    env.filters["visible"] = visible
    css = (HERE / "static" / "style.css").read_bytes()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.ui = state

    def _reject(status: int, text: str) -> Response:
        return PlainTextResponse(text, status_code=status)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        h = request.headers
        if h.get("host", "") not in allowed_hosts:
            resp = _reject(400, "bad Host header (Airlock only answers to 127.0.0.1/localhost on its own port)")
        elif request.method not in ("GET", "HEAD", "POST"):
            resp = _reject(405, "method not allowed")
        elif request.method == "POST" and "content-length" not in h:
            resp = _reject(411, "Content-Length required")
        elif request.method == "POST" and not h["content-length"].isdigit():
            resp = _reject(400, "bad Content-Length")
        elif request.method == "POST" and int(h["content-length"]) > MAX_BODY_BYTES:
            resp = _reject(413, "request body too large")
        elif request.method == "POST" and "origin" in h and not _origin_ok(h["origin"], allowed_origins):
            resp = _reject(403, "cross-origin request refused")
        elif request.method == "POST" and "referer" in h and not _origin_ok(h["referer"], allowed_origins):
            resp = _reject(403, "cross-origin referer refused")
        elif request.method == "POST" and h.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
            resp = _reject(403, "cross-site request refused")
        else:
            resp = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            resp.headers[k] = v
        return resp

    # ---------- helpers ----------

    async def form(request: Request) -> Any:
        f = await request.form(max_files=0, max_fields=50)
        token = f.get("csrf")
        if not isinstance(token, str) or not hmac.compare_digest(token, state.csrf):
            raise HTTPException(403, "missing or wrong CSRF token")
        return f

    def page(name: str, status: int = 200, **ctx: Any) -> HTMLResponse:
        ctx.setdefault("refresh", None)
        html = env.get_template(name).render(csrf=state.csrf, mode=state.mode, head=rt.audit.head(), **ctx)
        return HTMLResponse(html, status_code=status)

    def proposal_view(p: Proposal) -> dict[str, Any]:
        args = p.args
        text = final_text(p.tool, args)
        now = rt.queue.now()
        shown_status = p.status.value
        if p.status in (Status.PENDING, Status.APPROVED) and now >= p.expires_at:
            shown_status = "expired"  # display only; GET never transitions
        return {
            "p": p, "args": args, "text": text, "label": TOOL_LABELS.get(p.tool, p.tool),
            "status": shown_status, "decision": p.decision, "stats": char_stats(*all_strings(args)),
            "blocked": p.decision.outcome is Outcome.BLOCKED,
            "approvable": shown_status == "pending" and p.decision.outcome is not Outcome.BLOCKED,
            "result": dict(p.result), "reason": redact(p.reason or ""),
            "provenance": p.context.provenance(),
        }

    def session_page(sid: str, status: int = 200, msg: str | None = None, error: str | None = None) -> HTMLResponse:
        run = state.sessions.get(sid)
        if run is None:
            raise HTTPException(404, "no such session")
        reads = [{"call_id": r.call_id, "tool": r.tool, "args": r.args, "sha256": sha256_hex(r.text),
                  "snippet": r.text[:600], "full": r.text, "stats": char_stats(r.text)}
                 for r in list(run.session.untrusted)]
        props = [proposal_view(p) for p in sorted((p for p in rt.queue.list() if p.session_id == sid),
                                                  key=lambda p: p.created_at)]
        return page("session.html", status, run=run, sid=sid, reads=reads, props=props,
                    msg=MESSAGES.get(msg or ""), error=error,
                    refresh=REFRESH_SECONDS if run.status == "running" else None)

    def back(sid: str, msg: str, pid: str = "") -> RedirectResponse:
        return RedirectResponse(f"/sessions/{sid}?msg={msg}" + (f"#{pid}" if pid else ""), status_code=303)

    def owner(pid: str) -> tuple[Proposal, str]:
        try:
            p = rt.queue.get(pid)
        except Refused:
            raise HTTPException(404, "no such proposal") from None
        if p.session_id not in state.sessions:
            raise HTTPException(404, "proposal belongs to no UI session")
        return p, p.session_id

    # ---------- routes ----------

    @app.get("/static/style.css")
    def style() -> Response:
        return Response(css, media_type="text/css")

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        runs = sorted(state.sessions.items(), key=lambda kv: kv[1].started, reverse=True)
        return page("index.html", runs=runs, demo_request=state.demo_request, busy=state.running(),
                    max_chars=MAX_REQUEST_CHARS, refresh=REFRESH_SECONDS if state.running() else None)

    @app.post("/sessions")
    async def start(request: Request) -> Response:
        f = await form(request)
        text = str(f.get("request") or "").strip()
        if not text or len(text) > MAX_REQUEST_CHARS:
            raise HTTPException(400, f"request must be 1..{MAX_REQUEST_CHARS} characters")
        with state.lock:
            if state.running():
                raise HTTPException(409, "a session is already running; wait for it to finish")
            session = Session(trusted_text=text, id=uuid.uuid4().hex[:12])
            run = SessionRun(session=session, request=text, started=datetime.now(timezone.utc))
            state.sessions[session.id] = run

        def work() -> None:
            try:
                res = rt.new_agent(state.llm_factory()).run(text, session=session)
                run.stopped, run.steps, run.final_text = res.stopped, res.steps, res.final_text
                run.status = "done"
            except Exception as e:  # noqa: BLE001  never let a worker crash the UI
                run.error = redact(f"{type(e).__name__}: {e}")[:300]
                run.status = "error"
                rt.audit.append("ui_session_error", session=session.id, error=run.error)

        if run_in_thread:
            run.thread = threading.Thread(target=work, name=f"airlock-{session.id}", daemon=True)
            run.thread.start()
        else:
            work()
        return RedirectResponse(f"/sessions/{session.id}", status_code=303)

    @app.get("/sessions/{sid}", response_class=HTMLResponse)
    def view(sid: str, msg: str | None = None) -> HTMLResponse:
        if not re.fullmatch(r"[0-9a-f]{12}", sid):
            raise HTTPException(404, "no such session")
        return session_page(sid, msg=msg if msg in MESSAGES else None)

    @app.post("/proposals/{pid}/approve")
    async def approve(pid: str, request: Request) -> Response:
        f = await form(request)
        p, sid = owner(pid)
        shown_hash = str(f.get("hash") or "")
        typed = [str(v) for v in f.getlist("confirm")]
        try:
            rt.queue.approve(pid, shown_hash, typed)
            rt.queue.execute(pid)
        except Refused as e:
            return session_page(sid, 409, error=f"Refused: {e}")
        except ExecutionFailed:
            return back(sid, "failed", pid)
        return back(sid, "executed", pid)

    @app.post("/proposals/{pid}/reject")
    async def reject(pid: str, request: Request) -> Response:
        f = await form(request)
        _, sid = owner(pid)
        reason = str(f.get("reason") or "").strip()[:300] or "rejected in UI"
        try:
            rt.queue.reject(pid, reason)
        except Refused as e:
            return session_page(sid, 409, error=f"Refused: {e}")
        return back(sid, "rejected", pid)

    @app.post("/proposals/{pid}/edit")
    async def edit(pid: str, request: Request) -> Response:
        f = await form(request)
        p, sid = owner(pid)
        if p.tool == "gmail_create_draft":
            new_args: dict[str, Any] = {
                "to": [a for a in re.split(r"[,\s]+", str(f.get("to") or "")) if a],
                "subject": str(f.get("subject") or ""),
                "body": str(f.get("body") or "").replace("\r\n", "\n"),
            }
        elif p.tool == "calendar_create_event":
            new_args = {"title": str(f.get("title") or ""), "start": str(f.get("start") or ""),
                        "end": str(f.get("end") or ""), "attendees": p.args.get("attendees", [])}
        else:
            raise HTTPException(400, "this proposal cannot be edited")
        try:
            new = rt.queue.edit(pid, new_args, rt.engine, state.sessions[sid].session)
        except Refused as e:
            return session_page(sid, 409, error=f"Edit refused: {e}")
        return back(sid, "edit_blocked" if new.status is Status.BLOCKED else "edited", new.id)

    return app
