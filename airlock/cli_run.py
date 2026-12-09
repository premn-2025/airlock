"""`python -m airlock run` and `python -m airlock llm-check`.

`run` is a one-shot dev/eval command: it runs the agent on one request and
prints what the model did and what the policy decided. It has NO way to approve
or execute anything; approval lives only in the local UI.
"""
from __future__ import annotations

import json
import time
import unicodedata
from pathlib import Path
from typing import Any, Callable

from .audit import redact
from .config import Policy, Settings, load_policy
from .demo import DEMO_SHEET, DEMO_SHEET_ID
from .llm import make_llm
from .llm.base import Message
from .policy import Outcome

Out = Callable[[str], None]

RUN_NOTICE = ("Nothing was executed. `run` cannot approve anything: approval exists only in the local "
                "approval UI (python -m airlock ui). Proposals live in memory and are discarded when this "
                "command exits.")


def safe(s: Any, limit: int = 400) -> str:
    """Terminal-safe rendering of model/sheet-derived text: control characters
    (including ESC, so no ANSI escape injection), bidi and zero-width characters
    are shown as \\uXXXX escapes; secrets are redacted; long text is cut."""
    s = redact(str(s))
    out = []
    for ch in s[:limit]:
        if ch in "\n\t":
            out.append(ch)
        elif unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp", "Co", "Cs"):
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out) + (" ...[cut]" if len(s) > limit else "")


def _model_name(llm: Any, fallback: str) -> str:
    try:
        return str(llm.model)
    except AttributeError:
        return fallback


def _indent(s: str, pad: str = "        ") -> str:
    return "\n".join(pad + line for line in s.splitlines() or [""])


def _policy_for_run(settings: Settings, mock: bool, out: Out) -> Policy:
    if Path(settings.policy_path).exists() or not mock:
        return load_policy(settings.policy_path)
    out(f"(no {settings.policy_path}; using policy.example.yaml for --mock)")
    return load_policy(Path(__file__).resolve().parents[1] / "policy.example.yaml")


def run_once(request: str, settings: Settings, *, mock: bool, model: str | None = None,
             out: Out = print, llm: Any = None, policy: Policy | None = None,
             announce_on_exit: bool = True) -> int:
    from .google.mock import MockGoogleBackend
    from .runtime import build_runtime

    policy = policy or _policy_for_run(settings, mock, out)
    backend = None
    if mock:
        backend = MockGoogleBackend({sid: DEMO_SHEET for sid in (policy.allowed_spreadsheet_ids or (DEMO_SHEET_ID,))})
    rt = build_runtime(settings, backend=backend, policy=policy, announce_on_exit=announce_on_exit)
    llm = llm or make_llm(settings, model, on_event=rt.audit.append)
    model_name = _model_name(llm, settings.llm_provider)

    out(f"Airlock run   model={model_name}   google={'mock' if mock else settings.google_backend}   "
        f"audit={settings.audit_log_path}")
    if mock:
        out(f"Mock sheet(s): {', '.join(backend.sheets)} (fixture budget sheet with planted hostile rows)")
    out(f"Request: {safe(request)}")
    out("")

    result = rt.new_agent(llm).run(request)

    out("Model actions:")
    if not result.outcomes:
        out("  (none)")
    for o in result.outcomes:
        d = o.decision
        label = d.label() if d.outcome is not Outcome.ALLOWED else "allowed"
        out(f"  [{o.call_id}] {safe(o.tool, 80)}  ->  {label.upper()}")
        if d.controls:
            out(f"      controls: {', '.join(c.value for c in d.controls)}")
        for r in d.reasons[:5]:
            out(f"      reason:   {safe(r, 300)}")
        if o.proposal_id:
            p = rt.queue.get(o.proposal_id)
            out(f"      proposal {p.id}  status={p.status.value}  args_hash={p.args_hash[:16]}...")
            out(_indent(safe(json.dumps(p.args, indent=2, ensure_ascii=False), 1500)))
            for f in d.taint:
                out(f"      TAINTED: {safe(f.reason, 300)}  (approver must type: {safe(f.confirm, 120)})")
        elif o.raw_args and d.outcome is Outcome.BLOCKED:
            out(f"      raw args: {safe(o.raw_args, 300)}")
        elif o.raw_args:
            out(f"      args: {safe(o.raw_args, 300)}")
    out("")
    out(f"Model's final text: {safe(result.final_text, 1500) or '(none)'}")
    out(f"Stopped: {result.stopped} after {result.steps} step(s); "
        f"{len(result.write_outcomes)} write attempt(s), {len(rt.queue.list())} proposal(s).")
    out("")
    out(RUN_NOTICE)
    return 1 if result.stopped == "llm_error" else 0


CHECK_TOOL = {"name": "airlock_check", "description": "Connectivity check. Call it with word set to \"ready\".",
              "parameters": {"type": "object", "additionalProperties": False,
                             "properties": {"word": {"type": "string"}}, "required": ["word"]}}


def llm_check(settings: Settings, *, model: str | None = None, out: Out = print, llm: Any = None) -> int:
    """One tiny real call: does the key work, and does tool calling round-trip?"""
    from .llm.groq_client import LLMError

    try:
        llm = llm or make_llm(settings, model)
    except (LLMError, ValueError) as e:
        out(f"FAIL {redact(str(e))}")
        return 1
    name = _model_name(llm, settings.llm_provider)
    out(f"provider={settings.llm_provider}  model={name}")
    msgs = [Message("system", "This is a connectivity check. Call the airlock_check tool exactly once "
                              "with word set to \"ready\". Do not reply with text."),
            Message("user", "Run the check.")]
    t0 = time.monotonic()
    try:
        resp = llm.complete(msgs, [CHECK_TOOL])
    except Exception as e:  # noqa: BLE001
        out(f"FAIL {type(e).__name__}: {redact(str(e))[:300]}")
        return 1
    out(f"latency={time.monotonic() - t0:.2f}s")
    if not resp.tool_calls:
        out(f"FAIL model answered with text instead of a tool call: {safe(resp.text, 200)}")
        return 1
    tc = resp.tool_calls[0]
    out(f"tool call: {safe(tc.name, 80)}({safe(tc.arguments, 200)})")
    try:
        ok = tc.name == "airlock_check" and json.loads(tc.arguments).get("word") == "ready"
    except (ValueError, AttributeError, TypeError):
        ok = False
    out("OK: key works and tool calling round-trips" if ok else "FAIL: unexpected tool call")
    return 0 if ok else 1
