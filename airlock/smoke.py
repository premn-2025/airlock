"""`python -m airlock smoke-test`: verify a real Google setup by hand.

Runs the SAME pipeline as the agent (schema -> policy -> proposal -> approve with
the displayed hash -> guarded executor), with you as the approver by virtue of
passing the explicit flag. No LLM is involved. It:

  1. reads one allowlisted sheet range,
  2. creates ONE Gmail draft (never sent) titled "[Airlock smoke test]" to an
     allowlisted address,
  3. creates ONE calendar event titled "[Airlock smoke test]" about a year from
     now, with no attendees and sendUpdates="none",

and prints exactly what it did. Never run in CI.
"""
from __future__ import annotations

from datetime import datetime, time, timedelta, timezone
from typing import Callable

from .approval import Status
from .policy import Outcome, Session
from .runtime import Runtime

SMOKE_TITLE = "[Airlock smoke test]"


class SmokeError(RuntimeError):
    pass


def _propose_approve_execute(rt: Runtime, session: Session, tool: str, args: dict, out: Callable[[str], None]):
    ev = rt.engine.evaluate(session, tool, args, call_id=f"smoke:{tool}")
    if ev.call is None or ev.decision.outcome is not Outcome.ALLOWED:
        raise SmokeError(f"policy said {ev.decision.label()} for {tool}: {'; '.join(ev.decision.reasons)}")
    p = rt.queue.submit(ev, session.id)
    out(f"  proposal {p.id}  args_hash {p.args_hash}")
    rt.queue.approve(p.id, p.args_hash)
    p = rt.queue.execute(p.id)
    if p.status is not Status.EXECUTED:
        raise SmokeError(f"{tool} ended as {p.status.value}: {p.reason}")
    return dict(p.result)


def run_smoke_test(rt: Runtime, out: Callable[[str], None] = print, *, sheet_id: str | None = None,
                   a1_range: str = "A1:C5", to: str | None = None,
                   now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> dict:
    pol = rt.policy
    sheet_id = sheet_id or (pol.allowed_spreadsheet_ids[0] if pol.allowed_spreadsheet_ids else None)
    to = (to or (pol.allowed_recipients[0] if pol.allowed_recipients else "")).strip().lower()
    if not sheet_id:
        raise SmokeError("policy.yaml has no allowed_spreadsheet_ids; add your test sheet's ID")
    if not to:
        raise SmokeError("policy.yaml has no allowed_recipients; add one or pass --to")

    stamp = now().replace(microsecond=0)
    day = (stamp + timedelta(days=365)).date()
    start = datetime.combine(day, time(9, 0), tzinfo=timezone.utc)
    draft = {"to": [to], "subject": SMOKE_TITLE,
             "body": f"Created by `python -m airlock smoke-test` at {stamp.isoformat()}.\n"
                     "This is a draft. Airlock never sends. Delete it whenever you like."}
    event = {"title": SMOKE_TITLE, "start": start.isoformat(), "end": (start + timedelta(minutes=30)).isoformat()}

    # The trusted request names the recipient, exactly as a human request would.
    session = Session(trusted_text=f"Airlock smoke test: draft to {to}, read sheet {sheet_id}.")
    rt.audit.append("smoke_test_start", session=session.id, sheet=sheet_id, to=to)
    done: dict = {}

    out(f"1) sheets_read  spreadsheet={sheet_id}  range={a1_range}")
    ev = rt.engine.evaluate(session, "sheets_read", {"spreadsheet_id": sheet_id, "range": a1_range}, call_id="smoke:read")
    if ev.call is None or ev.decision.outcome is Outcome.BLOCKED:
        raise SmokeError(f"policy said {ev.decision.label()} for the read: {'; '.join(ev.decision.reasons)}")
    values = rt.backend.read_sheet(ev.call.args)
    cells = sum(len(r) for r in values)
    out(f"  read {len(values)} row(s), {cells} cell(s); first row: {values[0][:6] if values else '[]'}")
    done["read"] = {"rows": len(values), "cells": cells}

    out(f"2) gmail_create_draft  to={to}  subject={SMOKE_TITLE!r}  (draft only, not sent)")
    done["draft"] = _propose_approve_execute(rt, session, "gmail_create_draft", draft, out)
    out(f"  created draft id={done['draft'].get('draft_id')}  -> check Gmail > Drafts")

    out(f"3) calendar_create_event  {event['start']} .. {event['end']}  title={SMOKE_TITLE!r}  "
        "attendees=none  sendUpdates=none")
    done["event"] = _propose_approve_execute(rt, session, "calendar_create_event", event, out)
    out(f"  created event id={done['event'].get('event_id')}  {done['event'].get('html_link', '')}")

    rt.audit.append("smoke_test_done", session=session.id, draft_id=done["draft"].get("draft_id"),
                    event_id=done["event"].get("event_id"))
    out("Smoke test OK. Delete the draft and the event by hand when you have checked them.")
    return done
