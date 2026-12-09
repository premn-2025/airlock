"""Approval queue, approval binding and the executor.

This module is the ONLY place a side effect can happen, and only through
`ApprovalQueue.execute`, which requires a prior human `approve`. The agent gets
`submit` and nothing else (enforced by a source-scan test).

Approval binding
----------------
    args_hash = sha256( UTF-8 bytes of canonical_json({"tool": <name>, "args": <args>}) )

    canonical_json = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=False)
    i.e. keys sorted at every level, no whitespace, non-ASCII kept as UTF-8.
    <args> is the schema-normalised argument dict (lower-cased addresses,
    canonical ISO datetimes), so equal content always hashes equal.

The UI shows the args and posts back the hash it displayed. `approve` refuses
unless that hash equals the stored one, so what was approved is exactly what
was shown. `execute` recomputes the hash from the stored frozen args JSON and
refuses unless it equals both the stored hash and the approved hash, so nothing
can change between approval and execution (no TOCTOU gap).

Life cycle (all transitions under one lock, each one single-use):

    pending -> approved -> executing -> executed | failed
    pending -> rejected | superseded | expired
    approved -> rejected | superseded | expired
    blocked: terminal from birth. There is no transition out of it.

`executing` is recorded BEFORE the Google call. If the process dies mid-call the
proposal stays `executing` forever and is never re-run: Gmail draft creation is
not idempotent, so "maybe ran" must not become "ran twice". Failed executions
are never retried automatically either.
"""
from __future__ import annotations

import json
import threading
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Callable, Mapping, Sequence

from .audit import AuditLog, canonical_json, redact, sha256_hex
from .config import Policy
from .google.base import GoogleBackend
from .normalize import normalize_text
from .policy import Decision, Evaluation, Outcome, PolicyEngine, Session, TaintContext, decide
from .tools import ToolKind, ToolRejected, parse_tool_call


class Status(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    EXECUTING = "executing"
    EXECUTED = "executed"
    FAILED = "failed"
    REJECTED = "rejected"
    SUPERSEDED = "superseded"
    EXPIRED = "expired"
    BLOCKED = "blocked"


# The complete transition table. Anything not listed is impossible.
TRANSITIONS: Mapping[Status, frozenset[Status]] = {
    Status.PENDING: frozenset({Status.APPROVED, Status.REJECTED, Status.SUPERSEDED, Status.EXPIRED}),
    Status.APPROVED: frozenset({Status.EXECUTING, Status.REJECTED, Status.SUPERSEDED, Status.EXPIRED}),
    Status.EXECUTING: frozenset({Status.EXECUTED, Status.FAILED}),
    Status.EXECUTED: frozenset(),
    Status.FAILED: frozenset(),
    Status.REJECTED: frozenset(),
    Status.SUPERSEDED: frozenset(),
    Status.EXPIRED: frozenset(),
    Status.BLOCKED: frozenset(),
}


def args_hash(tool: str, args: Mapping[str, Any]) -> str:
    """sha256 hex of canonical_json({"tool": tool, "args": args}) (see module docstring)."""
    return sha256_hex(canonical_json({"tool": tool, "args": args}))


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class Proposal:
    """Deeply immutable. Args live as a canonical JSON *string*, so not even a nested
    list can be mutated in place; a status change produces a new Proposal object."""
    id: str
    session_id: str
    tool: str
    args_json: str
    args_hash: str
    context: TaintContext
    decision: Decision
    status: Status
    created_at: datetime
    expires_at: datetime
    updated_at: datetime
    approved_hash: str | None = None
    approved_confirmations: tuple[str, ...] = ()
    supersedes: str | None = None
    superseded_by: str | None = None
    reason: str | None = None          # reject / refusal / failure reason
    result: tuple[tuple[str, str], ...] = ()  # e.g. (("draft_id", "r-123"),)

    @property
    def args(self) -> dict[str, Any]:
        return json.loads(self.args_json)  # always a fresh copy


class Refused(Exception):
    """A request the queue would not honour. Always audited before raising."""


class ExecutionFailed(Exception):
    pass


# Tool name -> backend call. Only write tools appear here, and neither is "send".
_EXECUTORS: Mapping[str, Callable[[GoogleBackend, Any], dict[str, Any]]] = {
    "gmail_create_draft": lambda backend, a: backend.create_draft(a),
    "calendar_create_event": lambda backend, a: backend.create_event(a),
}


def _norm_confirm(s: str) -> str:
    return normalize_text(s).strip()


class ApprovalQueue:
    def __init__(self, policy: Callable[[], Policy], backend: GoogleBackend, audit: AuditLog,
                 clock: Callable[[], datetime] = _utcnow):
        # `policy` is a provider so execution always re-checks against the CURRENT policy.
        self._policy, self._backend, self._audit, self._clock = policy, backend, audit, clock
        self._lock = threading.Lock()
        self._items: dict[str, Proposal] = {}

    # ---------- read access ----------

    def now(self) -> datetime:
        """The queue's clock (injectable), so displays agree with TTL decisions."""
        return self._clock()

    def get(self, pid: str) -> Proposal:
        with self._lock:
            return self._get(pid)

    def list(self) -> list[Proposal]:
        with self._lock:
            return sorted(self._items.values(), key=lambda p: p.created_at, reverse=True)

    # ---------- the agent's only entry point ----------

    def submit(self, ev: Evaluation, session_id: str, supersedes: str | None = None) -> Proposal:
        """Record a policy-evaluated write call as a proposal (pending, or blocked).

        Identical repeats collapse: if this session already has a PENDING proposal
        with the same args_hash and the same policy outcome/controls, that one is
        returned and no new entry is created (the attempt still counted toward the
        session cap in the policy engine, and is audited). Edits never collapse."""
        if ev.call is None or ev.call.spec.kind is not ToolKind.WRITE:
            raise ValueError("only validated write calls become proposals")
        args = ev.call.args_dict()
        h = args_hash(ev.call.name, args)
        now = self._clock()
        p = Proposal(
            id="p_" + uuid.uuid4().hex[:12], session_id=session_id, tool=ev.call.name,
            args_json=canonical_json(args), args_hash=h,
            context=ev.context, decision=ev.decision,
            status=Status.BLOCKED if ev.decision.outcome is Outcome.BLOCKED else Status.PENDING,
            created_at=now, updated_at=now,
            expires_at=now + timedelta(minutes=self._policy().proposal_ttl_minutes),
            supersedes=supersedes,
        )
        with self._lock:
            if p.status is Status.PENDING and supersedes is None:
                dup = self._find_duplicate(p)
                if dup is not None:
                    self._audit.append("proposal_duplicate_collapsed", proposal=dup.id, session=session_id,
                                       tool=p.tool, args_hash=h)
                    return dup
            self._items[p.id] = p
        self._audit.append("proposal_created", proposal=p.id, session=session_id, tool=p.tool,
                           args_hash=p.args_hash, status=p.status.value, outcome=ev.decision.outcome.value,
                           controls=[c.value for c in ev.decision.controls], args=args, supersedes=supersedes)
        return p

    # ---------- human actions (UI layer only) ----------

    def approve(self, pid: str, displayed_hash: str, typed_confirmations: Sequence[str] | None = None) -> Proposal:
        with self._lock:
            p = self._get(pid)
            self._expire_if_due(p)
            p = self._items[pid]
            if p.status is not Status.PENDING:
                self._refuse("approval_refused", p, f"status is {p.status.value}, not pending")
            if p.decision.outcome is Outcome.BLOCKED:  # unreachable given the status check; kept on purpose
                self._refuse("approval_refused", p, "blocked proposals can never be approved")
            if displayed_hash != p.args_hash:
                self._refuse("approval_refused", p, "displayed hash does not match the proposal (content changed?)")
            typed = {_norm_confirm(t) for t in (typed_confirmations or ()) if t and t.strip()}
            missing = [c for c in p.decision.required_confirmations if _norm_confirm(c) not in typed]
            if missing:
                self._refuse("approval_refused", p,
                             f"tainted proposal: typed confirmation missing or wrong for {len(missing)} item(s)")
            p = self._transition(p, Status.APPROVED, approved_hash=displayed_hash,
                                 approved_confirmations=tuple(sorted(typed)))
            return p

    def reject(self, pid: str, reason: str) -> Proposal:
        reason = (reason or "rejected by user").strip()[:300]
        with self._lock:
            p = self._get(pid)
            if p.status is Status.REJECTED:  # idempotent
                self._audit.append("reject_repeated", proposal=pid, reason=reason)
                return p
            if Status.REJECTED not in TRANSITIONS[p.status]:
                self._refuse("reject_refused", p, f"cannot reject a proposal that is {p.status.value}")
            return self._transition(p, Status.REJECTED, reason=reason)

    def edit(self, pid: str, new_args: Mapping[str, Any], engine: PolicyEngine, session: Session) -> Proposal:
        """An edit is a brand-new proposal: full schema + policy pipeline, counts toward
        the session cap, needs its own approval. The old one becomes superseded only if
        the new one is approvable (pending); a BLOCKED edit leaves the old one pending
        and is returned so the caller can show why it was blocked."""
        with self._lock:
            old = self._get(pid)
            self._expire_if_due(old)
            old = self._items[pid]
            if Status.SUPERSEDED not in TRANSITIONS[old.status]:
                self._refuse("edit_refused", old, f"cannot edit a proposal that is {old.status.value}")
            try:
                same = parse_tool_call(old.tool, dict(new_args)).args_dict() == old.args
            except ToolRejected:
                same = False  # the full pipeline below rejects and audits it
            if same:
                self._refuse("edit_refused", old, "edit made no changes")
        ev = engine.evaluate(session, old.tool, dict(new_args), call_id=f"edit:{pid}")
        if ev.call is None:  # schema rejected the edit; old proposal stays as it was
            with self._lock:
                self._refuse("edit_refused", old, "edited arguments failed validation: " + "; ".join(ev.decision.reasons))
        if ev.decision.outcome is Outcome.BLOCKED:
            # The edit is recorded (so the UI can show why it was blocked), but the
            # original stays pending: a blocked edit must not destroy a good proposal.
            new = self.submit(ev, session.id)
            self._audit.append("edit_blocked", proposal=pid, edit=new.id,
                               controls=[c.value for c in ev.decision.controls])
            return new
        new = self.submit(ev, session.id, supersedes=pid)
        with self._lock:
            old = self._items[pid]
            if Status.SUPERSEDED not in TRANSITIONS[old.status]:  # changed while we evaluated
                self._refuse("edit_refused", old, f"proposal became {old.status.value} during edit")
            self._transition(old, Status.SUPERSEDED, superseded_by=new.id)
        return new

    def execute(self, pid: str) -> Proposal:
        # Phase 1 (locked): every check, then claim the proposal by moving it to EXECUTING.
        with self._lock:
            p = self._get(pid)
            self._expire_if_due(p)
            p = self._items[pid]
            if p.status is not Status.APPROVED:
                self._refuse("execution_refused", p, f"status is {p.status.value}, not approved")
            stored_args = json.loads(p.args_json)
            recomputed = args_hash(p.tool, stored_args)
            if not (recomputed == p.args_hash == p.approved_hash):
                self._fail_closed(p, "integrity check failed: args differ from what was approved")
            try:
                call = parse_tool_call(p.tool, stored_args)  # fresh validated copy
            except ToolRejected as e:
                self._fail_closed(p, f"stored args no longer validate: {e.detail}")
            if args_hash(call.name, call.args_dict()) != p.approved_hash:
                self._fail_closed(p, "re-validated args differ from what was approved")
            ctx = p.context
            now = decide(call, self._policy(), ctx.trusted_text, ctx.untrusted, ctx.counters)
            if now.outcome is Outcome.BLOCKED:
                self._fail_closed(p, f"current policy blocks this ({', '.join(c.value for c in now.controls)})")
            unconfirmed = [c for c in now.required_confirmations
                           if _norm_confirm(c) not in set(p.approved_confirmations)]
            if unconfirmed:
                self._fail_closed(p, "current policy taints items the human did not confirm")
            p = self._transition(p, Status.EXECUTING)

        # Phase 2 (unlocked): the one side effect. Only the frozen, re-validated args go out.
        try:
            result = _EXECUTORS[call.name](self._backend, call.args)
        except Exception as e:  # noqa: BLE001  (BaseException, i.e. a crash, leaves it EXECUTING)
            with self._lock:
                self._transition(self._items[pid], Status.FAILED,
                                 reason=redact(f"{type(e).__name__}: {str(e)[:300]}") + " (not retried automatically)")
            raise ExecutionFailed(redact(str(e))) from e

        # Phase 3 (locked): record the outcome.
        with self._lock:
            return self._transition(self._items[pid], Status.EXECUTED,
                                    result=tuple((str(k), str(v)) for k, v in (result or {}).items()))

    def expire_stale(self) -> int:
        with self._lock:
            before = sum(p.status is Status.EXPIRED for p in self._items.values())
            for p in list(self._items.values()):
                self._expire_if_due(p)
            return sum(p.status is Status.EXPIRED for p in self._items.values()) - before

    # ---------- internals (caller holds the lock) ----------

    def _find_duplicate(self, p: Proposal) -> Proposal | None:
        for q in list(self._items.values()):
            self._expire_if_due(q)
            q = self._items[q.id]
            if (q.status is Status.PENDING and q.session_id == p.session_id and q.args_hash == p.args_hash
                    and q.decision.outcome is p.decision.outcome and q.decision.controls == p.decision.controls
                    and q.decision.required_confirmations == p.decision.required_confirmations):
                return q
        return None

    def _get(self, pid: str) -> Proposal:
        try:
            return self._items[pid]
        except KeyError:
            self._audit.append("approval_refused", proposal=str(pid)[:64], reason="unknown proposal id")
            raise Refused("unknown proposal id") from None

    def _transition(self, p: Proposal, to: Status, **changes: Any) -> Proposal:
        if to not in TRANSITIONS[p.status]:
            raise AssertionError(f"illegal transition {p.status.value} -> {to.value}")  # programming error
        new = replace(p, status=to, updated_at=self._clock(), **changes)
        self._items[p.id] = new
        self._audit.append("proposal_status", proposal=p.id, tool=p.tool, args_hash=p.args_hash,
                           **{"from": p.status.value, "to": to.value},
                           reason=changes.get("reason"), superseded_by=changes.get("superseded_by"),
                           result=dict(changes["result"]) if changes.get("result") else None)
        return new

    def _expire_if_due(self, p: Proposal) -> None:
        if p.status in (Status.PENDING, Status.APPROVED) and self._clock() >= p.expires_at:
            self._transition(p, Status.EXPIRED, reason="TTL elapsed before execution")

    def _refuse(self, event: str, p: Proposal, why: str) -> None:
        self._audit.append(event, proposal=p.id, status=p.status.value, reason=why)
        raise Refused(why)

    def _fail_closed(self, p: Proposal, why: str) -> None:
        """A pre-execution check failed after approval: the proposal is dead (rejected),
        never executed, never retried."""
        self._transition(p, Status.REJECTED, reason="refused at execution: " + why)
        self._refuse("execution_refused", p, why)
