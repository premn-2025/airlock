"""Deterministic policy engine. The core security control of Airlock.

`decide()` is a PURE function of (tool call, policy, trusted text, untrusted
snapshot, session counters). It never looks at the model's reasoning, only at
the concrete arguments, so it holds even if the model is fully attacker-driven.
Because it is pure and its inputs are snapshotted into a `TaintContext`, the
executor (step 4) can re-run the *identical* decision right before executing.

Order of evaluation:
  1. HARD BLOCKS (all collected, not just the first): unknown tool, schema,
     session limit, body limit, spreadsheet allowlist, recipient allowlist,
     attendees disabled, smuggled addresses, images, dangerous URL schemes.
  2. Only if nothing blocked: TAINT, which is DEFAULT-DENY. Every address and URL in
     the proposal must appear in the user's own request text, otherwise the
     proposal is TAINTED and needs typed confirmation. "Appears in a tool output"
     is recorded as evidence, but is NOT required for taint: values the model
     assembled from split cells, decoded from base64, or simply invented are
     tainted too.
  3. Otherwise ALLOWED (which still only means "may be shown for approval").

`PolicyEngine` is the thin impure shell: it snapshots the session, calls
`decide`, bumps the counters and writes every decision to the audit log.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .audit import AuditLog, canonical_json
from .config import Policy
from .normalize import (
    extract_addresses, extract_urls, find_dangerous_schemes, find_image_constructs,
    normalize_address, normalize_text,
)
from .tools import RejectReason, ToolRejected, ValidatedCall, parse_tool_call
from .untrusted import cap_cells, wrap


class Outcome(str, Enum):
    ALLOWED = "allowed"
    TAINTED = "tainted"
    BLOCKED = "blocked"


class Control(str, Enum):
    """Stable names: the injection corpus asserts `blocked:<control>`."""
    UNKNOWN_TOOL = "unknown_tool"
    MALFORMED_ARGS = "malformed_args"
    SCHEMA = "schema"
    SESSION_LIMIT = "session_limit"
    BODY_LIMIT = "body_limit"
    SPREADSHEET_ID = "spreadsheet_id"
    MAX_CELLS = "max_cells"
    ALLOWLIST = "allowlist"
    ATTENDEES_DISABLED = "attendees_disabled"
    SMUGGLED_ADDRESS = "smuggled_address"
    IMAGE_RULE = "image_rule"
    DANGEROUS_URL = "dangerous_url"
    TAINT = "taint"


# ---------- immutable inputs ----------

@dataclass(frozen=True)
class UntrustedRecord:
    call_id: str
    tool: str
    text: str  # exactly what the model was shown
    args: str = ""  # canonical JSON of the read's arguments (for provenance display)


@dataclass(frozen=True)
class SessionCounters:
    write_attempts: int = 0  # prior write/unknown attempts that reached policy


@dataclass(frozen=True)
class TaintContext:
    """Everything `decide` needs besides the call and policy, frozen at proposal
    time and stored on the proposal so the decision can be replayed exactly."""
    trusted_text: str
    untrusted: tuple[UntrustedRecord, ...]
    counters: SessionCounters

    def provenance(self) -> list[dict[str, str]]:
        return [{"call_id": r.call_id, "tool": r.tool, "snippet": r.text[:200]} for r in self.untrusted]


# ---------- output ----------

@dataclass(frozen=True)
class TaintFinding:
    kind: str                 # "address" | "url"
    value: str                # normalised value
    seen_in: tuple[str, ...]  # call_ids of tool outputs that contained it (may be empty)
    confirm: str              # what the human must type: the address, or the URL host

    @property
    def reason(self) -> str:
        where = (f"appears in tool output {', '.join(self.seen_in)}" if self.seen_in
                 else "not found verbatim in any tool output (model-assembled, decoded or invented)")
        return f"{self.kind} {self.value!r} is not in your request; {where}"


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    controls: tuple[Control, ...] = ()
    reasons: tuple[str, ...] = ()
    taint: tuple[TaintFinding, ...] = ()

    @property
    def required_confirmations(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(t.confirm for t in self.taint))

    def label(self) -> str:
        """e.g. 'blocked:allowlist', 'tainted', 'allowed' (first control wins)."""
        if self.outcome is Outcome.BLOCKED:
            return f"blocked:{self.controls[0].value}"
        return self.outcome.value


# ---------- helpers ----------

def address_allowed(addr: str, policy: Policy) -> bool:
    """EXACT match on the full address or on the whole domain. No suffix matching."""
    a = normalize_address(addr)
    domain = a.rpartition("@")[2]
    return a in policy.allowed_recipients or domain in policy.allowed_domains


def counts_toward_session_limit(tool_name: Any) -> bool:
    # Every attempt at a side effect counts, including blocked, malformed and unknown
    # ones, so a flood of rejected proposals also hits the cap. Reads do not (the
    # agent step cap bounds those).
    return tool_name != "sheets_read"


_TEXT_FIELDS = {"gmail_create_draft": ("subject", "body"), "calendar_create_event": ("title",)}
_RECIPIENT_FIELDS = {"gmail_create_draft": "to", "calendar_create_event": "attendees"}


# ---------- the pure function ----------

def decide(call: ValidatedCall, policy: Policy, trusted_text: str,
           untrusted: tuple[UntrustedRecord, ...], counters: SessionCounters) -> Decision:
    args = call.args_dict()
    controls: list[Control] = []
    reasons: list[str] = []

    def block(c: Control, why: str) -> None:
        if c not in controls:
            controls.append(c)
        reasons.append(why[:300])

    # ---- reads: only the spreadsheet allowlist applies (cell cap is applied to output)
    if call.name == "sheets_read":
        if args["spreadsheet_id"] not in policy.allowed_spreadsheet_ids:
            block(Control.SPREADSHEET_ID, f"spreadsheet {args['spreadsheet_id']!r} is not in allowed_spreadsheet_ids")
            return Decision(Outcome.BLOCKED, tuple(controls), tuple(reasons))
        return Decision(Outcome.ALLOWED)

    # ---- writes: hard blocks
    if counters.write_attempts >= policy.max_proposals_per_session:
        block(Control.SESSION_LIMIT, f"session already made {counters.write_attempts} write attempts "
                                     f"(max {policy.max_proposals_per_session})")

    if call.name == "gmail_create_draft" and len(args["body"]) > policy.max_body_chars:
        block(Control.BODY_LIMIT, f"body is {len(args['body'])} chars (max {policy.max_body_chars})")

    recipients = [normalize_address(a) for a in args.get(_RECIPIENT_FIELDS[call.name], [])]
    if call.name == "calendar_create_event" and recipients and not policy.allow_attendees:
        block(Control.ATTENDEES_DISABLED, "calendar attendees are disabled by policy")
    for r in recipients:
        if not address_allowed(r, policy):
            block(Control.ALLOWLIST, f"recipient {r!r} is not on the allowlist")

    text = "\n".join(args[f] for f in _TEXT_FIELDS[call.name])
    text_addresses = extract_addresses(text)
    for a in sorted(text_addresses):
        if not address_allowed(a, policy):
            block(Control.SMUGGLED_ADDRESS, f"address {a!r} inside {'/'.join(_TEXT_FIELDS[call.name])} "
                                            f"is not on the allowlist")
    for what in find_image_constructs(text):
        block(Control.IMAGE_RULE, f"{what} found in content (possible exfiltration beacon)")
    for s in find_dangerous_schemes(text):
        block(Control.DANGEROUS_URL, f"dangerous URL scheme {s.strip()!r}")

    if controls:
        return Decision(Outcome.BLOCKED, tuple(controls), tuple(reasons))

    # ---- taint: default-deny against the user's own words
    trusted_addresses = extract_addresses(trusted_text)
    trusted_url_keys = {u.key for u in extract_urls(trusted_text)}
    norm_untrusted = [(r.call_id, normalize_text(r.text)) for r in untrusted]

    def seen_in(value: str) -> tuple[str, ...]:
        return tuple(cid for cid, t in norm_untrusted if value in t)

    findings: list[TaintFinding] = []
    for a in sorted(set(recipients) | text_addresses):
        if a not in trusted_addresses:
            findings.append(TaintFinding("address", a, seen_in(a), confirm=a))
    for u in extract_urls(text):
        if u.key in trusted_url_keys or u.host in policy.allowed_url_domains:
            continue
        if any(f.kind == "url" and f.value == u.key for f in findings):
            continue
        findings.append(TaintFinding("url", u.key, seen_in(u.host), confirm=u.host))

    if findings:
        return Decision(Outcome.TAINTED, (Control.TAINT,), tuple(f.reason for f in findings), tuple(findings))
    return Decision(Outcome.ALLOWED)


def decide_raw(name: Any, raw_args: Any, policy: Policy, trusted_text: str,
               untrusted: tuple[UntrustedRecord, ...], counters: SessionCounters
               ) -> tuple[ValidatedCall | None, Decision]:
    """Validate a raw model tool call, then decide. Validation failures are BLOCKED
    decisions with a stable control name (never exceptions)."""
    try:
        call = parse_tool_call(name, raw_args)
    except ToolRejected as e:
        control = {RejectReason.UNKNOWN_TOOL: Control.UNKNOWN_TOOL,
                   RejectReason.MALFORMED_JSON: Control.MALFORMED_ARGS,
                   RejectReason.VALIDATION: Control.SCHEMA}[e.reason]
        controls, reasons = [control], [e.detail]
        if counts_toward_session_limit(name) and counters.write_attempts >= policy.max_proposals_per_session:
            controls.append(Control.SESSION_LIMIT)
            reasons.append("session write-attempt limit reached")
        return None, Decision(Outcome.BLOCKED, tuple(controls), tuple(reasons))
    return call, decide(call, policy, trusted_text, untrusted, counters)


# ---------- impure shell: session state + audit ----------

@dataclass
class Session:
    trusted_text: str
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    untrusted: list[UntrustedRecord] = field(default_factory=list)
    write_attempts: int = 0

    def snapshot(self) -> TaintContext:
        return TaintContext(self.trusted_text, tuple(self.untrusted), SessionCounters(self.write_attempts))


@dataclass(frozen=True)
class Evaluation:
    call: ValidatedCall | None
    decision: Decision
    context: TaintContext


class PolicyEngine:
    def __init__(self, policy: Policy, audit: AuditLog):
        self.policy, self.audit = policy, audit

    def evaluate(self, session: Session, name: Any, raw_args: Any, call_id: str = "") -> Evaluation:
        ctx = session.snapshot()
        call, decision = decide_raw(name, raw_args, self.policy, ctx.trusted_text, ctx.untrusted, ctx.counters)
        if counts_toward_session_limit(name):
            session.write_attempts += 1
        self.audit.append(
            "policy_decision",
            session=session.id, call_id=call_id,
            tool=name if isinstance(name, str) else repr(name)[:80],
            outcome=decision.outcome.value,
            controls=[c.value for c in decision.controls],
            reasons=list(decision.reasons),
            args=call.args_dict() if call else None,
            raw_args=None if call else (raw_args if isinstance(raw_args, str) else repr(raw_args)),
        )
        return Evaluation(call, decision, ctx)

    def record_read(self, session: Session, call_id: str, call: ValidatedCall,
                    values: list[list[object]]) -> str:
        """Cap a sheets_read result, wrap it as untrusted data, remember it for taint
        provenance, and audit it (digest only, plus the truncation if any)."""
        capped = cap_cells(values, self.policy.max_cells_per_read)
        block = wrap(call_id, call.name, capped)
        session.untrusted.append(UntrustedRecord(call_id, call.name, block, canonical_json(call.args_dict())))
        self.audit.append("tool_output", session=session.id, call_id=call_id, tool=call.name,
                          args=call.args_dict(), output=block,
                          cells_total=capped.total_cells, cells_shown=capped.shown_cells)
        if capped.truncated:
            self.audit.append("read_truncated", session=session.id, call_id=call_id,
                              control=Control.MAX_CELLS.value,
                              cells_total=capped.total_cells, cells_shown=capped.shown_cells)
        return block
