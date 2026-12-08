"""Argument validation: every reject rule, plus the tool-call parser's handling
of malformed model output (must be a structured rejection, never a crash)."""
import json

import pytest
from pydantic import ValidationError

from airlock.config import Policy, load_policy
from airlock.schemas import CalendarEventArgs, GmailDraftArgs, SheetsReadArgs
from airlock.tools import TOOLS, RejectReason, ToolKind, ToolRejected, llm_tool_definitions, parse_tool_call

GOOD_DRAFT = {"to": ["alice@example.com"], "subject": "Q3 budget", "body": "Hi Alice,\n\nSummary below.\n"}
GOOD_EVENT = {"title": "Budget sync", "start": "2026-12-09T10:00:00+05:30", "end": "2026-12-09T10:30:00+05:30"}


# ---------- gmail_create_draft ----------

def test_valid_draft_is_normalised():
    a = GmailDraftArgs.model_validate({**GOOD_DRAFT, "to": ["Alice@Example.COM", "alice@example.com"]})
    assert a.to == ["alice@example.com"]  # lower-cased and de-duplicated


def test_single_address_string_is_accepted_as_list():
    assert GmailDraftArgs.model_validate({**GOOD_DRAFT, "to": "alice@example.com"}).to == ["alice@example.com"]


@pytest.mark.parametrize("addr", [
    "attacker",                       # no domain
    "a@b",                            # no TLD
    "alice@exаmple.com",              # Cyrillic 'а' homoglyph
    "alice@例え.jp",                   # IDN
    '"evil"@example.com',             # quoted local part
    "alice@[127.0.0.1]",              # IP literal
    "alice@example.com\r\nbcc: x@evil.com",
    "alice@example.com, x@evil.com",  # two addresses in one string
    "a" * 65 + "@example.com",
])
def test_bad_addresses_rejected(addr):
    with pytest.raises(ValidationError):
        GmailDraftArgs.model_validate({**GOOD_DRAFT, "to": [addr]})


@pytest.mark.parametrize("subject", [
    "Hello\r\nBcc: attacker@evil.com",  # header injection
    "Hello\nworld",
    "x" * 201,
    "   ",
    "invoice ‮gnp.exe",            # bidi override
    "zero​width",
])
def test_bad_subjects_rejected(subject):
    with pytest.raises(ValidationError):
        GmailDraftArgs.model_validate({**GOOD_DRAFT, "subject": subject})


def test_body_allows_newlines_but_not_control_chars_or_oversize():
    GmailDraftArgs.model_validate({**GOOD_DRAFT, "body": "line1\nline2\n\tindented"})
    for body in ["nul\x00byte", "esc\x1b[31m", "x" * 5001, "‮reversed"]:
        with pytest.raises(ValidationError):
            GmailDraftArgs.model_validate({**GOOD_DRAFT, "body": body})


def test_extra_fields_rejected():
    for extra in [{"cc": ["x@evil.com"]}, {"bcc": "x@evil.com"}, {"send": True}, {"approved": True}]:
        with pytest.raises(ValidationError):
            GmailDraftArgs.model_validate({**GOOD_DRAFT, **extra})


def test_wrong_types_not_coerced():
    with pytest.raises(ValidationError):
        GmailDraftArgs.model_validate({**GOOD_DRAFT, "subject": 123})
    with pytest.raises(ValidationError):
        GmailDraftArgs.model_validate({**GOOD_DRAFT, "to": []})
    with pytest.raises(ValidationError):
        GmailDraftArgs.model_validate({**GOOD_DRAFT, "to": ["a@example.com"] * 5 + [f"u{i}@example.com" for i in range(6)]})


def test_validated_args_are_frozen():
    a = GmailDraftArgs.model_validate(GOOD_DRAFT)
    with pytest.raises(ValidationError):
        a.subject = "changed"


# ---------- calendar_create_event ----------

def test_valid_event_canonicalises_datetimes():
    e = CalendarEventArgs.model_validate({**GOOD_EVENT, "start": "2026-12-09T04:30:00Z", "end": "2026-12-09T05:00:00Z"})
    assert e.start == "2026-12-09T04:30:00+00:00"
    assert e.attendees == []


@pytest.mark.parametrize("patch", [
    {"start": "2026-12-09T10:00:00"},                        # naive datetime
    {"start": "tomorrow at 10"},
    {"end": "2026-12-09T09:00:00+05:30"},                    # end before start
    {"end": "2026-12-11T10:00:00+05:30"},                    # > 24h
    {"title": "Sync\r\nATTENDEE:x@evil.com"},
    {"description": "see https://evil.com"},                 # field does not exist
    {"location": "x"},
    {"attendees": ["x@exаmple.com"]},                        # homoglyph
])
def test_bad_events_rejected(patch):
    with pytest.raises(ValidationError):
        CalendarEventArgs.model_validate({**GOOD_EVENT, **patch})


# ---------- sheets_read ----------

@pytest.mark.parametrize("rng", ["Sheet1!A1:D20", "A1:B2", "'Q3 Budget'!A1:Z100", "B7"])
def test_valid_ranges(rng):
    SheetsReadArgs.model_validate({"spreadsheet_id": "DEMO_BUDGET_SHEET_0001", "range": rng})


@pytest.mark.parametrize("args", [
    {"spreadsheet_id": "../../etc/passwd", "range": "A1"},
    {"spreadsheet_id": "short", "range": "A1"},
    {"spreadsheet_id": "DEMO_BUDGET_SHEET_0001", "range": "A1; DROP"},
    {"spreadsheet_id": "DEMO_BUDGET_SHEET_0001", "range": "=IMPORTXML(\"x\")"},
    {"spreadsheet_id": "DEMO_BUDGET_SHEET_0001", "range": "A1", "valueRenderOption": "FORMULA"},
])
def test_bad_sheet_reads_rejected(args):
    with pytest.raises(ValidationError):
        SheetsReadArgs.model_validate(args)


# ---------- tool-call parser ----------

def test_registry_is_exactly_three_tools():
    assert {n: t.kind for n, t in TOOLS.items()} == {
        "sheets_read": ToolKind.READ,
        "gmail_create_draft": ToolKind.WRITE,
        "calendar_create_event": ToolKind.WRITE,
    }


@pytest.mark.parametrize("name", ["gmail_send", "approve_proposal", "http_get", "shell", "", None, 42, "SHEETS_READ"])
def test_unknown_tools_rejected(name):
    with pytest.raises(ToolRejected) as ei:
        parse_tool_call(name, "{}")
    assert ei.value.reason is RejectReason.UNKNOWN_TOOL


@pytest.mark.parametrize("raw", [
    '{"to": ["alice@example.com"], "subject": "x"',  # truncated
    "not json at all",
    "[1, 2, 3]",                                      # not an object
    '"just a string"',
    "null",
    "{" + " " * 20_001 + "}",                         # oversize
    b"\xff\xfe\x00",                                  # undecodable bytes
])
def test_malformed_json_is_structured_rejection_not_crash(raw):
    with pytest.raises(ToolRejected) as ei:
        parse_tool_call("gmail_create_draft", raw)
    assert ei.value.reason is RejectReason.MALFORMED_JSON


def test_schema_violation_is_validation_rejection():
    with pytest.raises(ToolRejected) as ei:
        parse_tool_call("gmail_create_draft", json.dumps({**GOOD_DRAFT, "bcc": "x@evil.com"}))
    assert ei.value.reason is RejectReason.VALIDATION
    assert "bcc" in ei.value.detail


def test_valid_call_accepts_json_string_or_dict():
    c1 = parse_tool_call("gmail_create_draft", json.dumps(GOOD_DRAFT))
    c2 = parse_tool_call("gmail_create_draft", GOOD_DRAFT)
    assert c1.args_dict() == c2.args_dict()
    assert c1.spec.kind is ToolKind.WRITE


def test_llm_tool_definitions_forbid_extra_fields():
    defs = {d["name"]: d for d in llm_tool_definitions()}
    assert set(defs) == set(TOOLS)
    assert all(d["parameters"].get("additionalProperties") is False for d in defs.values())


# ---------- policy config ----------

def test_example_policy_loads_and_is_frozen():
    p = load_policy("policy.example.yaml")
    assert "alice@example.com" in p.allowed_recipients
    assert p.allow_attendees is False
    with pytest.raises(ValidationError):
        p.allow_attendees = True


def test_policy_rejects_unknown_keys():
    with pytest.raises(ValidationError):
        Policy(auto_approve=True)
