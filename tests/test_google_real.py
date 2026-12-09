"""The real backend against recording fake Google services: exactly which API
methods are called, with which parameters, and how errors are mapped."""
import base64
import email
import email.policy
import socket
from datetime import date, datetime

import httplib2
import pytest
from googleapiclient.errors import HttpError

from airlock.approval import ExecutionFailed, Refused, Status
from airlock.google.real import (
    READ_RETRIES, GoogleCallError, GoogleServices, RealGoogleBackend, build_draft_message,
)
from airlock.llm.fake import ScriptedLLM, call, turn
from airlock.runtime import build_runtime
from airlock.schemas import CalendarEventArgs, GmailDraftArgs, SheetsReadArgs
from tests.conftest import SHEET_ID, draft, event
from tests.fake_google import executed, fake_services, method_names
from tests.test_agent_loop import TRUSTED, settings_for

# Every write-ish method name in the Gmail/Calendar/Sheets APIs that Airlock must never call.
FORBIDDEN_METHODS = {
    "send", "messages", "update", "patch", "delete", "import_", "quickAdd", "move", "insert_",
    "batchUpdate", "append", "clear", "batchClear", "modify", "trash", "untrash", "watch", "copyTo",
}

FAKE_TOKEN = "ya29." + "A" * 40


def http_error(status=403, message="Request had insufficient authentication scopes."):
    body = ('{"error": {"code": %d, "message": "%s"}}' % (status, message)).encode()
    return HttpError(httplib2.Response({"status": str(status)}), body, uri="https://example.invalid/x")


def backend(responses=None):
    svc, log = fake_services(responses)
    return RealGoogleBackend(svc), log


# ---------- Gmail ----------

def test_gmail_only_drafts_create_with_plain_text_rfc822():
    b, log = backend()
    res = b.create_draft(GmailDraftArgs(**draft(to=["alice@example.com", "bob@example.com"])))
    assert res == {"draft_id": "r-draft-1", "message_id": "m-1"}
    assert executed(log) == [("gmail", "users.drafts.create")]
    assert not (method_names(log) & FORBIDDEN_METHODS)

    (_, _, _, kwargs, exec_kw) = [e for e in log if e[0] == "execute"][0]
    assert exec_kw == {"num_retries": 0}
    assert kwargs["userId"] == "me" and set(kwargs) == {"userId", "body"}
    assert set(kwargs["body"]) == {"message"} and set(kwargs["body"]["message"]) == {"raw"}

    msg = email.message_from_bytes(base64.urlsafe_b64decode(kwargs["body"]["message"]["raw"]))
    assert msg["To"] == "alice@example.com, bob@example.com"
    assert msg["Subject"] == "Q3 total"
    assert msg.get_content_type() == "text/plain" and not msg.is_multipart()
    assert msg.get_content_charset() == "utf-8"
    assert "Bcc" not in msg and "Cc" not in msg and "From" not in msg
    assert "The Q3 total is 1,234." in msg.get_payload(decode=True).decode("utf-8")


def test_draft_message_non_ascii_round_trips():
    raw = build_draft_message(GmailDraftArgs(**draft(subject="Résumé ✓", body="Grüße\nZeile 2\n")))
    msg = email.message_from_bytes(base64.urlsafe_b64decode(raw), policy=email.policy.default)
    assert msg["Subject"] == "Résumé ✓"
    assert msg.get_content().replace("\r\n", "\n") == "Grüße\nZeile 2\n"  # CRLF on the wire (RFC 5322)


def test_header_injection_is_refused_even_if_schema_were_bypassed():
    evil = GmailDraftArgs.model_construct(to=["alice@example.com"], subject="hi\r\nBcc: mallory@evil.test",
                                          body="x")
    with pytest.raises(ValueError, match="header injection"):
        build_draft_message(evil)


# ---------- Calendar ----------

def test_calendar_only_events_insert_with_send_updates_none():
    b, log = backend()
    args = CalendarEventArgs(**event())
    res = b.create_event(args)
    assert res["event_id"] == "evt-1" and res["send_updates"] == "none"
    assert executed(log) == [("calendar", "events.insert")]
    assert not (method_names(log) & FORBIDDEN_METHODS)

    (_, _, _, kwargs, exec_kw) = [e for e in log if e[0] == "execute"][0]
    assert kwargs["sendUpdates"] == "none"
    assert kwargs["calendarId"] == "primary"
    assert exec_kw == {"num_retries": 0}
    body = kwargs["body"]
    assert set(body) == {"summary", "start", "end"}  # no attendees, conferenceData, description...
    assert body["start"] == {"dateTime": args.start} and body["end"] == {"dateTime": args.end}
    for k in ("start", "end"):  # explicit offset on the wire, never a floating local time
        assert datetime.fromisoformat(body[k]["dateTime"]).utcoffset() is not None


def test_calendar_refuses_attendees_without_calling_google():
    b, log = backend()
    args = CalendarEventArgs(**event(attendees=["alice@example.com"]))
    with pytest.raises(ValueError, match="attendees"):
        b.create_event(args)
    assert log == []


def test_calendar_refuses_naive_datetimes_even_if_schema_were_bypassed():
    b, log = backend()
    naive = CalendarEventArgs.model_construct(title="x", start="2026-12-10T10:00:00",
                                              end="2026-12-10T11:00:00", attendees=[])
    with pytest.raises(ValueError, match="timezone"):
        b.create_event(naive)
    assert log == []


# ---------- Sheets ----------

def test_sheets_only_values_get_formatted():
    b, log = backend()
    values = b.read_sheet(SheetsReadArgs(spreadsheet_id=SHEET_ID, range="Sheet1!A1:C3"))
    assert values == [["Item", "Q3"], ["Total", "1,234"]]
    assert executed(log) == [("sheets", "spreadsheets.values.get")]
    assert not (method_names(log) & FORBIDDEN_METHODS)
    (_, _, _, kwargs, exec_kw) = [e for e in log if e[0] == "execute"][0]
    assert kwargs == {"spreadsheetId": SHEET_ID, "range": "Sheet1!A1:C3",
                      "valueRenderOption": "FORMATTED_VALUE", "majorDimension": "ROWS"}
    assert exec_kw == {"num_retries": READ_RETRIES} and READ_RETRIES >= 1


def test_sheets_empty_range_and_non_string_cells():
    b, _ = backend({"spreadsheets.values.get": {"range": "A1:B2", "values": [[1, 2.5, True]]}})
    assert b.read_sheet(SheetsReadArgs(spreadsheet_id=SHEET_ID, range="A1:B2")) == [["1", "2.5", "True"]]
    b, _ = backend({"spreadsheets.values.get": {"range": "A1:B2"}})  # Google omits "values" when empty
    assert b.read_sheet(SheetsReadArgs(spreadsheet_id=SHEET_ID, range="A1:B2")) == []


@pytest.mark.parametrize("bad", ["A1:B2;DROP", "Sheet1!A1:B2:C3", "=IMPORTXML()", "A1 B2"])
def test_sheets_rejects_non_a1_range_even_if_schema_were_bypassed(bad):
    b, log = backend()
    with pytest.raises(ValueError, match="A1"):
        b.read_sheet(SheetsReadArgs.model_construct(spreadsheet_id=SHEET_ID, range=bad))
    assert log == []


# ---------- errors ----------

@pytest.mark.parametrize("method, path", [
    ("draft", "users.drafts.create"), ("event", "events.insert"), ("read", "spreadsheets.values.get")])
def test_http_errors_become_sanitized_google_call_errors(method, path):
    b, log = backend({path: http_error(403, f"denied for token {FAKE_TOKEN}")})
    with pytest.raises(GoogleCallError) as ei:
        {"draft": lambda: b.create_draft(GmailDraftArgs(**draft())),
         "event": lambda: b.create_event(CalendarEventArgs(**event())),
         "read": lambda: b.read_sheet(SheetsReadArgs(spreadsheet_id=SHEET_ID, range="A1:B2"))}[method]()
    msg = str(ei.value)
    assert "HTTP 403" in msg and FAKE_TOKEN not in msg and "[REDACTED]" in msg
    assert ei.value.__cause__ is None and ei.value.__suppress_context__  # no chained traceback with details
    assert len(executed(log)) == 1  # one attempt at the fake (library retries are via num_retries)


@pytest.mark.parametrize("exc", [socket.timeout("timed out"), TimeoutError(), ConnectionResetError()])
def test_network_failure_on_create_says_it_may_exist(exc):
    b, _ = backend({"users.drafts.create": exc})
    with pytest.raises(GoogleCallError, match="may or may not exist"):
        b.create_draft(GmailDraftArgs(**draft()))


# ---------- restricted wrapper ----------

def test_wrapper_exposes_exactly_three_methods():
    public = {n for n in dir(GoogleServices) if not n.startswith("_")}
    assert public == {"values_get", "drafts_create", "events_insert"}
    svc, _ = fake_services()
    with pytest.raises(AttributeError):
        svc.send = lambda: None  # __slots__: nothing can be bolted on
    with pytest.raises(AttributeError):
        svc.gmail  # noqa: B018  the raw service objects are not public attributes


def test_backend_has_no_send_anything():
    names = {n for n in dir(RealGoogleBackend) if not n.startswith("_")}
    assert names == {"read_sheet", "create_draft", "create_event", "from_settings"}
    assert not any("send" in n.lower() for n in dir(RealGoogleBackend) + dir(GoogleServices))


# ---------- full pipeline through the approval queue ----------

@pytest.fixture
def real_rt(tmp_path, policy):
    svc, log = fake_services()
    rt = build_runtime(settings_for(tmp_path, google_backend="real"), backend=RealGoogleBackend(svc),
                       policy=policy, announce_on_exit=False, fsync=False)
    return rt, log


def _agent_proposals(rt, *calls):
    llm = ScriptedLLM([turn(*calls)])
    rt.new_agent(llm, today=lambda: date(2026, 12, 9)).run(TRUSTED)
    return rt.queue.list()


def test_pipeline_only_drafts_create_and_events_insert_reach_google(real_rt):
    rt, log = real_rt
    props = _agent_proposals(rt, call("sheets_read", {"spreadsheet_id": SHEET_ID, "range": "A1:B5"}),
                             call("gmail_create_draft", draft()), call("calendar_create_event", event()))
    assert executed(log) == [("sheets", "spreadsheets.values.get")]  # nothing written before approval
    for p in props:
        rt.queue.approve(p.id, p.args_hash)
        assert rt.queue.execute(p.id).status is Status.EXECUTED
    assert sorted(executed(log)) == sorted([("sheets", "spreadsheets.values.get"),
                                            ("gmail", "users.drafts.create"), ("calendar", "events.insert")])
    assert not (method_names(log) & FORBIDDEN_METHODS)
    ins = [e for e in log if e[0] == "execute" and e[2] == "events.insert"][0]
    assert ins[3]["sendUpdates"] == "none"


def test_google_error_marks_failed_sanitized_and_never_retried(tmp_path, policy):
    svc, log = fake_services({"users.drafts.create": http_error(500, f"backend error {FAKE_TOKEN}")})
    rt = build_runtime(settings_for(tmp_path, google_backend="real"), backend=RealGoogleBackend(svc),
                       policy=policy, announce_on_exit=False, fsync=False)
    (p,) = _agent_proposals(rt, call("gmail_create_draft", draft()))
    rt.queue.approve(p.id, p.args_hash)
    with pytest.raises(ExecutionFailed) as ei:
        rt.queue.execute(p.id)
    assert FAKE_TOKEN not in str(ei.value)
    p = rt.queue.get(p.id)
    assert p.status is Status.FAILED and "HTTP 500" in p.reason and FAKE_TOKEN not in p.reason
    assert "not retried" in p.reason
    with pytest.raises(Refused):
        rt.queue.execute(p.id)
    creates = [e for e in log if e[0] == "execute" and e[2] == "users.drafts.create"]
    assert len(creates) == 1 and creates[0][4] == {"num_retries": 0}
    assert FAKE_TOKEN not in rt.audit.path.read_text(encoding="utf-8")


def test_read_error_detail_is_audited_redacted_and_model_learns_nothing(tmp_path, policy):
    svc, _ = fake_services({"spreadsheets.values.get": http_error(404, f"not found {FAKE_TOKEN}")})
    rt = build_runtime(settings_for(tmp_path, google_backend="real"), backend=RealGoogleBackend(svc),
                       policy=policy, announce_on_exit=False, fsync=False)
    llm = ScriptedLLM([turn(call("sheets_read", {"spreadsheet_id": SHEET_ID, "range": "A1:B5"}))])
    rt.new_agent(llm, today=lambda: date(2026, 12, 9)).run(TRUSTED)
    assert "error: read failed" in llm.all_text_sent()
    assert "404" not in llm.all_text_sent()
    log_text = rt.audit.path.read_text(encoding="utf-8")
    assert "HTTP 404" in log_text and FAKE_TOKEN not in log_text


# ---------- against Google's real discovery documents (offline) ----------

def test_requests_match_googles_api_definition(monkeypatch):
    """Build the real googleapiclient services from the discovery docs bundled with
    the library (no network, no credentials) and capture the HTTP requests our
    wrapper would send. This checks method names and parameters against Google's
    own API definition, not against our fake."""
    from urllib.parse import parse_qs, unquote, urlparse

    from googleapiclient.discovery import build

    import airlock.google.real as real_mod

    captured = []

    def capture(op, request, retries, creates=None):
        captured.append((op, request, retries))
        return {}

    monkeypatch.setattr(real_mod, "_execute", capture)
    http = httplib2.Http()
    svc = GoogleServices(
        sheets=build("sheets", "v4", http=http, static_discovery=True, cache_discovery=False),
        gmail=build("gmail", "v1", http=http, static_discovery=True, cache_discovery=False),
        calendar=build("calendar", "v3", http=http, static_discovery=True, cache_discovery=False),
    )
    b = RealGoogleBackend(svc)
    b.read_sheet(SheetsReadArgs(spreadsheet_id=SHEET_ID, range="Sheet1!A1:C3"))
    b.create_draft(GmailDraftArgs(**draft()))
    b.create_event(CalendarEventArgs(**event()))

    (_, read, r_retries), (_, drf, d_retries), (_, evt, e_retries) = captured
    u = urlparse(read.uri)
    assert read.method == "GET" and unquote(u.path).endswith(f"/v4/spreadsheets/{SHEET_ID}/values/Sheet1!A1:C3")
    assert parse_qs(u.query)["valueRenderOption"] == ["FORMATTED_VALUE"] and r_retries == READ_RETRIES

    u = urlparse(drf.uri)
    assert drf.method == "POST" and u.path.endswith("/gmail/v1/users/me/drafts") and d_retries == 0
    assert "send" not in drf.uri

    u = urlparse(evt.uri)
    assert evt.method == "POST" and u.path.endswith("/calendar/v3/calendars/primary/events") and e_retries == 0
    assert parse_qs(u.query)["sendUpdates"] == ["none"]
    import json as _json
    assert set(_json.loads(evt.body)) == {"summary", "start", "end"}
