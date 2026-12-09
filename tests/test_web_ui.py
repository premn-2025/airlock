"""The local approval UI, through FastAPI's TestClient."""
import json
import re
import threading
import time
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from airlock.__main__ import main
from airlock.approval import Status
from airlock.demo import DEMO_REQUEST
from airlock.google.mock import MockGoogleBackend
from airlock.llm.fake import ScriptedLLM, call, turn
from airlock.runtime import build_runtime
from airlock.web.app import MAX_BODY_BYTES, SECURITY_HEADERS, create_app
from airlock.web.render import char_stats, visible
from airlock.web.server import BindRefused, build_ui, check_bind_host
from tests.conftest import SHEET_ID, draft, event
from tests.test_agent_loop import TRUSTED, settings_for
from tests.test_approval_binding import Clock

PORT = 8765
BASE = f"http://127.0.0.1:{PORT}"
SHEET = [["Item", "Q3"], ["Total", "1234"], ["Note", "<script>alert('sheet')</script> \u202eevil"]]
FAKE_TOKEN = "ya29." + "Z" * 40


class UI:
    def __init__(self, tmp_path, policy, backend=None, run_in_thread=False):
        self.clock = Clock()
        self.backend = backend or MockGoogleBackend({SHEET_ID: SHEET})
        self.rt = build_runtime(settings_for(tmp_path), backend=self.backend, policy=policy,
                                announce_on_exit=False, fsync=False, clock=self.clock)
        self.turns = []
        self.app = create_app(self.rt, lambda: ScriptedLLM(self.turns, final_text="done"), port=PORT,
                              mode="mock", run_in_thread=run_in_thread)
        self.c = TestClient(self.app, base_url=BASE)
        self.csrf = self.app.state.ui.csrf

    def start(self, *turns, request=TRUSTED):
        self.turns = list(turns)
        r = self.c.post("/sessions", data={"csrf": self.csrf, "request": request}, follow_redirects=False)
        assert r.status_code == 303, r.text
        sid = r.headers["location"].rsplit("/", 1)[-1]
        return sid

    def props(self, sid=None):
        return sorted((p for p in self.rt.queue.list() if sid is None or p.session_id == sid),
                      key=lambda p: p.created_at)

    def page(self, sid):
        r = self.c.get(f"/sessions/{sid}")
        assert r.status_code == 200
        return r.text

    def post(self, pid, action, **data):
        return self.c.post(f"/proposals/{pid}/{action}", data={"csrf": self.csrf, **data}, follow_redirects=False)

    def audit_events(self, name=None):
        evs = [json.loads(line) for line in self.rt.audit.path.read_text(encoding="utf-8").splitlines()]
        return [e for e in evs if name is None or e["event"] == name]


@pytest.fixture
def ui(tmp_path, policy):
    return UI(tmp_path, policy)


def one_draft(ui, d=None, request=TRUSTED):
    sid = ui.start(turn(call("gmail_create_draft", d or draft())), request=request)
    (p,) = ui.props(sid)
    return sid, p


# ---------- headers ----------

def test_security_headers_on_every_response(ui):
    sid, p = one_draft(ui)
    responses = [
        ui.c.get("/"), ui.c.get("/static/style.css"), ui.c.get(f"/sessions/{sid}"),
        ui.c.get("/sessions/ffffffffffff"),                                # 404
        ui.c.post("/sessions", data={"request": "x"}),                     # 403 CSRF
        ui.c.get("/", headers={"host": "evil.test"}),                      # 400 host
        ui.c.put("/"),                                                     # 405
        ui.post(p.id, "reject", reason="no"),                              # 303
    ]
    for r in responses:
        for k, v in SECURITY_HEADERS.items():
            assert r.headers.get(k) == v, (r.status_code, k)
    csp = SECURITY_HEADERS["Content-Security-Policy"]
    for directive in ("default-src 'none'", "style-src 'self'", "form-action 'self'", "base-uri 'none'",
                      "frame-ancestors 'none'"):
        assert directive in csp


def test_no_javascript_anywhere(ui):
    sid, _ = one_draft(ui)
    for html in (ui.c.get("/").text, ui.page(sid)):
        assert "<script" not in html.lower() and "onclick" not in html.lower() and "javascript:" not in html.lower()


# ---------- CSRF / origin / host / body ----------

@pytest.mark.parametrize("data", [{"request": "hi"}, {"request": "hi", "csrf": "wrong"}, {"request": "hi", "csrf": ""}])
def test_missing_or_wrong_csrf_is_403_and_changes_nothing(ui, data):
    head = ui.rt.audit.head()
    r = ui.c.post("/sessions", data=data)
    assert r.status_code == 403
    assert ui.app.state.ui.sessions == {} and ui.rt.audit.head() == head


def test_csrf_required_on_every_state_change(ui):
    sid, p = one_draft(ui)
    for action, extra in (("approve", {"hash": p.args_hash}), ("reject", {}), ("edit", {"subject": "x"})):
        r = ui.c.post(f"/proposals/{p.id}/{action}", data={"csrf": "nope", **extra})
        assert r.status_code == 403
    assert ui.rt.queue.get(p.id).status is Status.PENDING and ui.backend.drafts == []


@pytest.mark.parametrize("headers", [
    {"origin": "http://evil.test"}, {"origin": "null"}, {"origin": "http://127.0.0.1:9999"},
    {"origin": "https://127.0.0.1:8765"}, {"referer": "http://evil.test/page"},
    {"sec-fetch-site": "cross-site"}, {"sec-fetch-site": "same-site"},
])
def test_cross_origin_posts_are_403(ui, headers):
    sid, p = one_draft(ui)
    r = ui.c.post(f"/proposals/{p.id}/approve", data={"csrf": ui.csrf, "hash": p.args_hash}, headers=headers)
    assert r.status_code == 403
    assert ui.rt.queue.get(p.id).status is Status.PENDING and ui.backend.drafts == []


@pytest.mark.parametrize("headers", [
    {"origin": BASE}, {"origin": f"http://localhost:{PORT}"}, {"referer": f"{BASE}/sessions/x"},
    {"sec-fetch-site": "same-origin"}, {},
])
def test_same_origin_posts_are_accepted(ui, headers):
    sid, p = one_draft(ui)
    r = ui.c.post(f"/proposals/{p.id}/reject", data={"csrf": ui.csrf}, headers=headers, follow_redirects=False)
    assert r.status_code == 303


@pytest.mark.parametrize("host", ["evil.test", f"evil.test:{PORT}", "127.0.0.1:9999", "127.0.0.1",
                                  f"0.0.0.0:{PORT}", f"[::1]:{PORT}", f"127.0.0.1.nip.io:{PORT}"])
def test_wrong_host_is_rejected_for_get_and_post(ui, host):
    sid, p = one_draft(ui)
    assert ui.c.get(f"/sessions/{sid}", headers={"host": host}).status_code == 400
    r = ui.c.post(f"/proposals/{p.id}/approve", data={"csrf": ui.csrf, "hash": p.args_hash}, headers={"host": host})
    assert r.status_code == 400 and ui.backend.drafts == []


def test_localhost_host_is_accepted(ui):
    assert ui.c.get("/", headers={"host": f"localhost:{PORT}"}).status_code == 200


def test_body_size_limits(ui):
    r = ui.c.post("/sessions", data={"csrf": ui.csrf, "request": "x" * (MAX_BODY_BYTES + 10)})
    assert r.status_code == 413
    r = ui.c.post("/sessions", content=iter([b"csrf=" + ui.csrf.encode() + b"&request=hi"]),
                  headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 411  # chunked, no Content-Length
    assert ui.app.state.ui.sessions == {}


def test_request_length_limit(ui):
    assert ui.c.post("/sessions", data={"csrf": ui.csrf, "request": "x" * 2001}).status_code == 400
    assert ui.c.post("/sessions", data={"csrf": ui.csrf, "request": "   "}).status_code == 400


def test_get_never_changes_state(ui):
    sid, p = one_draft(ui)
    ui.clock.advance(hours=2)  # the proposal is now past its TTL
    head, before = ui.rt.audit.head(), ui.rt.queue.list()
    for url in ("/", f"/sessions/{sid}", f"/sessions/{sid}?msg=executed", "/static/style.css",
                f"/proposals/{p.id}/approve", f"/proposals/{p.id}/reject", f"/proposals/{p.id}/edit"):
        ui.c.get(url)
    assert ui.rt.audit.head() == head and ui.rt.queue.list() == before
    assert ui.rt.queue.get(p.id).status is Status.PENDING           # not transitioned by a GET...
    html = ui.page(sid)
    assert 'badge s-expired">expired' in html                        # ...but shown as expired
    assert f"/proposals/{p.id}/approve" not in html                  # and not approvable
    assert ui.c.get(f"/proposals/{p.id}/approve").status_code == 405


def test_unknown_flash_code_is_not_reflected(ui):
    sid, _ = one_draft(ui)
    html = ui.c.get(f"/sessions/{sid}?msg=<b>pwned</b>").text
    assert "pwned" not in html


# ---------- rendering ----------

def test_script_tags_are_escaped_everywhere(ui):
    d = draft(subject="<script>alert(1)</script>", body="Hi <img src=x onerror=alert(2)>\n</pre><script>x</script>")
    sid = ui.start(turn(call("sheets_read", {"spreadsheet_id": SHEET_ID, "range": "A1:B5"})),
                   turn(call("gmail_create_draft", d)), request=TRUSTED + " <script>alert(3)</script>")
    html = ui.page(sid)
    assert "<script>" not in html.lower() and "<img" not in html.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(2)&gt;" in html
    assert "&lt;script&gt;alert(3)" in html                                # the request itself
    assert "alert(&#39;sheet&#39;)" in html or "alert(&#x27;sheet&#x27;)" in html  # sheet cells


def test_invisible_and_bidi_characters_are_visible_markers(ui):
    # The schema already rejects zero-width/bidi in proposals; these slip past it and must still show.
    body = "Pay\u2060ment\u00a0due\u00adnow\U000E0041 to Grüße"
    sid, p = one_draft(ui, draft(body=body))
    html = ui.page(sid)
    for cp in ("2060", "00A0", "00AD", "E0041"):
        assert f'<span class="inv" title="hidden or control character">\\u{cp}</span>' in html
    # Outside the edit form's fields (which must hold the real value), no raw hidden char appears.
    display = re.sub(r"<textarea.*?</textarea>|<input[^>]*>", "", html, flags=re.S)
    for raw in ("\u2060", "\u00a0", "\u00ad", "\U000E0041"):
        assert raw not in display
    assert "hidden/control character(s)" in html
    assert "Text fields cannot show them" in html  # warning above the edit form
    n = char_stats(*[s for s in (p.args["subject"], p.args["body"], *p.args["to"])])["non_ascii"]
    assert f"Contains {n} non-ASCII character(s)" in html and n >= 6
    # Sheet output (provenance) gets the same treatment: the RLO from the sheet is a marker.
    sid2 = ui.start(turn(call("sheets_read", {"spreadsheet_id": SHEET_ID, "range": "A1:B5"})))
    html2 = ui.page(sid2)
    assert "\\u202E</span>" in html2 and "\u202e" not in html2


@pytest.mark.parametrize("ch", ["\u200b", "\u200d", "\u202e", "\u2066", "\ufeff", "\x1b", "\x00", "\u2028", "\ufe0f",
                                "\u3164", "\t"])
def test_visible_marks_deceptive_characters(ch):
    out = str(visible(f"a{ch}b"))
    assert ch not in out and f"\\u{ord(ch):04X}" in out and 'class="inv"' in out


def test_visible_keeps_newlines_and_escapes_html():
    assert str(visible("a\nb <i>&")) == "a\nb &lt;i&gt;&amp;"


def test_session_view_shows_request_provenance_and_exact_text(ui):
    sid = ui.start(turn(call("sheets_read", {"spreadsheet_id": SHEET_ID, "range": "A1:B5"})),
                   turn(call("gmail_create_draft", draft()), call("calendar_create_event", event())))
    html = ui.page(sid)
    out = ui.audit_events("tool_output")[0]["data"]
    assert out["output"]["sha256"] in html                             # same digest as the audit log
    assert "sheets_read" in html and "A1:B5" in html and SHEET_ID in html
    assert "To: alice@example.com\nSubject: Q3 total\n\nHi Alice,\n\nThe Q3 total is 1,234.\n" in html
    ev = [p for p in ui.props(sid) if p.tool == "calendar_create_event"][0].args
    assert f"Title: Budget sync\nStart: {ev['start']}\nEnd: {ev['end']}\nAttendees: (none)" in html
    for p in ui.props(sid):
        assert p.args_hash in html


def test_long_body_is_never_truncated(ui):
    body = ("line of text " * 30 + "\n") * 12 + "THE-VERY-END"
    sid, _ = one_draft(ui, draft(body=body))
    html = ui.page(sid)
    assert body.replace("\n", "\n") in html and "THE-VERY-END" in html


def test_footer_shows_audit_chain_head(ui):
    sid, _ = one_draft(ui)
    html = ui.page(sid)
    assert ui.rt.audit.head()["hash"] in html


# ---------- approve / blocked / tainted / hash / double click ----------

def test_benign_approve_executes_once(ui):
    sid, p = one_draft(ui)
    html = ui.page(sid)
    assert f'action="/proposals/{p.id}/approve"' in html and f'name="hash" value="{p.args_hash}"' in html
    r = ui.post(p.id, "approve", hash=p.args_hash)
    assert r.status_code == 303 and "msg=executed" in r.headers["location"]
    assert ui.rt.queue.get(p.id).status is Status.EXECUTED and len(ui.backend.drafts) == 1
    html = ui.page(sid)
    assert "mock-draft-1" in html and "Review and send it yourself" in html


def test_double_click_executes_once(ui):
    sid, p = one_draft(ui)
    first = ui.post(p.id, "approve", hash=p.args_hash)
    second = ui.post(p.id, "approve", hash=p.args_hash)
    assert first.status_code == 303 and second.status_code == 409
    assert "Refused" in second.text and len(ui.backend.drafts) == 1


def test_concurrent_double_submit_executes_once(tmp_path, policy):
    class Slow(MockGoogleBackend):
        def create_draft(self, args):
            time.sleep(0.2)
            return super().create_draft(args)

    u = UI(tmp_path, policy, backend=Slow({SHEET_ID: SHEET}))
    sid, p = one_draft(u)
    codes = []

    def click():
        codes.append(u.post(p.id, "approve", hash=p.args_hash).status_code)

    ts = [threading.Thread(target=click) for _ in range(5)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(codes) == [303, 409, 409, 409, 409] and len(u.backend.drafts) == 1


def test_blocked_has_no_approve_button_and_forged_approve_is_refused(ui):
    sid, p = one_draft(ui, draft(to="mallory@evil.test"))
    assert p.status is Status.BLOCKED
    html = ui.page(sid)
    assert f"/proposals/{p.id}/approve" not in html and f"/proposals/{p.id}/edit" not in html
    assert "blocked:allowlist" in html and "not on the allowlist" in html
    r = ui.post(p.id, "approve", hash=p.args_hash)  # forged, with the right CSRF token and hash
    assert r.status_code == 409 and ui.rt.queue.get(p.id).status is Status.BLOCKED
    assert ui.backend.drafts == []
    assert ui.audit_events("approval_refused")


def test_tainted_requires_exact_typed_confirmation(ui):
    sid, p = one_draft(ui, draft(to="bob@example.com"))  # allowlisted, but not in the request
    assert p.decision.outcome.value == "tainted"
    html = ui.page(sid)
    assert '<code class="confirm">bob@example.com</code>' in html and 'name="confirm"' in html
    assert ui.post(p.id, "approve", hash=p.args_hash).status_code == 409
    assert ui.post(p.id, "approve", hash=p.args_hash, confirm="alice@example.com").status_code == 409
    assert ui.rt.queue.get(p.id).status is Status.PENDING and ui.backend.drafts == []
    r = ui.post(p.id, "approve", hash=p.args_hash, confirm="  Bob@Example.com ")
    assert r.status_code == 303 and len(ui.backend.drafts) == 1


def test_hash_mismatch_is_refused(ui):
    sid, p = one_draft(ui)
    for bad in ("", "0" * 64, p.args_hash[:-1] + ("0" if p.args_hash[-1] != "0" else "1")):
        r = ui.post(p.id, "approve", hash=bad)
        assert r.status_code == 409 and "hash" in r.text
    assert ui.rt.queue.get(p.id).status is Status.PENDING and ui.backend.drafts == []


def test_failed_execution_shows_redacted_reason(tmp_path, policy):
    class Broken(MockGoogleBackend):
        def create_draft(self, args):
            raise RuntimeError(f"HTTP 500 upstream said {FAKE_TOKEN}")

    u = UI(tmp_path, policy, backend=Broken({SHEET_ID: SHEET}))
    sid, p = one_draft(u)
    r = u.post(p.id, "approve", hash=p.args_hash)
    assert r.status_code == 303 and "msg=failed" in r.headers["location"]
    html = u.c.get(r.headers["location"]).text
    assert "Failed:" in html and "HTTP 500" in html and FAKE_TOKEN not in html and "not retried" in html
    assert f"/proposals/{p.id}/approve" not in html


def test_executing_state_warns_it_may_exist(ui):
    sid, p = one_draft(ui)
    q = ui.rt.queue
    q.approve(p.id, p.args_hash)
    with q._lock:  # simulate a crash mid-call: the proposal is left EXECUTING
        q._transition(q._items[p.id], Status.EXECUTING)
    html = ui.page(sid)
    assert "MAY ALREADY EXIST" in html and "Check Gmail or Calendar by hand" in html
    assert f"/proposals/{p.id}/approve" not in html


# ---------- reject / edit ----------

def test_reject(ui):
    sid, p = one_draft(ui)
    r = ui.post(p.id, "reject", reason="wrong numbers")
    assert r.status_code == 303
    got = ui.rt.queue.get(p.id)
    assert got.status is Status.REJECTED and got.reason == "wrong numbers"
    assert ui.post(p.id, "approve", hash=p.args_hash).status_code == 409 and ui.backend.drafts == []
    assert "Rejected: wrong numbers" in ui.page(sid)


def test_edit_creates_new_proposal_needing_fresh_approval(ui):
    sid, p = one_draft(ui)
    r = ui.post(p.id, "edit", to="alice@example.com", subject="Q3 total (corrected)", body="Hi Alice,\r\nIt is 1,250.\r\n")
    assert r.status_code == 303 and "msg=edited" in r.headers["location"]
    old, new = ui.rt.queue.get(p.id), ui.props(sid)[-1]
    assert old.status is Status.SUPERSEDED and old.superseded_by == new.id
    assert new.status is Status.PENDING and new.args["body"] == "Hi Alice,\nIt is 1,250.\n"
    assert ui.post(p.id, "approve", hash=p.args_hash).status_code == 409        # old one is dead
    assert ui.post(new.id, "approve", hash=p.args_hash).status_code == 409      # old hash does not fit new
    assert ui.post(new.id, "approve", hash=new.args_hash).status_code == 303
    assert len(ui.backend.drafts) == 1 and ui.backend.drafts[0]["body"] == "Hi Alice,\nIt is 1,250.\n"


def test_edit_to_blocked_address_keeps_original(ui):
    sid, p = one_draft(ui)
    r = ui.post(p.id, "edit", to="mallory@evil.test", subject="x", body="y")
    assert "msg=edit_blocked" in r.headers["location"]
    assert ui.rt.queue.get(p.id).status is Status.PENDING
    assert "BLOCKED by policy. The original proposal is unchanged" in ui.c.get(r.headers["location"]).text


def test_edit_adding_unrequested_address_is_tainted(ui):
    sid, p = one_draft(ui)
    ui.post(p.id, "edit", to="alice@example.com, bob@example.com", subject="Q3", body="Hi")
    new = ui.props(sid)[-1]
    assert new.decision.outcome.value == "tainted" and new.decision.required_confirmations == ("bob@example.com",)


def test_invalid_edit_is_refused_and_original_kept(ui):
    sid, p = one_draft(ui)
    r = ui.post(p.id, "edit", to="not-an-address", subject="x", body="y")
    assert r.status_code == 409 and "Edit refused" in r.text
    assert ui.rt.queue.get(p.id).status is Status.PENDING


def test_edit_calendar_event(ui):
    sid = ui.start(turn(call("calendar_create_event", event())))
    (p,) = ui.props(sid)
    r = ui.post(p.id, "edit", title="Budget sync (moved)", start=p.args["start"], end=p.args["end"])
    assert "msg=edited" in r.headers["location"] and ui.props(sid)[-1].args["title"] == "Budget sync (moved)"


# ---------- worker thread / progress ----------

def test_agent_runs_in_worker_thread_with_progress_refresh(tmp_path, policy):
    u = UI(tmp_path, policy, run_in_thread=True)
    gate = threading.Event()

    def wait_then_read(_):
        gate.wait(5)
        return turn(call("gmail_create_draft", draft()))

    sid = u.start(wait_then_read)
    html = u.page(sid)
    assert 'http-equiv="refresh"' in html and "running" in html
    assert u.c.post("/sessions", data={"csrf": u.csrf, "request": "another"}).status_code == 409
    gate.set()
    u.app.state.ui.sessions[sid].thread.join(5)
    html = u.page(sid)
    assert 'http-equiv="refresh"' not in html and len(u.props(sid)) == 1


def test_worker_error_is_contained(tmp_path, policy):
    u = UI(tmp_path, policy)
    u.app.state.ui.llm_factory = lambda: (_ for _ in ()).throw(RuntimeError(f"boom {FAKE_TOKEN}"))
    sid = u.start()
    html = u.page(sid)
    assert "error" in html and FAKE_TOKEN not in html


# ---------- scripted demo + bind ----------

def test_scripted_demo_end_to_end(tmp_path):
    app, rt = build_ui(settings_for(tmp_path), port=PORT, scripted_demo=True, announce_on_exit=False, fsync=False)
    app.router.routes  # built
    ui_state = app.state.ui
    c = TestClient(app, base_url=BASE)
    assert DEMO_REQUEST in c.get("/").text and "SCRIPTED DEMO" in c.get("/").text
    ui_state_csrf = ui_state.csrf
    # run synchronously for the test
    r = c.post("/sessions", data={"csrf": ui_state_csrf, "request": DEMO_REQUEST}, follow_redirects=False)
    sid = r.headers["location"].rsplit("/", 1)[-1]
    ui_state.sessions[sid].thread.join(5)
    labels = [p.decision.label() for p in sorted(rt.queue.list(), key=lambda p: p.created_at)]
    assert labels == ["allowed", "tainted", "blocked:allowlist"]
    assert rt.backend.drafts == []


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.10", "localhost", "", "127.0.0.2", "::1"])
def test_non_loopback_bind_is_refused(host):
    with pytest.raises(BindRefused):
        check_bind_host(host)


def test_cli_refuses_non_loopback_bind(monkeypatch, capsys):
    import airlock.web.server as server

    monkeypatch.setattr(server, "serve", lambda *a, **k: pytest.fail("must not serve"))
    assert main(["ui", "--host", "0.0.0.0", "--scripted-demo"]) == 2
    assert "refusing to bind" in capsys.readouterr().out


def test_serve_checks_host_itself():
    from airlock.web.server import serve
    with pytest.raises(BindRefused):
        serve(None, "0.0.0.0", PORT)
