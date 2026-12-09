"""`python -m airlock smoke-test`, exercised against recording fake services."""
from datetime import datetime, timedelta, timezone

import pytest

from airlock.__main__ import SMOKE_FLAG, main
from airlock.google.real import RealGoogleBackend
from airlock.runtime import build_runtime
from airlock.smoke import SMOKE_TITLE, SmokeError, run_smoke_test
from tests.conftest import SHEET_ID
from tests.fake_google import executed, fake_services
from tests.test_agent_loop import settings_for

NOW = datetime(2026, 12, 9, 15, 30, tzinfo=timezone.utc)


@pytest.fixture
def smoke(tmp_path, policy):
    svc, log = fake_services()
    rt = build_runtime(settings_for(tmp_path, google_backend="real"), backend=RealGoogleBackend(svc),
                       policy=policy, announce_on_exit=False, fsync=False)
    lines: list[str] = []
    return rt, log, lines


def test_smoke_test_does_exactly_one_read_one_draft_one_event(smoke):
    rt, log, lines = smoke
    done = run_smoke_test(rt, lines.append, now=lambda: NOW)
    assert executed(log) == [("sheets", "spreadsheets.values.get"), ("gmail", "users.drafts.create"),
                             ("calendar", "events.insert")]
    calls = {e[2]: e[3] for e in log if e[0] == "execute"}
    assert calls["spreadsheets.values.get"]["spreadsheetId"] == SHEET_ID
    ev = calls["events.insert"]
    assert ev["sendUpdates"] == "none" and ev["body"]["summary"] == SMOKE_TITLE
    start = datetime.fromisoformat(ev["body"]["start"]["dateTime"])
    assert start - NOW > timedelta(days=300)  # far in the future
    assert done["draft"]["draft_id"] == "r-draft-1" and done["event"]["event_id"] == "evt-1"
    out = "\n".join(lines)
    for expected in ("sheets_read", "gmail_create_draft", "alice@example.com", "not sent", "r-draft-1",
                     "calendar_create_event", "sendUpdates=none", "evt-1"):
        assert expected in out
    # It went through the normal approval queue: two executed proposals, audited.
    assert sorted(p.status.value for p in rt.queue.list()) == ["executed", "executed"]
    assert "smoke_test_done" in rt.audit.path.read_text(encoding="utf-8")


def test_smoke_test_draft_subject_and_recipient(smoke):
    import base64
    import email
    rt, log, lines = smoke
    run_smoke_test(rt, lines.append, now=lambda: NOW)
    raw = [e for e in log if e[0] == "execute" and e[2] == "users.drafts.create"][0][3]["body"]["message"]["raw"]
    msg = email.message_from_bytes(base64.urlsafe_b64decode(raw))
    assert msg["Subject"] == SMOKE_TITLE and msg["To"] == "alice@example.com"


def test_smoke_test_respects_recipient_allowlist(smoke):
    rt, log, lines = smoke
    with pytest.raises(SmokeError, match="blocked"):
        run_smoke_test(rt, lines.append, to="mallory@evil.test", now=lambda: NOW)
    assert ("gmail", "users.drafts.create") not in executed(log)


def test_smoke_test_respects_spreadsheet_allowlist(smoke):
    rt, log, lines = smoke
    with pytest.raises(SmokeError, match="blocked"):
        run_smoke_test(rt, lines.append, sheet_id="SOME_OTHER_SHEET_99", now=lambda: NOW)
    assert executed(log) == []


def test_cli_smoke_test_refuses_without_explicit_flag(capsys, monkeypatch, tmp_path):
    import airlock.google.real as real
    monkeypatch.chdir(tmp_path)  # no .env here: never load the developer's real settings in tests

    def boom(*a, **k):
        raise AssertionError("must not touch Google without the flag")

    monkeypatch.setattr(real.RealGoogleBackend, "from_settings", classmethod(boom))
    assert main(["smoke-test"]) == 2
    assert SMOKE_FLAG in capsys.readouterr().out


def test_cli_smoke_test_without_token_fails_cleanly(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GOOGLE_TOKEN_PATH", str(tmp_path / "missing-token.json"))
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    assert main(["smoke-test", SMOKE_FLAG]) == 1
    assert "airlock auth" in capsys.readouterr().out
