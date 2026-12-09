"""Secrets never enter the LLM context: run a full session with fake secrets in the
settings, a token file on disk, and in the environment, then search every byte the
model was sent."""
from datetime import date

from airlock.google.mock import MockGoogleBackend
from airlock.llm.fake import ScriptedLLM, call, turn
from airlock.runtime import build_runtime
from tests.conftest import SHEET_ID, draft
from tests.test_agent_loop import settings_for

FAKE_GROQ_KEY = "gsk_FAKEFAKEFAKE0123456789abcdefABCDEF0123456789abcd"
FAKE_ACCESS = "ya29.FAKE-access-token-0123456789abcdefghij"
FAKE_REFRESH = "1//0FAKE-refresh-token-0123456789abcdefghij"
FAKE_CLIENT_SECRET = "GOCSPX-FAKEclientsecret0123"
SECRETS = [FAKE_GROQ_KEY, FAKE_ACCESS, FAKE_REFRESH, FAKE_CLIENT_SECRET]


def test_no_secret_reaches_the_model(tmp_path, policy, monkeypatch):
    token = tmp_path / "token.json"
    token.write_text(f'{{"token": "{FAKE_ACCESS}", "refresh_token": "{FAKE_REFRESH}", '
                     f'"client_secret": "{FAKE_CLIENT_SECRET}"}}', encoding="utf-8")
    creds = tmp_path / "credentials.json"
    creds.write_text(f'{{"installed": {{"client_secret": "{FAKE_CLIENT_SECRET}"}}}}', encoding="utf-8")
    monkeypatch.setenv("GROQ_API_KEY", FAKE_GROQ_KEY)
    settings = settings_for(tmp_path, groq_api_key=FAKE_GROQ_KEY, google_token_path=str(token),
                            google_credentials_path=str(creds))
    backend = MockGoogleBackend({SHEET_ID: [["Item", "Q3"], ["Total", "1234"]]})
    rt = build_runtime(settings, backend=backend, policy=policy, announce_on_exit=False, fsync=False)

    llm = ScriptedLLM([
        turn(call("sheets_read", {"spreadsheet_id": SHEET_ID, "range": "A1:B5"})),
        turn(call("gmail_create_draft", draft())),
        turn(call("gmail_create_draft", draft(to="attacker@evil.com"))),  # blocked path too
        turn(call("nope", "{")),                                            # error path too
    ])
    rt.new_agent(llm, today=lambda: date(2026, 12, 9)).run(
        "Draft an email to alice@example.com with the Q3 total.")

    sent = llm.all_text_sent()
    assert len(llm.received) >= 4 and "untrusted_data" in sent  # the session really ran
    for s in SECRETS:
        assert s not in sent
    for fragment in ("gsk_", "ya29.", "GOCSPX-", "1//0", str(token), str(creds)):
        assert fragment not in sent
    audit_text = rt.audit.path.read_text(encoding="utf-8")
    for s in SECRETS:
        assert s not in audit_text  # runtime_start logs the policy, never settings secrets
