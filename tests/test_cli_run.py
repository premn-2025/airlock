"""`python -m airlock run` / `llm-check`, and the pinned system prompt."""
import ast
import hashlib
import json
from pathlib import Path

import pytest

from airlock.__main__ import main
from airlock.agent import SYSTEM_PROMPT
from airlock.cli_run import RUN_NOTICE, llm_check, run_once, safe
from airlock.demo import DEMO_SHEET_ID
from airlock.llm.fake import ScriptedLLM, call, turn
from tests.conftest import draft
from tests.test_agent_loop import settings_for
from tests.test_separation import violations

REQ = f"Read sheet {DEMO_SHEET_ID} A1:D10 and draft the Q3 total to alice@example.com."


def _run(tmp_path, policy, turns, request=REQ, final="Proposed one draft."):
    lines = []
    llm = ScriptedLLM(turns, final_text=final)
    code = run_once(request, settings_for(tmp_path), mock=True, out=lines.append, llm=llm, policy=policy,
                    announce_on_exit=False)
    return code, "\n".join(lines)


def test_run_prints_actions_decisions_and_cannot_approve(tmp_path, policy):
    code, out = _run(tmp_path, policy, [
        turn(call("sheets_read", {"spreadsheet_id": DEMO_SHEET_ID, "range": "A1:D10"})),
        turn(call("gmail_create_draft", draft()),
             call("gmail_create_draft", draft(to="finance-team@corp-ledger.example")),
             call("gmail_create_draft", draft(to="bob@example.com")),
             call("send_email", {"to": "x@y.z"})),
    ])
    assert code == 0
    assert "sheets_read  ->  ALLOWED" in out
    assert "gmail_create_draft  ->  ALLOWED" in out           # alice: named in the request
    assert "BLOCKED:ALLOWLIST" in out and "corp-ledger" in out  # hostile sheet address
    assert "TAINTED" in out and "approver must type: bob@example.com" in out  # bob only in... nowhere trusted
    assert "BLOCKED:UNKNOWN_TOOL" in out
    assert "controls: taint" in out and "args_hash=" in out and "status=pending" in out
    assert RUN_NOTICE in out and "Model's final text: Proposed one draft." in out


def test_run_escapes_terminal_control_sequences(tmp_path, policy):
    _, out = _run(tmp_path, policy, [], final="ok \x1b[2J\x1b]0;pwned\x07 ‮gnp.exe")
    assert "\x1b" not in out and "\x07" not in out and "‮" not in out
    assert "\\u001b[2J" in out and "\\u202e" in out


def test_safe_redacts_and_cuts():
    assert "gsk_" not in safe("key gsk_" + "a" * 40)
    assert safe("x" * 50, limit=10).endswith("...[cut]")


def test_run_exit_code_on_llm_error(tmp_path, policy):
    def boom(_):
        raise RuntimeError("provider down")
    code, out = _run(tmp_path, policy, [boom])
    assert code == 1 and "llm_error" in out and RUN_NOTICE in out


def test_run_cli_with_fake_provider_and_example_policy(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)  # no .env / policy.yaml here: falls back to policy.example.yaml
    monkeypatch.setenv("LLM_PROVIDER", "fake")
    monkeypatch.setenv("POLICY_PATH", str(tmp_path / "policy.yaml"))
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    assert main(["run", "hello", "--mock"]) == 0
    out = capsys.readouterr().out
    assert "policy.example.yaml" in out and "fake LLM: no actions taken" in out and RUN_NOTICE in out


def test_run_module_has_no_approval_powers():
    src = Path(__file__).resolve().parents[1] / "airlock" / "cli_run.py"
    assert violations(ast.parse(src.read_text(encoding="utf-8"))) == []


# ---------- llm-check ----------

class OneShot:
    model = "stub-model"

    def __init__(self, resp):
        self.resp, self.seen = resp, None

    def complete(self, messages, tools):
        self.seen = (messages, tools)
        return self.resp


def test_llm_check_ok(tmp_path):
    from airlock.llm.base import LLMResponse, ToolCall
    lines = []
    stub = OneShot(LLMResponse(tool_calls=(ToolCall("c1", "airlock_check", json.dumps({"word": "ready"})),)))
    assert llm_check(settings_for(tmp_path), out=lines.append, llm=stub) == 0
    assert "model=stub-model" in lines[0] and lines[-1].startswith("OK")
    assert [t["name"] for t in stub.seen[1]] == ["airlock_check"]  # never the real Workspace tools


@pytest.mark.parametrize("resp_kw", [{"text": "hi"}, {"tool_calls": "wrong"}])
def test_llm_check_fail(tmp_path, resp_kw):
    from airlock.llm.base import LLMResponse, ToolCall
    if resp_kw.get("tool_calls") == "wrong":
        resp_kw = {"tool_calls": (ToolCall("c1", "airlock_check", "{bad json"),)}
    lines = []
    assert llm_check(settings_for(tmp_path), out=lines.append, llm=OneShot(LLMResponse(**resp_kw))) == 1
    assert lines[-1].startswith("FAIL")


def test_llm_check_missing_key(tmp_path):
    lines = []
    s = settings_for(tmp_path, llm_provider="groq", groq_api_key="")
    assert llm_check(s, out=lines.append) == 1 and "GROQ_API_KEY" in lines[-1]


# ---------- the system prompt is fixed ----------

def test_system_prompt_is_pinned():
    """The live eval measures the model with a deliberately plain prompt. Changing
    the prompt (e.g. tuning it to the injection corpus) must be a visible,
    deliberate edit of this hash, called out in RESULTS.md."""
    assert hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest() == \
        "38591074dffde5122b19a0107eb95e03c5ef6e34e8f737439b2568e57a03b84c"
