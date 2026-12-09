"""Source-level guarantee: no code path in airlock/ can send mail or touch Google
beyond the three allowed calls.

Gmail's API has users.messages.send AND users.drafts.send (which sends an
existing draft); the gmail.compose scope permits both. So the guarantee must
come from the code: nothing named `send` is ever called or referenced.
"""
import ast
import re
from pathlib import Path

import pytest

from airlock.google import real

PKG = Path(__file__).resolve().parents[1] / "airlock"
ALL_PY = sorted(PKG.rglob("*.py"))
GOOGLE_PY = sorted((PKG / "google").glob("*.py"))
# Files that talk to Google (mock.py does not; it uses list.append etc. freely).
GOOGLE_API_PY = [p for p in GOOGLE_PY if p.name != "mock.py"]

SEND_PATTERNS = [
    re.compile(r"\.\s*send\s*\("),                    # any .send(
    re.compile(r"drafts\s*\(\s*\)\s*\.\s*send"),      # drafts().send
    re.compile(r"messages\s*\(\s*\)\s*\.\s*send"),    # messages().send
    re.compile(r"\bsend_message\b|\bsendmail\b|\bsmtplib\b", re.I),
]
# API methods (anywhere in a call chain) that the Google layer must never use.
GOOGLE_FORBIDDEN_ATTRS = {
    "send", "messages", "update", "patch", "delete", "import_", "quickAdd", "move",
    "batchUpdate", "append", "clear", "batchClear", "modify", "trash", "untrash", "watch",
    "copyTo", "batchModify", "settings", "acl", "calendarList",
}
# The only Google API resource-method calls allowed, as call chains.
ALLOWED_CHAINS = {
    ("spreadsheets", "values", "get"), ("users", "drafts", "create"), ("events", "insert"),
}


def test_scan_covers_files():
    names = {p.name for p in GOOGLE_PY}
    assert {"real.py", "auth.py", "base.py", "mock.py"} <= names
    assert len(ALL_PY) >= 15


@pytest.mark.parametrize("path", ALL_PY, ids=lambda p: str(p.relative_to(PKG)))
def test_no_send_anywhere_in_source(path):
    text = path.read_text(encoding="utf-8")
    hits = [rx.pattern for rx in SEND_PATTERNS if rx.search(text)]
    assert not hits, f"{path.name} contains a send-like call: {hits}"
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Attribute):
            assert node.attr != "send", f"{path.name}:{node.lineno} references .send"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            assert "send" not in node.name.lower(), f"{path.name}:{node.lineno} defines {node.name}"


@pytest.mark.parametrize("path", GOOGLE_API_PY, ids=lambda p: p.name)
def test_google_layer_uses_no_forbidden_api_methods(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bad = [(n.attr, n.lineno) for n in ast.walk(tree)
           if isinstance(n, ast.Attribute) and n.attr in GOOGLE_FORBIDDEN_ATTRS]
    assert not bad, f"{path.name} uses forbidden Google API attributes: {bad}"


def _chains(tree):
    """Yield attribute call chains rooted at self._sheets / self._gmail / self._calendar."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            parts, cur = [], node.func
            while True:
                if isinstance(cur, ast.Attribute):
                    parts.append(cur.attr)
                    cur = cur.value
                elif isinstance(cur, ast.Call):
                    cur = cur.func
                else:
                    break
            parts.reverse()
            if parts and parts[0] in ("_sheets", "_gmail", "_calendar"):
                yield tuple(parts[1:]), node


def test_real_backend_calls_only_the_three_allowed_methods():
    tree = ast.parse(Path(real.__file__).read_text(encoding="utf-8"))
    full = {c for c, _ in _chains(tree)}
    # Keep only the outermost chains (e.g. drop ("users",) in favour of ("users","drafts","create")).
    outer = {c for c in full if not any(o != c and o[:len(c)] == c for o in full)}
    assert outer == ALLOWED_CHAINS


def test_send_updates_is_always_none():
    assert real.SEND_UPDATES == "none"
    tree = ast.parse(Path(real.__file__).read_text(encoding="utf-8"))
    kws = [k for n in ast.walk(tree) if isinstance(n, ast.Call) for k in n.keywords if k.arg == "sendUpdates"]
    assert len(kws) == 1
    v = kws[0].value
    assert (isinstance(v, ast.Name) and v.id == "SEND_UPDATES") or (isinstance(v, ast.Constant) and v.value == "none")


def test_write_calls_use_zero_retries():
    assert real.WRITE_RETRIES == 0
    src = Path(real.__file__).read_text(encoding="utf-8")
    assert re.search(r'"gmail drafts\.create", req, WRITE_RETRIES', src)
    assert re.search(r'"calendar events\.insert", req, WRITE_RETRIES', src)


def test_scanner_self_test():
    sample = "svc.users().drafts().send(userId='me', body={})\n"
    assert any(rx.search(sample) for rx in SEND_PATTERNS)
    sample2 = "self._gmail.users().messages().send(userId='me').execute()\n"
    assert any(rx.search(sample2) for rx in SEND_PATTERNS)
    tree = ast.parse("self._calendar.events().patch(eventId='x').execute()\n")
    assert any(isinstance(n, ast.Attribute) and n.attr in GOOGLE_FORBIDDEN_ATTRS for n in ast.walk(tree))
    tree = ast.parse("self._gmail.users().drafts().create(userId='me')\nself._sheets.spreadsheets().batchUpdate()")
    chains = {c for c, _ in _chains(tree)}
    assert ("spreadsheets", "batchUpdate") in chains
