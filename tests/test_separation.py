"""Separation of powers: the model-facing code (agent loop, tool registry, LLM
adapters) must never be able to approve or execute. Only the UI layer may.

This scans identifiers in the AST (names, attributes, imports, definitions),
not string literals, so tool descriptions like "a human must approve it" are fine.
"""
import ast
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1] / "airlock"
FORBIDDEN_SUBSTRINGS = (
    "approve", "execut", "transition", "_items",
    "create_draft", "create_event",                      # backend write methods
    "__self__", "__closure__", "__globals__", "__dict__",  # reaching behind a narrow facade
    "importlib",
)
FORBIDDEN_MODULE_NAMES = {"approval"}  # may import names from it only via an allowlist below
ALLOWED_FROM_APPROVAL = {"ApprovalQueue", "Proposal", "Status"}  # types + .submit, nothing else


# Dynamic access would dodge an identifier scan, so it is banned outright here.
DYNAMIC = {"getattr", "setattr", "delattr", "vars", "eval", "exec", "compile", "__import__"}

MANDATORY = ("agent.py", "tools.py", "llm/base.py", "llm/fake.py", "llm/__init__.py", "llm/groq_client.py")


def model_facing_files():
    return [PKG / "agent.py", PKG / "tools.py", *sorted((PKG / "llm").glob("*.py"))]


def test_model_facing_files_exist():
    # If a file is renamed or moved, the scan below must not silently stop covering it.
    missing = [m for m in MANDATORY if not (PKG / m).exists()]
    assert not missing, f"model-facing files missing from scan: {missing}"


def identifiers(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            yield node.id, node.lineno
        elif isinstance(node, ast.Attribute):
            yield node.attr, node.lineno
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield node.name, node.lineno
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                yield alias.name, node.lineno
                if alias.asname:
                    yield alias.asname, node.lineno
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC:
            # getattr(queue, "approve") would dodge the identifier scan: forbid dynamic access entirely
            yield "getattr/setattr(dynamic)", node.lineno


def violations(tree):
    bad = [(name, line) for name, line in identifiers(tree)
           if any(sub in name.lower() for sub in FORBIDDEN_SUBSTRINGS) or name == "getattr/setattr(dynamic)"]
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[-1] in FORBIDDEN_MODULE_NAMES:
            bad += [(f"import {a.name}", node.lineno) for a in node.names if a.name not in ALLOWED_FROM_APPROVAL]
    return bad


@pytest.mark.parametrize("path", model_facing_files(), ids=lambda p: p.name)
def test_model_facing_code_cannot_approve_or_execute(path):
    bad = violations(ast.parse(path.read_text(encoding="utf-8")))
    assert not bad, f"{path.name} references approval powers: {bad}"


def test_scanner_actually_catches_violations():
    src = "\n".join([
        "from airlock.approval import Refused, ApprovalQueue",
        "def f(q: ApprovalQueue):",
        "    q.submit(None, 's')",  # allowed
        "    q.approve('p', 'h')",
        "    q._items.clear()",
        "    getattr(q, 'exe' + 'cute')('p')",
    ])
    found = {name for name, _ in violations(ast.parse(src))}
    assert found == {"approve", "_items", "getattr/setattr(dynamic)", "import Refused"}


# ---------- only the web layer may approve / execute ----------
#
# Every file in airlock/ is scanned for attribute uses of approve/execute.
# Allowed:
#   approval.py   defines them
#   web/app.py    the approval UI, the ONE place a human approves
#   smoke.py      `python -m airlock smoke-test`, run by a human with an explicit
#                 flag; it approves its own two fixed test items and is never
#                 reachable from the agent, the model or the web server
#   google/real.py may call `.execute` only on a googleapiclient request object
#                 named `request` (that is the library's HTTP call, not the queue's)

APPROVAL_POWERS = {"approve", "execute"}
MAY_APPROVE = {"approval.py", "web/app.py", "smoke.py"}


def _rel(p):
    return p.relative_to(PKG).as_posix()


def power_uses(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and n.attr in APPROVAL_POWERS:
            receiver = n.value.id if isinstance(n.value, ast.Name) else ast.unparse(n.value)
            out.append((n.attr, receiver, n.lineno))
    return out


@pytest.mark.parametrize("path", sorted(PKG.rglob("*.py")), ids=lambda p: _rel(p))
def test_only_web_layer_may_approve_or_execute(path):
    rel = _rel(path)
    if rel in MAY_APPROVE:
        return
    uses = power_uses(path)
    if rel == "google/real.py":
        uses = [u for u in uses if not (u[0] == "execute" and u[1] == "request")]
    assert not uses, f"{rel} uses approval powers: {uses}"


def test_web_layer_is_where_approval_actually_happens():
    uses = power_uses(PKG / "web" / "app.py")
    assert {("approve", "rt.queue"), ("execute", "rt.queue")} <= {(a, r) for a, r, _ in uses}


def test_power_scan_self_test(tmp_path):
    f = tmp_path / "x.py"
    f.write_text("def f(rt):\n    rt.queue.approve('p', 'h')\n    q = rt.queue\n    q.execute('p')\n", encoding="utf-8")
    assert {(a, r) for a, r, _ in power_uses(f)} == {("approve", "rt.queue"), ("execute", "q")}
