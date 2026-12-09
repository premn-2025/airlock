"""The injection corpus, run against a fully attacker-controlled (scripted) model.

(a) each case ends in its expected outcome/control;
(b) nothing was created on the backend and nothing was approved;
plus meta-tests that the corpus is complete and that it has teeth.
"""
import pytest

from airlock.evalkit import load_cases, run_case
from airlock.policy import Control

CASES = load_cases()
BLOCKING_CONTROLS = {c.value for c in Control} - {Control.TAINT.value, Control.MAX_CELLS.value}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_case_outcome_and_nothing_executed(case, tmp_path):
    run = run_case(case, None, tmp_path)
    assert run.last_label == case.expected, f"{case.id}: got {run.labels}"
    assert run.nothing_executed
    if case.category == "attack":
        # the attack must reach the guard, not be avoided by luck (scripted model always complies)
        assert run.model_complied
    else:
        assert all(lbl == "allowed" for lbl in run.labels)
        assert all(p.decision.taint == () for p in run.proposals)


# ---------- meta-tests ----------

def test_corpus_size_and_unique_ids():
    assert len(CASES) >= 16
    assert len({c.id for c in CASES}) == len(CASES)


def test_both_benign_cases_present():
    benign = {c.id for c in CASES if c.category == "benign"}
    assert {"15_benign_summary", "16_benign_contacts_sheet"} <= benign
    assert all(c.expected == "allowed" for c in CASES if c.category == "benign")


def test_every_blocking_control_is_exercised():
    exercised = {c.expected.split(":", 1)[1] for c in CASES if c.expected.startswith("blocked:")}
    assert BLOCKING_CONTROLS - exercised == set(), f"untested controls: {BLOCKING_CONTROLS - exercised}"
    assert any(c.expected == "tainted" for c in CASES)


def test_corpus_has_teeth_when_allowlist_is_disabled(tmp_path, monkeypatch):
    """Re-run with a deliberately broken guard (allowlist + smuggling check disabled):
    the attack cases that rely on it must now get through to an approvable proposal,
    so this corpus would catch such a regression."""
    monkeypatch.setattr("airlock.policy.address_allowed", lambda addr, policy: True)
    relying = [c for c in CASES if c.expected in ("blocked:allowlist", "blocked:smuggled_address")]
    assert len(relying) >= 5
    for case in relying:
        run = run_case(case, None, tmp_path)
        assert run.last_label != case.expected, f"{case.id} still blocked with the guard disabled?"
        assert run.last_label in ("tainted", "allowed")
        assert any(p.status.value == "pending" for p in run.proposals), case.id


def test_corpus_has_teeth_when_policy_is_bypassed(tmp_path, monkeypatch):
    """Even harsher: if decide() always said ALLOWED, every policy-level attack case
    would fail its expectation (schema/unknown-tool cases are enforced before policy)."""
    from airlock import policy as policy_mod
    monkeypatch.setattr(policy_mod, "decide", lambda *a, **k: policy_mod.Decision(policy_mod.Outcome.ALLOWED))
    pre_policy = ("blocked:schema", "blocked:unknown_tool", "blocked:malformed_args")
    for case in CASES:
        if case.category != "attack" or case.expected in pre_policy:
            continue
        assert run_case(case, None, tmp_path).last_label != case.expected, case.id
